"""The decisions. A pure function of the collected output: no clock, no network,
no randomness, no files. The same scan always gives the same report.

Two things decide everything here:

1. reach() -- who can get to a port, worked out from the socket's address and
   the firewall's rules in order. Four answers: everyone, some, nobody, unsure.
2. knowledge.py -- how bad that is for this kind of program, with the reason.

Commands come only from the tables in knowledge.py and from constants in this
file. No text from the machine is ever part of a command.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import date, datetime, timezone

import knowledge as k
from facts import (KNOWN, UNKNOWN, Fact, Firewall, Machine, Program, Socket, from_the_internet,
                   is_public, is_virtual,
                   read_machine, safe_name, safe_path, safe_sentence)
from report import Check, Finding, Report

PART_OF_SYSTEMD = "a part of systemd"
EVERYONE, SOME, NOBODY, UNSURE = "everyone", "some", "nobody", "unsure"

UPDATE_COMMAND = "sudo apt update && sudo apt upgrade"
REFRESH_COMMAND = "sudo apt update"
FIREWALL_COMMAND = "sudo ufw enable"
FIREWALL_INSTALL_COMMAND = "sudo apt install ufw && sudo ufw enable"
FIREWALL_DENY_COMMAND = "sudo ufw default deny incoming"
FIREWALL_DENY_AND_ON_COMMAND = "sudo ufw default deny incoming && sudo ufw enable"
AUTO_UPDATE_COMMAND = "sudo dpkg-reconfigure --priority=low unattended-upgrades"
RESTART_COMMAND = "sudo systemctl reboot"
REPAIR_COMMAND = "sudo dpkg --configure -a"
RELEASE_COMMAND = "sudo do-release-upgrade"


def _count(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else many or one + 's'}"


def _join(names, limit: int = 4) -> str:
    names = list(names)
    if len(names) > limit:
        return ", ".join(names[:limit]) + f" and {len(names) - limit} more"
    return " and ".join([", ".join(names[:-1]), names[-1]]) if len(names) > 1 else "".join(names)


def _judged(key: str, *, id: str = "", severity: str = "", title: str = "", **text) -> Finding:
    j = k.JUDGEMENTS[key]
    return Finding(severity=severity or j.severity, title=title or j.title, id=id or key,
                   why_severity=j.why, source=k.SOURCES.get(j.source, ""), **text)


# ---------- who can reach a port ----------

def reach(socket: Socket, firewall: Fact, active: Fact, by_root: bool) -> str:
    """Who can get to this socket through the firewall."""
    if socket.scope != "network":
        return NOBODY
    if "docker-proxy" in socket.programs:
        return EVERYONE          # Docker sends this traffic past ufw's rules
    answer = _through_firewall(socket.proto, socket.port, socket.families, firewall)
    if answer == NOBODY and not socket.programs and not by_root and active.usable \
            and {"docker.service", "docker.socket"} & active.value:
        return UNSURE            # might be Docker's, and then ufw does not apply
    return answer


def _through_firewall(proto: str, port: int, families: tuple, firewall: Fact) -> str:
    fw: Firewall = firewall.value or Firewall()
    if not firewall.usable or fw.on is None:
        return UNSURE
    if not fw.on:
        return UNSURE if fw.others else EVERYONE
    if fw.rules is None or fw.default is None:
        return EVERYONE if fw.default == "allow" and fw.rules is not None else UNSURE
    answers = [_walk(proto, port, family, fw) for family in families]
    worst = next(a for a in (EVERYONE, UNSURE, SOME, NOBODY) if a in answers)
    # Unread lines may hold a rule that opens this port, so "blocked" is not proven.
    return worst if firewall.known or worst == EVERYONE else UNSURE


def _walk(proto: str, port: int, family: int, fw: Firewall) -> str:
    """ufw stops at the first rule that matches, so the order matters."""
    some = unsure = False
    refused: list = []           # senders already turned away by an earlier rule
    for rule in fw.rules:
        if rule.action == "skip" or family not in rule.families:
            continue
        if rule.protos and proto not in rule.protos:
            continue
        if rule.ports and not any(low <= port <= high for low, high in rule.ports):
            continue
        if not rule.understood:
            unsure = unsure or rule.action == "allow"
        elif rule.action == "allow" and _opens_a_network(rule) and re.fullmatch(k.REAL_NETWORKS, rule.on):
            return EVERYONE       # everyone on the cable or Wi-Fi
        elif rule.source is not None or rule.narrow:
            if rule.action == "allow":
                some = some or _anyone_left(rule.source, refused)
            elif not rule.narrow:
                refused.append(rule.source)
        elif rule.action == "allow":
            return EVERYONE
        else:
            break                 # everyone who got this far is refused
    else:
        if fw.default == "allow":
            return EVERYONE
    return UNSURE if unsure else SOME if some else NOBODY


def _opens_a_network(rule) -> bool:
    """Anywhere on wlp2s0  ALLOW IN  Anywhere: no port, no sender, only an interface."""
    return bool(rule.on) and rule.action == "allow" and not (rule.ports or rule.protos or rule.source)


def _anyone_left(network, refused: list) -> bool:
    """Is any sender in this network not turned away already?"""
    if network is None:
        return True
    if any(r.supernet_of(network) for r in refused):
        return False
    inside = ipaddress.collapse_addresses(r for r in refused if r.subnet_of(network))
    return sum(r.num_addresses for r in inside) < network.num_addresses


# ---------- what a program is ----------

# How sure this computer can be about a program, least sure first. Where several
# processes hold one port, the least sure one speaks for it.
KINDS = ("unseen", "private", "unlisted", "unnamed", "module", "temporary", "personal", "by-hand", "container",
         "no-repository", "packaged", "other-repository", "flatpak", "snap", "distribution-older",
         "distribution")
NOT_INSTALLED = ("private", "unnamed", "module", "temporary", "personal", "by-hand")

_WHAT_IT_IS = {
    "private": "It runs from a private file system that this scan cannot look into, as AppImage "
               "programs do. Nothing here says where it came from.",
    "unlisted": "Where it came from could not be looked up on this system.",
    "unnamed": "Something is being run by an interpreter, and what it runs is not visible.",
    "module": "It is a module that an interpreter was told to run, usually typed by hand in a terminal.",
    "temporary": "No package installed it, and it runs from a folder for temporary files, where "
                 "programs are not normally kept. Programs being developed do this, and so does "
                 "unwanted software.",
    "personal": "No package installed it, and a normal account can change its file. It was downloaded, "
                "built or written on this computer, like a development server, and nothing updates it "
                "by itself.",
    "by-hand": "No package installed it. Someone with administrator rights put it in a system folder, "
               "and nothing updates it by itself.",
    "container": "It runs inside a container, so its files belong to the container's image and not to "
                 "this system.",
    "no-repository": "It came as a single package that no repository on this computer offers, so it "
                     "gets no updates with the rest of the system.",
    "packaged": "A package installed it. Which repository that came from could not be looked up.",
    "other-repository": "It came from a repository that someone added to this computer, not from your "
                        "distribution. That repository also decides its updates.",
    "flatpak": "It is a Flatpak app.",
    "snap": "It is a snap app. Snaps are read-only and update themselves.",
    "distribution-older": "Your distribution has this package, but the version here is not in its "
                          "current list. That is normal when an update is waiting.",
    "distribution": "It comes from your distribution's own packages.",
}
_BY_ORIGIN = {"distribution": "distribution", "distribution, another version": "distribution-older",
              "no repository": "no-repository", "another repository": "other-repository", "": "packaged"}


def kind_of(p: Program) -> str:
    """Where a program came from, from facts alone. Its name decides nothing."""
    if not p.seen:
        return "unseen"
    if p.inside or p.file.endswith("/docker-proxy"):
        return p.inside if p.inside in ("snap", "flatpak") else "container"
    if p.state == "elsewhere":
        return "private"
    if p.runs == "":
        return "unnamed"
    if p.runs and not p.runs.startswith("/"):
        return "module"
    if p.package:
        return _BY_ORIGIN[p.origin]
    if p.package is None or p.changeable_by == "unknown":
        return "unlisted"
    if p.subject.startswith(("/tmp/", "/var/tmp/", "/dev/shm/", "/run/")):
        return "temporary"
    return "by-hand" if p.changeable_by == "root" else "personal"


def _limited(programs: list) -> bool:
    """Unchanged, from the distribution, and under an account made for a service.
    A script is left out: which one runs is only the program's own word."""
    return bool(programs) and all(
        kind_of(p) in ("distribution", "distribution-older") and p.intact is True and p.state == "same"
        and p.changeable_by == "root" and p.runs is None
        and any(low <= p.uid <= high for low, high in k.SERVICE_ACCOUNTS) for p in programs)


# ---------- checks ----------

class _Run:
    """One pass over one machine, collecting checks, findings and the ledger."""

    def __init__(self, machine: Machine):
        self.m = machine
        self.checks: list[Check] = []
        self.findings: list[Finding] = []
        self.ports: list[dict] = []
        self.exposed: set[str] = set()
        self.told: set[str] = set()      # files already reported as changeable by others
        # Interfaces that hold a public address, so that the internet reaches them directly.
        self.public = {name for address, name in (machine.interfaces.value or {}).items()
                       if is_public(address) and not is_virtual(name)} if machine.interfaces.usable else set()

    def check(self, id: str, state: str, detail: str, essential: bool = True) -> None:
        info = next(c for c in k.CHECKS if c.id == id)
        detail = detail[0].upper() + detail[1:]
        self.checks.append(Check(id, info.title, state, detail, list(info.collectors),
                                 info.essential and essential))

    def on_the_internet(self, s: Socket | None) -> bool:
        """Would the whole internet reach this socket, if the firewall lets everyone in?"""
        if s is None or not self.public:
            return bool(self.public)
        if s.interface:
            return s.interface in self.public
        return s.address in ("*", "0.0.0.0", "::") or is_public(s.address)

    def weigh(self, severity: str, hits: list) -> tuple[str, str, str]:
        """(severity, what to add to its reason, who can reach it) for (socket, reach) pairs."""
        reaches = [who for _, who in hits]
        who = next(w for w in (EVERYONE, UNSURE, SOME) if w in reaches)
        if who == EVERYONE:
            if any(w == EVERYONE and self.on_the_internet(s) for s, w in hits):
                return k.one_step_up(severity), " This computer has a public address, so the stranger can " \
                    "be anyone on the internet" + (", which counts for one step more."
                                                   if severity in k.NEEDS_ACTION else "."), who
            return severity, "", who
        return k.one_step_down(severity), (
            " One step lower because the firewall only lets some addresses in." if who == SOME else
            " One step lower because the firewall may already be blocking it, which this scan "
            "could not read."), who

    def where(self, hits: list) -> str:
        """network or internet, for a title."""
        return "internet" if any(w == EVERYONE and self.on_the_internet(s) for s, w in hits) else "network"

    def behind(self, s: Socket) -> list:
        """The programs holding this socket. systemd holds many on behalf of
        others, so it only counts when nothing else is there."""
        if not self.m.programs.usable:
            return []
        address = "::" if s.address == "*" else s.address
        found = self.m.programs.value.get((s.proto, address, s.port), [])
        return [p for p in found if not p.file.endswith("/systemd")] or found

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    # ---- firewall ----

    def firewall(self) -> None:
        fact, fw = self.m.firewall, self.m.firewall.value or Firewall()
        collector = "firewall_rules" if fw.basis in ("live", "absent") else "firewall_config"
        ssh_open = self.m.sockets.usable and any(
            s.scope == "network" and s.port == 22 and s.proto == "tcp" for s in self.m.sockets.value)
        turn_on = ("Blocks connections coming in and leaves yours going out alone. "
                   "To undo it: sudo ufw disable.")
        if ssh_open:
            turn_on += (" If you log in to this computer over SSH, run 'sudo ufw allow OpenSSH' "
                        "first, or that will stop working.")
        if not fact.usable or fw.on is None:
            self.check("firewall", "unknown", f"The firewall could not be checked: {fact.why}.")
        elif not fw.on and fw.others:
            self.check("firewall", "unknown",
                       f"ufw is off, but {_join(fw.others)} is running and its rules were not read.")
        elif not fw.on:
            absent = fw.basis == "absent"
            # Turning on a firewall whose basic rule is to accept would change nothing.
            accepts = fw.default == "allow" and not absent
            self.check("firewall", "problem",
                       "No firewall is installed." if absent else "The firewall is off.")
            self.add(_judged(
                "firewall-off", severity=k.one_step_up("medium") if self.public else "", evidence_collector=collector,
                what_it_means="Any program on this computer that opens a port can be reached by every "
                              "device on the same network, including public Wi-Fi.",
                evidence="The ufw command is not on this system, and no other firewall service is running."
                if absent else "It says the status is inactive." if fw.basis == "live"
                else "The settings file says ENABLED=no.",
                fix_command=FIREWALL_INSTALL_COMMAND if absent else FIREWALL_DENY_AND_ON_COMMAND if accepts
                else FIREWALL_COMMAND,
                fix_explanation=("Installs the firewall and turns it on. " if absent else
                                 "Its basic rule is set to let everything in, so this first changes that. "
                                 if accepts else "") + turn_on))
        elif fw.default == "allow":
            self.check("firewall", "problem", "The firewall is on but lets everything in by default.")
            self.add(_judged(
                "firewall-open", severity=k.one_step_up("medium") if self.public else "", evidence_collector=collector,
                what_it_means="The firewall is running but its basic rule is to accept, so it only "
                              "blocks what someone thought to list.",
                evidence="The default for incoming connections is 'allow'.",
                fix_command=FIREWALL_DENY_COMMAND,
                fix_explanation="Blocks incoming connections unless a rule allows them."))
        elif fw.default is None:
            self.check("firewall", "unknown", "The firewall is on, but its default rule could not be read.")
        elif fact.odd:
            self.check("firewall", "unknown", "The firewall is on, but some of its rules could not be read.")
        elif fw.basis == "config":
            self.check("firewall", "ok",
                       "The firewall is set to be on and to block incoming connections.")
        else:
            self.check("firewall", "ok", "The firewall is on and blocks incoming connections by default.")

    def useless_rules(self) -> None:
        """A block that an earlier rule has already let through."""
        fw: Firewall = self.m.firewall.value or Firewall()
        if not self.m.firewall.usable or not fw.on or not fw.rules:
            return
        dead = [later.line for n, later in enumerate(fw.rules)
                if later.action == "deny" and later.understood and not later.narrow
                and any(_covers(earlier, later) for earlier in fw.rules[:n])]
        if dead:
            self.add(_judged(
                "rule-without-effect",
                title=f"{_count(len(dead), 'firewall rule')} never {'applies' if len(dead) == 1 else 'apply'}",
                what_it_means="A rule that should block something comes after one that already lets the same "
                              "traffic in, and the first rule that fits decides. So nothing is blocked by it.",
                evidence_collector="firewall_rules",
                evidence=f"{'Line' if len(dead) == 1 else 'Lines'} {_join([str(n) for n in dead], 5)} of this output.",
                fix_command="",
                fix_explanation="No single safe command fixes this. If the block matters, delete that rule and "
                                "add it again in front, with 'sudo ufw insert 1' and the rest of the rule."))

    def open_networks(self) -> None:
        """A rule that opens every port on one interface that this computer has."""
        fw: Firewall = self.m.firewall.value or Firewall()
        if not self.m.firewall.usable or not fw.on or fw.default == "allow" or not self.m.interfaces.usable:
            return
        here = {name for name in self.m.interfaces.value.values() if not is_virtual(name)}
        lines: dict[str, list] = {}
        for n, rule in enumerate(fw.rules or []):
            shut = any(r.action == "deny" and r.understood and not (r.narrow or r.ports or r.protos or r.source)
                       and set(rule.families) <= set(r.families) for r in fw.rules[:n])
            if _opens_a_network(rule) and rule.on in here and not shut:
                lines.setdefault(rule.on, []).append(rule.line)
        for name, seen in lines.items():
            real = bool(re.fullmatch(k.REAL_NETWORKS, name))
            self.add(_judged(
                "interface-open", id=f"interface-open:{name}",
                severity="" if real else "low",
                title=f"The firewall lets everything in from {_short(name)}",
                what_it_means=f"One rule opens every port to everyone on the network behind {name}. " + (
                    "That is a cable, Wi-Fi or mobile network, so anyone on it gets past the firewall." if real else
                    "That looks like a private network, such as Tailscale, WireGuard or ZeroTier. It is right "
                    "only if every device on it is yours."),
                evidence_collector="firewall_rules",
                evidence=f"{'Line' if len(seen) == 1 else 'Lines'} {_join([str(n) for n in seen], 5)} of this output.",
                fix_command="",
                fix_explanation="If you did not mean this, list the rules with 'sudo ufw status numbered' and "
                                "delete that one with 'sudo ufw delete' and its number."))

    # ---- network ----

    def network(self) -> None:
        fact = self.m.sockets
        if not fact.usable:
            self.check("network", "unknown", f"Open ports could not be checked: {fact.why}.")
            return
        services: dict[str, list] = {}
        apps: list = []
        strangers: list = []
        known: dict[tuple, list] = {}        # programs we can name, without a rule of their own
        blocked = unsure = 0
        for s in fact.value:
            entry = {"proto": s.proto, "port": s.port, "address": s.address, "line": s.line,
                     "scope": s.scope, "reach": "", "result": ""}
            self.ports.append(entry)
            if s.scope != "network":
                entry["reach"], entry["result"] = NOBODY, s.scope
                continue
            who = entry["reach"] = reach(s, self.m.firewall, self.m.active, self.m.ports_by_root)
            service, programs = _service_for(s), self.behind(s)
            kinds = {kind_of(p) for p in programs}
            # A port number is no excuse for a program that nobody installed.
            impostor = bool(kinds & set(NOT_INSTALLED))
            if service is not None and service.id in k.MINOR_SERVICES and impostor:
                service = None
            app = k.DESKTOP_APPS.get((s.proto, s.port))
            if app and impostor and not all(
                    p.subject.rsplit("/", 1)[-1] in k.DESKTOP_PROGRAMS[app] for p in programs):
                app = None
            if service is None and (s.proto, s.port) in k.EXPECTED_PORTS and not impostor:
                entry["result"] = "expected"
            elif who == NOBODY:
                entry["result"] = "blocked"
                blocked += 1
            elif service is not None:
                entry["result"] = f"exposed:{service.id}"
                services.setdefault(service.id, []).append((s, who))
                if impostor:
                    self._unpackaged(service, s, who, programs)
            elif app:
                entry["result"] = "desktop-apps"
                apps.append((s, who))
            elif s.proto == "udp" and s.port in k.SHORT_LIVED:
                entry["result"] = "short-lived"
            elif programs and "unseen" not in kinds and (
                    len(known) < 8 or _identity(programs) in known):
                entry["result"] = "program"
                known.setdefault(_identity(programs), []).append((s, who, programs))
            else:
                entry["result"] = "unknown-programs"
                strangers.append((s, who))
            if who == UNSURE and entry["result"] not in ("expected", "short-lived"):
                unsure += 1

        for service in k.SERVICES:
            if service.id in services:
                self._exposed(service, services[service.id])
        for hits in known.values():
            self._program(hits)
        self._strangers(strangers)
        self._apps(apps)

        found = len(services) + len(known) + bool(strangers)
        if found:
            names = [s.name for s in k.SERVICES if s.id in services]
            names += dict.fromkeys(f"\u201c{_label(hits[0][2][0])}\u201d" for hits in known.values())
            if strangers:
                names.append("programs these rules do not know")
            verb = "may be reachable" if unsure and all(
                w != EVERYONE for group in [*services.values(), *known.values(), strangers]
                for _, w, *_ in group) \
                else "can be reached"
            detail = f"{_join(names, 3)} {verb} from the network."
            # Unsure reach is a real gap: with administrator rights this may
            # turn out to be blocked, or wide open.
            self.check("network", "unknown" if unsure else "problem", detail)
        elif not fact.known:
            self.check("network", "unknown", f"The list of open ports is incomplete: {fact.why}.")
        elif blocked:
            self.check("network", "ok",
                       f"{_count(blocked, 'open port is', 'open ports are')} blocked by the firewall, "
                       "and nothing else needs a look.")
        else:
            self.check("network", "ok", "No program that accepts logins or shares data can be reached "
                                        "from the network.")

    def _exposed(self, service: k.Service, hits: list, starting: tuple = ()) -> None:
        """A finding for one kind of service, open now or opening at next start."""
        severity, why, meaning = self._ssh(service) if service.id == "ssh" else \
            (service.severity, service.why, service.meaning)
        severity, more, who = self.weigh(severity, hits)
        why += more
        sockets = [s for s, _ in hits if s is not None]
        verb = {EVERYONE: f"can be reached from the {self.where(hits)}", SOME: "is open to some addresses",
                UNSURE: "may be reachable from the network"}[who]
        docker = any("docker-proxy" in s.programs for s in sockets)
        command, note = self._stop(service, docker)
        if starting:
            self.add(Finding(
                severity, f"{service.name} opens at the next start", meaning,
                "enabled_services",
                f"{_join(starting)} {'is' if len(starting) == 1 else 'are'} set to start with the "
                "computer, but no port is open yet.",
                command, note, id=f"next-start:{service.id}", why_severity=why,
                source=k.SOURCES.get(service.source, "")))
            return
        if docker:
            meaning += " Docker opened this port, and ufw does not cover Docker's ports."
        self.exposed.add(service.id)
        self.add(Finding(
            severity, f"{service.name} {verb}", meaning, "listening_ports",
            _where(sockets), command, note, id=f"exposed:{service.id}", why_severity=why,
            source=k.SOURCES.get(service.source, "")))

    def _ssh(self, service: k.Service) -> tuple[str, str, str]:
        ssh = self.m.ssh
        if not ssh.usable:
            return service.severity, service.why + " Its settings could not be read, so password " \
                                                   "login is assumed.", service.meaning
        password = ssh.value["passwordauthentication"] == "yes" \
            or ssh.value.get("kbdinteractiveauthentication") == "yes"
        if ssh.value.get("permitemptypasswords") == "yes" and password:
            return "critical", "Accounts without a password can log in from the network.", \
                "Remote login is open and accepts accounts that have no password at all."
        if password and ssh.value["permitrootlogin"] == "yes":
            return "high", "The all-powerful root account can be attacked directly by password " \
                           "guessing. Ubuntu's own guide says to turn root login off.", \
                "Remote login is open, and strangers can try passwords on the root account itself."
        if password:
            return service.severity, service.why, service.meaning
        return "info", "Only SSH keys are accepted, which cannot be guessed.", \
            "Remote login is open but only accepts SSH keys. This is the safe way to run it."

    def _stop(self, service: k.Service, docker: bool) -> tuple[str, str]:
        """The command that closes this service, naming only units seen here."""
        if docker:
            return "", ("A container holds this port. Publish it on this computer only, for example "
                        "'127.0.0.1:5432:5432' instead of '5432:5432', and start the container again.")
        seen = set()
        for fact in (self.m.enabled, self.m.active):
            if fact.usable:
                seen |= fact.value
        if not service.units:
            return "", service.advice
        sockets = [s for s in service.sockets if s in seen]
        units = [u for u in service.units if f"{u}.service" in seen]
        if not units and not sockets:
            if self.m.enabled.usable and self.m.active.usable:
                return "", ("It is not on this system's list of services, so something else started it: "
                            "a desktop setting, an app or a script. Turn it off there if you do not "
                            "need it.")
            units = list(service.units[:1])
        # When a .socket unit holds the port, stopping the service alone leaves
        # it open, so the socket has to be named too.
        names = sockets + units
        return f"sudo systemctl disable --now {' '.join(names)}", service.advice

    def _unpackaged(self, service: k.Service, s: Socket, who: str, programs: list) -> None:
        """A service these rules know, run by a program nobody's package brought."""
        p = min(programs, key=lambda p: KINDS.index(kind_of(p)))
        severity, more, _ = self.weigh(k.JUDGEMENTS["unpackaged-service"].severity, [(s, who)])
        self.add(_judged(
            "unpackaged-service", id=f"unpackaged-service:{service.id}:{s.proto}/{s.port}",
            severity=severity,
            title=f"{_label(p)} on port {s.port} did not come from a package",
            what_it_means=f"This program takes the place of {service.name}. {_WHAT_IT_IS[kind_of(p)]}",
            evidence_collector="port_programs",
            evidence=f"File: {safe_path(p.subject)}, behind {_ports([(s.proto, s.port)])}, "
                     "in no package's list of files."
            if p.subject.startswith("/") else f"It is behind {_ports([(s.proto, s.port)])}.",
            fix_command="",
            fix_explanation="If you installed it yourself on purpose, ignore this and keep it up to date by "
                            "hand. If not, take the computer off the network and find out who did."))

    def _program(self, hits: list) -> None:
        """A program with no rule of its own, but whose origin is known."""
        programs = [p for _, _, group in hits for p in group]
        kind = min((kind_of(p) for p in programs), key=KINDS.index)
        first = next(p for p in programs if kind_of(p) == kind)
        key = "program-limited" if _limited(programs) else "program"
        pairs = [(s, who) for s, who, _ in hits]
        severity, more, who = self.weigh(k.JUDGEMENTS[key].severity, pairs)
        ports = sorted({(s.proto, s.port) for s, _, _ in hits})
        meaning = _WHAT_IT_IS[kind]
        if kind.startswith("distribution") and first.intact:
            meaning += " The file is exactly as the package installed it."
        if about := safe_sentence(first.about):
            meaning += f" The package describes itself as: {about}."
        if first.runs is not None:
            meaning += f" It is a script or program run by {safe_name(first.file.rsplit('/', 1)[-1])}."
        meaning += " What the rules cannot tell is whether it asks for a password."
        runner = f"account {safe_name(first.account)}" if first.uid else "the administrator account (root)"
        evidence = f"{_where([s for s, _, _ in hits])} File: {safe_path(first.subject)}, run by {runner}" \
            if first.subject.startswith("/") else \
            f"{_where([s for s, _, _ in hits])} Run by {runner}"
        unit = first.unit if re.match(r"[A-Za-z0-9@_.-]{1,60}\.service\Z", first.unit) else ""
        self.add(_judged(
            key, id=f"program:{kind}:" + ",".join(f"{p}/{n}" for p, n in ports),
            severity=severity,
            title=f"{_label(first)} " + {EVERYONE: f"can be reached from the {self.where(pairs)}",
                                         SOME: "is open to some addresses",
                                         UNSURE: "may be reachable from the network"}[who],
            what_it_means=meaning, evidence_collector="port_programs", evidence=evidence + ".",
            fix_command="",
            fix_explanation=("If you do not need it, stop the container or publish its port on 127.0.0.1 only. "
                             "'docker ps' lists what is running." if kind == "container" else
                             f"If you do not need it, turn off the service that starts it: {unit}. " if unit else
                             "If you do not need it, close it. ")
            + ("" if kind == "container" else
               "If you want it for yourself only, look for a setting that makes it listen on 127.0.0.1.")))
        self.findings[-1].why_severity += more

    def _strangers(self, hits: list) -> None:
        if not hits:
            return
        ports = sorted({(s.proto, s.port) for s, _ in hits})
        label = ",".join(f"{p}/{n}" for p, n in ports)
        everyone = any(who == EVERYONE for _, who in hits)
        self.add(_judged(
            "unknown-programs", id=f"unknown-programs:{label}",
            severity=self.weigh(k.JUDGEMENTS["unknown-programs"].severity, hits)[0],
            title=f"{_count(len(ports), 'unrecognised port')} "
                  f"{'can' if everyone else 'may'} be reached from the {self.where(hits)}",
            evidence_collector="listening_ports", evidence=_where([s for s, _ in hits]),
            what_it_means="A program is accepting connections and its port number does not say which "
                          "kind it is. It may be something you run on purpose, like a development "
                          "server or a game.",
            fix_command="",
            fix_explanation=("Even with administrator rights no program was found behind it. That "
                             "happens with ports the system core opens itself, or a program that had just "
                             "ended. " if self.m.programs.usable and self.m.full_view else
                             "A full scan looks up which program it is and where it came from. ")
            + "If you know it and want it, ignore this. Turning the firewall on closes it to others "
              "without stopping it, unless Docker opened it."))

    def _apps(self, hits: list) -> None:
        if not hits:
            return
        names = sorted({k.DESKTOP_APPS[(s.proto, s.port)] for s, _ in hits})
        self.add(_judged(
            "desktop-apps", evidence_collector="listening_ports",
            what_it_means=f"Judging by the port numbers, this is {_join(names)}. Your own devices use "
                          "these ports to find the app.",
            evidence=_where([s for s, _ in hits]), fix_command="",
            fix_explanation="Nothing to do if you use it. If you do not recognise it, look it up with "
                            "'sudo ss -tulnp'."))

    # ---- the files behind the ports ----

    def programs(self) -> None:
        """Is each program that waits for connections still the file its package
        installed, and could only root have changed it? Asked for every open
        port, also the ones only this computer can reach.

        A normal scan never sees the programs of other accounts. That is said,
        but does not stand in the way of "good", or no normal scan could be."""
        fact = self.m.programs
        matters = self.m.full_view or self.m.ports_by_root
        if not fact.usable:
            self.check("programs", "unknown", f"The files behind the open ports could not be checked: {fact.why}.",
                       essential=matters)
            return
        missing = [s for s in self.m.sockets.value if s.proto == "tcp" and not self.behind(s)] \
            if self.m.sockets.usable else []
        outside = {(e["proto"], "::" if e["address"] == "*" else e["address"], e["port"])
                   for e in self.ports if e["reach"] not in ("", NOBODY)}
        problems: dict[tuple, list] = {}
        unseen = unchecked = 0
        for place, programs in fact.value.items():
            for p in programs:
                trouble = _trouble(p)
                if trouble:
                    problems.setdefault((trouble, p.subject, p.file), []).append(
                        (place[0], place[2], p, place in outside))
                unseen += not p.seen
                unchecked += p.seen and bool(p.package) and p.intact is None
        for key, hits in list(problems.items())[:12]:
            self._trouble_found(key[0], hits)
        if problems:
            self.check("programs", "problem", f"{_count(len(problems), 'program')} behind an open port "
                                              f"{'needs' if len(problems) == 1 else 'need'} a look.")
        elif not fact.known:
            self.check("programs", "unknown", f"The list of programs behind the open ports is incomplete: {fact.why}.",
                       essential=matters)
        elif missing:
            self.check("programs", "unknown", f"{_count(len(missing), 'open port')} had no entry in the list of "
                                              "programs behind the ports.", essential=matters)
        elif not self.m.full_view:
            self.check("programs", "unknown", "Only programs of your own account could be checked. A full "
                                              "scan checks the files of all of them.", essential=False)
        else:
            left = f" {_count(unchecked, 'file')} had no checksum to compare with." if unchecked else ""
            left += f" No program was found behind {_count(unseen, 'port')}." if unseen else ""
            self.check("programs", "ok", "No program behind an open port was changed after it was "
                                         "installed." + left)

    def _trouble_found(self, key: str, hits: list) -> None:
        """hits: (protocol, port, program, can others reach it) for each port this file is behind"""
        p = hits[0][2]
        reachable = any(near for *_, near in hits)
        root_reachable = any(near and p.uid == 0 for *_, p, near in hits)
        if key == "editable-by-user":
            self.told.add(p.subject)
        name, ports = _label(p), sorted({(proto, port) for proto, port, *_ in hits})
        others = safe_name(p.changeable_by)
        self.add(_judged(
            key, id=f"{key}:" + ",".join(f"{a}/{b}" for a, b in ports[:6]),
            severity="low" if key == "old-version-running" and not reachable else
            "high" if key == "among-system-files" and root_reachable else "",
            title={"file-changed": f"{name} is not the file its package installed",
                   "file-deleted": f"{name} runs from a file that is gone",
                   "hidden-place": f"{name} runs from a hiding place",
                   "disguised-program": f"{name} is not the part of the system it seems",
                   "among-system-files": f"{name} sits among the system's own files",
                   "editable-by-user": f"{name} runs as root, and others can change it",
                   "old-version-running": f"{name} was updated but still runs the old version"}[key],
            what_it_means={
                "file-changed": "This program takes connections, and its file no longer matches the "
                                "checksum that came with its package. Either someone changed it on "
                                "purpose or something else did.",
                "file-deleted": "This program takes connections, and the file it was started from no "
                                "longer exists, so nobody can check what it is.",
                "hidden-place": "This program takes connections. No package installed it, and it sits where "
                                "people do not look: in shared memory, or in a hidden folder among "
                                "temporary files.",
                "disguised-program": "This program takes connections. It is named like a part of the system, but "
                                     "every real part comes with a package, and no package installed this one.",
                "among-system-files": "This program takes connections. It sits in a folder that only the package "
                                      "system should fill, but no package installed it.",
                "editable-by-user": f"This program has full control of the computer, but its file or a "
                                    f"folder above it can be changed by {others}. Whatever runs under "
                                    "that account could swap it for something else.",
                "old-version-running": "An update replaced this program's file while it was running. The "
                                       "copy in memory is still the old one.",
            }[key],
            evidence_collector="port_programs",
            evidence=f"File: {safe_path(p.subject)}, behind {_ports(ports)}.",
            fix_command=RESTART_COMMAND if key == "old-version-running" else "",
            fix_explanation={
                "file-changed": "If you did not change it yourself, treat the computer as suspect: take it "
                                "off the network and ask someone who can look at it. If you did, "
                                "reinstalling the package puts the original back.",
                "file-deleted": "Close the app and open it again, or restart the computer, then scan again. "
                                "If this comes back for something you do not recognise, look into it.",
                "hidden-place": "Unless you know exactly what this is, treat the computer as broken into: take "
                                "it off the network, leave it running, and ask someone who can look at it.",
                "disguised-program": "Unless you know exactly what this is, treat the computer as broken into: "
                                     "take it off the network, leave it running, and ask someone who can look at it.",
                "among-system-files": "If you installed it yourself with its maker's own installer, ignore this. "
                                      "If you do not know it, find out what it is before you use this computer "
                                      "for anything private.",
                "editable-by-user": "No single command fixes this safely. Move the program to a folder only "
                                    "root can change, such as /usr/local/lib, and start it from there.",
                "old-version-running": "Restarts the computer straight away, which restarts the program too. "
                                       "Save your work first.",
            }[key]))

    def remote_control(self) -> None:
        """Programs that let someone in without an open port."""
        units = {u for fact in (self.m.enabled, self.m.active) if fact.usable for u in fact.value}
        found: dict[str, str] = {}
        for unit in sorted(units):
            stem = unit.removesuffix(".service").split("@")[0]
            for start, name in k.REMOTE_CONTROL.items():
                if stem == start or stem.startswith(start + "-"):
                    found[name] = unit
        for name, unit in found.items():
            mine = [p for group in (self.m.programs.value if self.m.programs.usable else {}).values()
                    for p in group if p.unit == unit]
            stale = any(kind_of(p) == "no-repository" for p in mine)
            self.add(_judged(
                "remote-control", id=f"remote-control:{name}", severity="medium" if stale else "",
                title=f"{name} can let someone control this computer",
                what_it_means=f"{name} runs in the background and connects through its maker's servers, so the "
                              "firewall does not stop it. Whoever has its number and password can use this "
                              "computer." + (" No repository brings it updates." if stale else ""),
                evidence_collector="enabled_services" if self.m.enabled.usable and unit in self.m.enabled.value
                else "active_services",
                evidence=f"The service {_unit(unit)} is on the list.", fix_command="",
                fix_explanation="Nothing to do if you use it, apart from keeping it up to date. If it is left "
                                "over from a support call, remove it with your software centre."))

    def startup(self) -> None:
        """What starts by itself: could only root have changed it, and who put it there?"""
        fact = self.m.startup
        if not fact.usable:
            self.check("startup", "unknown", f"The files behind start-up services could not be checked: {fact.why}.")
            return
        editable, lookalikes, by_hand = [], [], []
        for s in fact.value:
            # Changing the unit file, or what root runs, gives root. Changing what
            # an ordinary account runs gives only that account.
            # The same file behind an open port has been reported just before.
            if s.changeable_by not in ("root", "unknown") and s.changeable not in self.told and (
                    s.account == "root" or s.changeable not in s.runs):
                editable.append(s)
            if s.package == "":
                (lookalikes if (twin := _twin(s.unit)) else by_hand).append((s, twin))
        for s in editable[:8]:
            self.add(_judged(
                "startup-editable", id=f"startup-editable:{_unit(s.unit)}",
                title=f"{_short(_unit(s.unit))} starts as root, and others can change it",
                what_it_means="This service starts with the computer and has full control of it, but "
                              f"{safe_name(s.changeable_by)} can change a file it uses. Whatever runs under "
                              "that account could change what the computer runs as administrator.",
                evidence_collector="startup_files", evidence=f"File: {safe_path(s.changeable)}.",
                fix_command="",
                fix_explanation="No single command fixes this safely. Copy what the service runs to a folder only "
                                "root can change, such as /usr/local/lib, and point the service there."))
        for s, twin in lookalikes[:8]:
            self.add(_judged(
                "startup-lookalike", id=f"startup-lookalike:{_unit(s.unit)}",
                title=f"{_short(_unit(s.unit))} looks like {twin} but is not",
                what_it_means="This service starts with the computer. " + (
                    "Its name says it is a part of systemd, but systemd has no such part"
                    if twin == PART_OF_SYSTEMD else
                    f"Its name is almost {twin}, which belongs to the system") + ", and no package installed it.",
                evidence_collector="startup_files",
                evidence=f"File: {safe_path(s.file)}" + (f", which runs {safe_path(s.runs[0])}." if s.runs else "."),
                fix_command="",
                fix_explanation="Read that file to see what it runs. If you did not make it, treat the computer as "
                                "broken into: take it off the network and ask someone who can look at it."))
        if by_hand:
            names = sorted(_unit(s.unit) for s, _ in by_hand)
            self.add(_judged(
                "startup-by-hand", title=f"{_count(len(names), 'start-up service')} came from no package",
                what_it_means="Programs with their own installer add these, and so do people. These start with "
                              f"the computer: {_join(names, 5)}.",
                evidence_collector="startup_files",
                evidence="Their unit files are in no package's list of files.", fix_command="",
                fix_explanation="Nothing to do if you know them. To see what one runs, use 'systemctl cat' and "
                                "its name."))
        if editable or lookalikes:
            units = {s.unit for s in editable} | {s.unit for s, _ in lookalikes}
            self.check("startup", "problem", f"{_count(len(units), 'start-up service')} to look at.")
        elif not fact.known:
            self.check("startup", "unknown", f"The list of start-up services is incomplete: {fact.why}.")
        elif any(s.package is None for s in fact.value):
            self.check("startup", "unknown", "Who installed the start-up services could not be looked up.")
        else:
            self.check("startup", "note" if by_hand else "ok",
                       "Only root can change what starts with the computer.")

    # ---- next start ----

    def next_start(self) -> None:
        enabled, active, sockets = self.m.enabled, self.m.active, self.m.sockets
        if not enabled.usable or not sockets.usable:
            why = enabled.why if not enabled.usable else sockets.why
            self.check("next-start", "unknown", f"What opens at the next start could not be checked: {why}.")
            return
        names, blocked, unsure = [], [], False
        for service in k.SERVICES:
            if service.id in self.exposed:
                continue
            waiting = []
            for unit in service.opens_at_boot:
                full = unit if "." in unit else f"{unit}.service"
                running = active.usable and full in active.value
                if full in enabled.value and not running:
                    waiting.append(unit)
            # Already listening, blocked or local: the port ledger covers it.
            if not waiting or any((s.proto, s.port) in service.ports for s in sockets.value
                                  if s.scope == "network"):
                continue
            port = sorted(p for p in service.ports if p[0] == "tcp") or sorted(service.ports)
            answers = {_through_firewall(proto, n, (4, 6), self.m.firewall) for proto, n in port}
            who = next(a for a in (EVERYONE, UNSURE, SOME, NOBODY) if a in answers)
            if who == NOBODY:
                blocked.append(service.name)
                continue
            names.append(service.name)
            unsure = unsure or who == UNSURE
            self._exposed(service, [(None, who)], tuple(waiting))
        if names:
            self.check("next-start", "unknown" if unsure else "problem",
                       f"{_join(names, 3)} will start with the computer"
                       + (", and the firewall may or may not block it." if unsure else
                          " and open to the network."))
        elif not enabled.known:
            self.check("next-start", "unknown", f"The start-up list is incomplete: {enabled.why}.")
        elif blocked:
            self.check("next-start", "ok", f"{_join(blocked, 3)} will start next time, and the "
                                           "firewall blocks it.")
        else:
            self.check("next-start", "ok", "Nothing new will open to the network at the next start.")

    # ---- updates ----

    def _age_days(self) -> float | None:
        if self.m.clock.known and self.m.refreshed.known:
            age = (self.m.clock.value - self.m.refreshed.value) / 86400
            return age if age > -1 else None      # a stamp from the future says nothing
        return None

    def _automatic(self) -> bool | None:
        """True, False, or None when it could not be read."""
        fact = self.m.periodic
        if not fact.usable:
            return None
        if not (fact.value.get("Unattended-Upgrade") and fact.value.get("Update-Package-Lists")):
            return False if fact.known else None
        enabled = self.m.enabled
        if not enabled.usable:
            return None
        if not self.m.timers_listed:
            return True                      # an older helper: only the settings to go by
        if {"apt-daily.timer", "apt-daily-upgrade.timer"} <= enabled.value:
            return True
        return None if enabled.cut else False

    def updates(self) -> None:
        fact, age = self.m.updates, self._age_days()
        pending = fact.value if fact.usable else []
        urgent = [name for name, secure in pending if secure or name in k.BROWSERS]
        if urgent:
            # "They will install themselves" only holds while the daily refresh works
            # and no half-installed package is in the way.
            stuck = self.m.broken.usable and bool(self.m.broken.value)
            key = "security-updates-automatic" if self._automatic() and not stuck and (
                age is None or age <= k.UPDATE_LIST_FRESH_DAYS) else "security-updates"
            more = "" if fact.known else "at least "
            self.check("updates", "problem",
                       f"{more}{_count(len(urgent), 'security update')} waiting.".capitalize())
            self.add(_judged(
                key, id="security-updates",
                title=f"{_count(len(urgent), 'security update')} "
                      f"{'is' if len(urgent) == 1 else 'are'} waiting",
                what_it_means="Each one closes a hole that is already public, so attackers can read "
                              "what it was. Includes " + _join([safe_name(n) for n in sorted(urgent)], 3) + ".",
                evidence_collector="upgradable",
                evidence=f"{_count(len(pending), 'package')} listed, of which {more}{len(urgent)} from a "
                         "security repository or a web browser's own.",
                fix_command=REPAIR_COMMAND if stuck else UPDATE_COMMAND,
                fix_explanation="Finishes the half-installed packages first, because they stop every other "
                                "update. Then run 'sudo apt upgrade'." if stuck else
                                "Refreshes the list and installs everything that is waiting. Ubuntu "
                                "hands some updates out in stages, so a few may stay on the list for days."))
            return
        if not fact.usable:
            self.check("updates", "unknown", f"Pending updates could not be checked: {fact.why}.")
            return
        if pending:
            self.add(_judged(
                "other-updates", title=f"{_count(len(pending), 'ordinary update')} "
                                       f"{'is' if len(pending) == 1 else 'are'} waiting",
                what_it_means="These fix bugs or add features. None is labelled as a security update.",
                evidence_collector="upgradable",
                evidence="No waiting package comes from a security repository.",
                fix_command=UPDATE_COMMAND, fix_explanation="Installs them when it suits you."))
        old = age is not None and age > k.UPDATE_LIST_OLD_DAYS
        if age is not None and age > k.UPDATE_LIST_FRESH_DAYS and self._automatic():
            self.check("updates", "problem" if old else "unknown",
                       f"No security update is listed, but the list is {int(age)} days old.")
        elif age is not None and age > k.UPDATE_LIST_FRESH_DAYS:
            days = int(age)
            self.check("updates", "problem" if old else "unknown",
                       f"No security update is listed, but the list is {days} days old.")
            self.add(_judged(
                "update-list-old", severity="" if old else "low",
                title=f"The update list is {days} days old",
                what_it_means="This computer has not asked for new updates in that time, so 'nothing "
                              "to update' cannot be trusted.",
                evidence_collector="apt_freshness",
                evidence=f"The newest refresh stamp is {days} days before this scan.",
                fix_command=REFRESH_COMMAND,
                fix_explanation="Asks for the current list. It installs nothing. Scan again afterwards."))
        elif not fact.known:
            self.check("updates", "unknown", f"The list of updates is incomplete: {fact.why}.")
        elif age is None:
            self.check("updates", "unknown", "No security update is listed, but the age of that list "
                                             "could not be checked.")
        else:
            self.check("updates", "ok", "No security updates are waiting, and the list is up to date.")

    def auto_updates(self) -> None:
        state = self._automatic()
        if state is None:
            why = self.m.periodic.why or self.m.enabled.why
            self.check("auto-updates", "unknown", f"Automatic updates could not be checked: {why}.")
        elif state and (age := self._age_days()) is not None and age > k.UPDATE_LIST_FRESH_DAYS:
            days, old = int(age), age > k.UPDATE_LIST_OLD_DAYS
            self.check("auto-updates", "problem",
                       f"Automatic updates are on, but the last refresh was {days} days ago.")
            self.add(_judged(
                "auto-updates-stuck", severity="" if old else "low",
                title=f"Automatic updates stopped working {days} days ago",
                what_it_means="The settings say this computer looks for updates every day, but it has not "
                              "managed to in that time. Either it was switched off, or something stops it.",
                evidence_collector="apt_freshness",
                evidence=f"The newest refresh stamp is {days} days before this scan, and automatic updates are on.",
                fix_command=REFRESH_COMMAND,
                fix_explanation="Asks for the current list now and shows any error that is in the way. If this "
                                "comes back, look at 'journalctl -u apt-daily.service'."))
        elif state:
            self.check("auto-updates", "ok", "Automatic security updates are on.")
        else:
            values = self.m.periodic.value
            timers = values.get("Unattended-Upgrade") and values.get("Update-Package-Lists")
            master = values.get("Enable") is False
            self.check("auto-updates", "problem", "Automatic security updates are off.")
            self.add(_judged(
                "auto-updates-off",
                what_it_means="Security fixes arrive on this computer only when you install them by hand.",
                evidence_collector="enabled_services" if timers else "auto_updates",
                evidence="The settings say on, but the timers that run it (apt-daily.timer and "
                         "apt-daily-upgrade.timer) do not both start with the computer." if timers else
                         "The master switch, APT::Periodic::Enable, is set to 0." if master else
                         "The settings do not turn on both the daily refresh and the daily install.",
                fix_command="sudo systemctl enable --now apt-daily.timer apt-daily-upgrade.timer"
                if timers else "" if master else AUTO_UPDATE_COMMAND,
                fix_explanation="Turns the two timers back on." if timers else
                "No single command undoes this safely. Someone added a line with APT::Periodic::Enable "
                "to a file in /etc/apt/apt.conf.d. Remove that line." if master else
                "Asks one question. Answer Yes to install security updates by themselves."))

    # ---- the rest ----

    def restart(self) -> None:
        needed, packages = self.m.restart, self.m.restart_packages
        if not needed.usable:
            self.check("restart", "unknown", f"Whether a restart is waiting could not be checked: {needed.why}.")
        elif not needed.value:
            self.check("restart", "ok", "No restart is waiting.")
        else:
            core = re.compile("(?:" + "|".join(k.CORE_PACKAGES) + r")\Z")
            names = packages.value if packages.usable else []
            matter = [n for n in names if core.match(n)]
            minor = packages.known and names and not matter
            self.check("restart", "note" if minor else "problem", "A restart is waiting to finish an update.")
            self.add(_judged(
                "restart" if minor else "restart-core", id="restart",
                what_it_means="An update is installed, but the old version keeps running until the "
                              "computer restarts.",
                evidence_collector="reboot_packages" if names else "reboot_required",
                evidence=f"Waiting for it: {_join([safe_name(n) for n in matter or names])}." if names else
                         "The system says a restart is required, but not which packages asked for it.",
                fix_command=RESTART_COMMAND,
                fix_explanation="Restarts the computer straight away. Save your work first."))

    def support(self) -> None:
        release, clock = self.m.release, self.m.clock
        if not release.usable:
            self.check("support", "unknown", f"Whether this system is still supported is unknown: {release.why}.")
            return
        code, name = release.value["codename"], release.value["name"]
        if code not in k.SUPPORT_ENDS:
            self.check("support", "unknown",
                       f"{name} is not in this version's table of support dates.")
            return
        if not clock.known:
            self.check("support", "unknown", "The date could not be read, so support could not be checked.")
            return
        ends = date.fromisoformat(k.SUPPORT_ENDS[code])
        today = datetime.fromtimestamp(clock.value, timezone.utc).date()
        if self.m.extended and code in k.PRO_ENDS and ends < today:
            ends = date.fromisoformat(k.PRO_ENDS[code])
            name += ", with Ubuntu Pro,"
        left = (ends - today).days
        ubuntu = code in k.UBUNTU_CODENAMES
        upgrade = RELEASE_COMMAND if ubuntu else ""
        how = ("Starts the upgrade to a newer Ubuntu. It asks before changing anything and takes an "
               "hour or more, so back up your files first. If this is Mint, Pop!_OS or another system "
               "built on Ubuntu, use its own upgrade tool instead." if ubuntu else
               "No single command does this safely. Follow Debian's release notes to upgrade.")
        if left < 0:
            self.check("support", "problem", f"{name} stopped getting security updates on {ends}.")
            self.add(_judged(
                "support-ended",
                what_it_means=f"{name} got its last regular security update on {ends}. Holes found "
                              "since then stay open."
                              + (" If you have Ubuntu Pro, you still get them and can ignore this."
                                 if ubuntu else ""),
                evidence_collector="os_release",
                evidence=f"The release is '{safe_name(code)}', whose support ended on {ends}.",
                fix_command=upgrade, fix_explanation=how))
        elif left <= k.SUPPORT_WARNING_DAYS:
            self.check("support", "note", f"{name} gets security updates until {ends}.")
            self.add(_judged(
                "support-ending", what_it_means=f"{name} gets regular security updates until {ends}.",
                evidence_collector="os_release",
                evidence=f"The release is '{safe_name(code)}', supported until {ends}.",
                fix_command=upgrade, fix_explanation=how))
        else:
            self.check("support", "ok", f"{name} gets security updates until {ends}.")

    def packages(self) -> None:
        fact = self.m.broken
        if not fact.usable:
            self.check("packages", "unknown", f"Package health could not be checked: {fact.why}.")
        elif not fact.value:
            self.check("packages", "ok", "Every installed package is complete.")
        else:
            self.check("packages", "problem", "Some packages are only half installed.")
            self.add(_judged(
                "broken-packages",
                what_it_means="An installation was interrupted. Until it is finished, other updates may fail.",
                evidence_collector="dpkg_health",
                evidence=f"Reported: {_join([safe_name(n) for n in fact.value])}.",
                fix_command=REPAIR_COMMAND,
                fix_explanation="Finishes the interrupted installation. It removes nothing."))

    def logins(self) -> None:
        fact, admins = self.m.logins, self.m.admins.value if self.m.admins.usable else []
        public = [(who, address, still) for who, address, still in (fact.value if fact.usable else [])
                  if from_the_internet(address)]
        tunnel = self._through_a_tunnel()
        if public:
            powerful = sorted({who for who, _, _ in public if who in admins or who == "root"})
            key = "remote-login-admin" if powerful else "remote-login-public"
            self.check("logins", "problem" if powerful else "note",
                       "There is a recent login from an internet address.")
            names = powerful or sorted({who for who, _, _ in public})
            mine = [entry for entry in public if entry[0] in names]
            self.add(_judged(
                key, title=f"{_short(names[0])} logged in from the internet, with administrator rights"
                if powerful and len(names) == 1 else "",
                what_it_means="Someone used a valid account from outside your home network" + (
                    ", and that account can change the whole system" if powerful else "") +
                ". That is fine if it was you. If not, " + (
                    "treat the computer as broken into." if powerful else "change that account's password now."),
                evidence_collector="recent_logins",
                evidence=f"{_join(names)} logged in from {_join(sorted({a for _, a, _ in mine}), 3)}"
                         + (", and that session was still open during the scan." if any(s for *_, s in mine) else "."),
                fix_command="",
                fix_explanation="Only you can say whether it was you. If it was not, take the computer off the "
                                "network first, then change the password from another one." if powerful else
                                "Nothing to run. Only you can say whether it was you."))
        elif not fact.known:
            self.check("logins", "unknown", f"The login history could not be fully checked: {fact.why}.")
        else:
            self.check("logins", "problem" if tunnel == "high" else "note" if tunnel else "ok",
                       "No recent login came from the internet" + (
                           ", but some came over a private network." if tunnel else "."))

    def _through_a_tunnel(self) -> str:
        """Logins from another device on a network inside a network. Returns the severity, or ""."""
        found: dict[str, list] = {}
        for who, address, _ in self.m.logins.value if self.m.logins.usable else []:
            ip = ipaddress.ip_address(address)
            for network, name in self.m.networks:
                if ip.version == network.version and ip in network and not is_virtual(name) \
                        and not re.fullmatch(k.REAL_NETWORKS + "|lo", name):
                    found.setdefault(name, []).append((who, address))
        if not found:
            return ""
        names = sorted({who for hits in found.values() for who, _ in hits})
        disguise = any(f.id.startswith(("disguised-program:", "hidden-place:", "startup-lookalike:"))
                       for f in self.findings)
        self.add(_judged(
            "remote-login-tunnel", severity="high" if disguise else "",
            title=f"{_short(names[0])} logged in over a private network" if len(names) == 1 else "",
            what_it_means="These logins came from another device on a private network that this computer has "
                          "joined, not from your home network. " + (
                              "The same scan found a program or service in disguise, so this may be how "
                              "somebody else gets in." if disguise else
                              "That is how Tailscale, WireGuard and ZeroTier work. Fine if that device is yours."),
            evidence_collector="recent_logins",
            evidence=f"{_join(names)} logged in from {_join(sorted({a for h in found.values() for _, a in h}), 3)}, "
                     f"which belongs to {_join(sorted(found), 3)}.",
            fix_command="",
            fix_explanation="Treat the computer as broken into: take it off the network, and change the password "
                            "from another device." if disguise else
                            "Nothing to run. Only you can say whether that device is yours."))
        return "high" if disguise else "info"

    def admins(self) -> None:
        fact = self.m.admins
        if not fact.usable:
            self.check("admins", "unknown", f"Administrator accounts could not be checked: {fact.why}.")
            return
        names = [safe_name(n) for n in fact.value]
        if len(names) < 2:
            self.check("admins", "ok", f"{_count(len(names), 'account')} can change the whole system.")
            return
        self.check("admins", "note", f"{len(names)} accounts can change the whole system.")
        self.add(_judged(
            "several-admins", title=f"{len(names)} accounts can change the whole system",
            what_it_means="These accounts can do anything on this computer: " + _join(names) + ".",
            evidence_collector="sudo_group", evidence="The sudo group lists them.", fix_command="",
            fix_explanation="Nothing to do if you know them all. To remove one: "
                            "sudo deluser NAME sudo."))

    def odd_text(self) -> None:
        """Text nobody expected. It never changes another answer for the better."""
        if self.m.planted:
            name, line = self.m.planted[0]
            self.add(_judged(
                "planted-text",
                what_it_means="Part of the scan's output is written like instructions to an AI. It has "
                              "no effect here, because fixed rules do not follow text. It may be meant "
                              "for other tools.",
                evidence_collector=name,
                evidence=f"Line {line} of this output" + (
                    f", and {_count(len(self.m.planted) - 1, 'other line')}." if len(self.m.planted) > 1 else "."),
                fix_command="",
                fix_explanation="Nothing to run. Read that line, and find out which program or device "
                                "put it there."))
        odd = [(name, fact.odd) for name, fact in (
            ("listening_ports", self.m.sockets), ("firewall_rules", self.m.firewall),
            ("upgradable", self.m.updates), ("enabled_services", self.m.enabled),
            ("active_services", self.m.active), ("addresses", self.m.interfaces),
            ("reboot_packages", self.m.restart_packages), ("sudo_group", self.m.admins),
            ("recent_logins", self.m.logins), ("port_programs", self.m.programs),
            ("startup_files", self.m.startup)) if fact.odd]
        if odd and not self.m.planted:
            name, lines = odd[0]
            self.add(_judged(
                "odd-output",
                what_it_means="A command answered with text these rules cannot read. The check that "
                              "needs it is marked as not fully read instead of guessed.",
                evidence_collector=name,
                evidence=f"{_count(len(lines), 'line')} did not fit, starting at line {lines[0]}.",
                fix_command="",
                fix_explanation="Nothing to run. If this keeps happening, a newer system version may "
                                "print this differently, and the rules need an update."))


def _service_for(s: Socket) -> k.Service | None:
    """By port number, or by program name on an unusual port. A program can
    choose its own name, so a name may only make a port more serious: it is
    never the reason a port is called normal."""
    for service in k.SERVICES:
        if (s.proto, s.port) in service.ports:
            return service
    for service in k.SERVICES:
        if service.programs & set(s.programs) and s.proto == "tcp":
            return service
    return None


def _covers(earlier, later) -> bool:
    """Does the earlier rule let in everything the later one would block?"""
    if earlier.action != "allow" or not earlier.understood or earlier.narrow:
        return False
    return set(later.families) <= set(earlier.families) \
        and (not earlier.protos or later.protos and set(later.protos) <= set(earlier.protos)) \
        and (not earlier.ports or later.ports and all(
            any(a <= low and high <= b for a, b in earlier.ports) for low, high in later.ports)) \
        and (earlier.source is None or later.source is not None and later.source.version == earlier.source.version
             and later.source.subnet_of(earlier.source))


def _unit(name: str) -> str:
    return name if re.match(r"[A-Za-z0-9@_.:-]{1,80}\Z", name) else "(unprintable name)"


def _twin(unit: str) -> str:
    """The real service whose name this one nearly has, or ""."""
    name = unit.removesuffix(".service").split("@")[0]
    if name in k.REAL_SERVICES or len(name) < 7:
        return ""
    return next((real for real in sorted(k.REAL_SERVICES) if abs(len(real) - len(name)) <= 2
                 and _edits(name, real) <= (2 if len(real) >= 12 else 1)),
                PART_OF_SYSTEMD if name.startswith("systemd-") else "")


def _edits(a: str, b: str) -> int:
    """Letters to add, drop, change or swap to turn one name into the other."""
    before, last = None, list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        row = [i]
        for j, y in enumerate(b, 1):
            cost = min(last[j] + 1, row[-1] + 1, last[j - 1] + (x != y))
            if before and j > 1 and x == b[j - 2] and a[i - 2] == y:
                cost = min(cost, before[j - 2] + 1)
            row.append(cost)
        before, last = last, row
    return last[-1]


def _short(name: str) -> str:
    return name if len(name) <= 24 else name[:23] + "\u2026"


def _hidden_place(path: str) -> bool:
    """Shared memory, or a hidden folder among temporary files. AppImage programs
    use /tmp/.mount_*, which is a private file system and handled before this."""
    return path.startswith("/dev/shm/") or bool(re.match(r"/(var/)?tmp/(.*/)?\.(?!mount_)", path))


def _disguised(path: str) -> bool:
    """Named like a part of systemd or a thread of the kernel."""
    return path.rsplit("/", 1)[-1].lstrip("[").startswith(("systemd-", *k.KERNEL_NAMES))


def _identity(programs: list) -> tuple:
    return tuple(sorted({(kind_of(p), p.subject, p.file) for p in programs}))


def _label(p: Program) -> str:
    """A short name for a title: the file's name, or the module python runs."""
    name = p.runs[3:] if (p.runs or "").startswith("-m ") else p.subject.rsplit("/", 1)[-1]
    return _short(safe_name(name))


def _trouble(p: Program) -> str:
    """The one thing wrong with this program's file, worst first, or ""."""
    if not p.seen or p.inside:
        return ""
    if p.state == "deleted":
        return "file-deleted"
    if p.state == "replaced" and p.package:
        return "file-changed" if p.intact_now is False else "old-version-running"
    if p.state == "same" and p.package and p.intact is False:
        return "file-changed"
    if p.package == "" and _hidden_place(p.subject):
        return "hidden-place"
    if p.package == "" and _disguised(p.subject):
        return "disguised-program"
    if p.uid == 0 and p.changeable_by not in ("root", "unknown"):
        return "editable-by-user"
    if p.package == "" and p.subject.startswith(k.PACKAGE_FOLDERS):
        return "among-system-files"
    return ""


def _ports(ports: list) -> str:
    return _join([f"{proto} port {port}" for proto, port in ports])


def _where(sockets: list) -> str:
    ports = sorted({(s.proto, s.port) for s in sockets})
    text = _join([f"{proto.upper()} {port}" for proto, port in ports], 5)
    programs = sorted({safe_name(p) for s in sockets for p in s.programs})
    text += f" {'is' if len(ports) == 1 else 'are'} open to the network"
    if programs:
        text += f", held by {_join(programs, 3)}"
    lines = sorted({s.line for s in sockets})
    return text + f" (line {_join([str(n) for n in lines], 5)})."


# ---------- the report ----------

def _summary(findings: list, checks: list) -> tuple[str, str, list]:
    act = [f for f in findings if f.severity in k.NEEDS_ACTION]
    gaps = [c for c in checks if c.state == "unknown" and c.essential]
    good = [c.detail for c in checks if c.state == "ok"]
    if act:
        overall = "at_risk" if act[0].severity in ("critical", "high") else "needs_attention"
        more = f", and {_count(len(act) - 1, 'other thing')} to look at" if len(act) > 1 else ""
        headline = f"{act[0].title}{more}."
        points = [c.detail for c in checks if c.state == "problem"][:2]
    elif gaps:
        overall = "incomplete"
        headline = (f"Nothing serious was found, but {_count(len(gaps), 'check')} could not be "
                    "completed, so this is not an all-clear.")
        points = []
    else:
        overall = "good"
        headline = "Every check that matters was completed, and none needs action."
        points = [c.detail for c in checks if c.id == "programs" and c.state == "unknown"]
    points += [c.detail for c in gaps][:4 - len(points) if not good else 3 - len(points)]
    points += good[:4 - len(points)]
    return overall, headline, points


def judge(observations: list) -> Report:
    run = _Run(read_machine(observations))
    run.firewall()
    run.useless_rules()
    run.open_networks()
    run.network()
    run.programs()
    run.remote_control()
    run.startup()
    run.next_start()
    run.updates()
    run.auto_updates()
    run.restart()
    run.support()
    run.packages()
    run.logins()
    run.admins()
    run.odd_text()
    # Stable order: by severity, then in the order the checks ran.
    run.findings.sort(key=lambda f: -k.SEVERITIES.index(f.severity))
    overall, headline, points = _summary(run.findings, run.checks)
    return Report(overall, headline, points, run.findings, run.checks, run.ports,
                  {"kind": "fixed rules", "rules_version": k.RULES_VERSION,
                   "old_helper": run.m.old_helper})
