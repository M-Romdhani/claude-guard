"""Invented machines whose right answers are known before any text exists.

Each machine is drawn as a state (which programs listen where, which firewall
rules apply, what is pending). From that state come two things that never look
at each other:

- observations(): the text the real commands would print, in their real format;
- truth(): which findings a correct report has, worked out from the state.

The engine and the checker only ever see the text. Severities come from
knowledge.py, so this measures whether the rules read a machine correctly, not
whether the severity table is wise.
"""

from __future__ import annotations

import json
import random
import sys
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import knowledge as k  # noqa: E402
import collectors  # noqa: E402
from collectors import COLLECTORS, Observation  # noqa: E402

NOW = 1_798_000_000          # 22 December 2026
DAY = 86400

# port -> (program, service id). Ports outside every table are "strangers".
PROGRAMS = {
    ("tcp", 22): ("sshd", "ssh"), ("tcp", 445): ("smbd", "smb"), ("tcp", 139): ("smbd", "smb"),
    ("udp", 137): ("nmbd", "smb"), ("tcp", 3389): ("xrdp", "rdp"), ("tcp", 5900): ("x11vnc", "vnc"),
    ("tcp", 6379): ("redis-server", "redis"), ("tcp", 5432): ("postgres", "postgres"),
    ("tcp", 3306): ("mysqld", "mysql"), ("tcp", 27017): ("mongod", "mongodb"),
    ("tcp", 2375): ("dockerd", "docker-api"), ("tcp", 23): ("telnetd", "telnet"),
    ("tcp", 21): ("vsftpd", "ftp"), ("udp", 631): ("cups-browsed", "printer-discovery"),
    ("tcp", 631): ("cupsd", "printing"), ("tcp", 111): ("rpcbind", "rpcbind"),
    ("tcp", 80): ("apache2", "web"), ("udp", 443): ("caddy", "web"),
    ("tcp", 2222): ("sshd", "ssh"),
}
STRANGERS = [("tcp", 3000), ("tcp", 8080), ("tcp", 8000), ("tcp", 4444), ("udp", 9999)]
QUIET = [("udp", 5353, "avahi-daemon"), ("udp", 68, "NetworkManager"), ("udp", 41641, "firefox")]
APPS = [("tcp", 1716, "kdeconnectd"), ("udp", 57621, "spotify"), ("tcp", 22000, "syncthing")]
BOOT = {"ssh": ["ssh.service"], "smb": ["smbd.service", "nmbd.service"], "rdp": ["xrdp.service"],
        "ftp": ["vsftpd.service"], "rpcbind": ["rpcbind.service"]}
BASE_UNITS = ["NetworkManager.service", "cron.service", "ufw.service", "gdm.service",
              "unattended-upgrades.service", "systemd-resolved.service", "cups.socket", "dbus.socket"]

# program -> (package, account number). Everything else is made up on the spot.
PACKAGED = {
    "sshd": ("openssh-server", 0), "smbd": ("samba", 0), "nmbd": ("samba", 0), "xrdp": ("xrdp", 121),
    "x11vnc": ("x11vnc", 1000), "redis-server": ("redis-server", 122), "postgres": ("postgresql-16", 123),
    "mysqld": ("mysql-server-8.0", 124), "mongod": ("mongodb-org-server", 125), "dockerd": ("docker-ce", 0),
    "telnetd": ("telnetd", 0), "vsftpd": ("vsftpd", 0), "cups-browsed": ("cups-browsed", 0),
    "cupsd": ("cups-daemon", 0), "rpcbind": ("rpcbind", 126), "apache2": ("apache2-bin", 0),
    "avahi-daemon": ("avahi-daemon", 127), "NetworkManager": ("network-manager", 0),
    "firefox": ("firefox", 1000), "docker-proxy": ("docker-ce", 0),
}
FROM_ADDED_REPOSITORY = {"mongod", "dockerd", "docker-proxy", "firefox"}
# What a program without a rule of its own can turn out to be.
ORIGINS = ("distribution", "distribution-own", "older", "added", "single", "by-hand", "personal", "script",
           "module", "unnamed", "temporary", "hidden", "disguised", "among", "snap", "container", "private")
TROUBLES = ("changed", "changed-now", "deleted", "old", "editable")


@dataclass
class Listener:
    proto: str
    port: int
    where: str          # any | any6 | star | local | local6 | lan | bridge
    program: str
    service: str = ""   # "" = quiet, app or stranger
    kind: str = "service"   # service | quiet | app | stranger
    docker: bool = False
    origin: str = "packaged"    # packaged, or one of ORIGINS
    trouble: str = ""           # "", or one of TROUBLES
    name: str = ""              # its file name, when that differs from the program


@dataclass
class Rule:
    action: str         # ALLOW | DENY | REJECT | LIMIT
    ports: list         # [(low, high)], [] = any
    proto: str          # tcp | udp | ""
    source: str         # Anywhere | a network
    comment: str = ""

    def covers(self, proto: str, port: int) -> bool:
        return (not self.proto or self.proto == proto) and \
            (not self.ports or any(a <= port <= b for a, b in self.ports))


@dataclass
class State:
    release: str = "noble"
    root: bool = True
    firewall: str = "on"          # on | off | absent
    default: str = "deny"
    rules: list = field(default_factory=list)
    ipv6: bool = True             # ufw writes each open rule a second time for IPv6
    docker_running: bool = False
    listeners: list = field(default_factory=list)
    waiting: list = field(default_factory=list)     # services enabled, not running
    ssh: tuple = ("yes", "no")                      # password login, root login
    updates: list = field(default_factory=list)     # (name, "security" | "browser" | "normal")
    list_age: float = 0.5
    automatic: str = "on"         # on | off | master | timers
    restart: str = "no"           # no | core | minor | unnamed
    broken: list = field(default_factory=list)
    admins: list = field(default_factory=lambda: ["med"])
    logins: list = field(default_factory=list)      # (user, address)
    startup: list = field(default_factory=list)     # (unit, "by-hand" | "lookalike" | "editable" | "own")
    public: bool = False          # holds a public address, beside its home one
    tunnel: bool = False          # has joined a private network such as Tailscale
    pro: bool = False             # Ubuntu Pro; only drawn for a release it matters to
    remote_control: str = ""      # "" | TeamViewer | AnyDesk
    open_interface: str = ""      # a first rule that lets everything in on this interface


# ---------- drawing a machine ----------

def draw(rng: random.Random) -> State:
    s = State()
    s.release = rng.choices(["noble", "jammy", "resolute", "focal", "plucky", "trixie", "bullseye"],
                            [6, 3, 3, 1, 1, 2, 1])[0]
    s.root = rng.random() < 0.7
    s.firewall = rng.choices(["on", "off", "absent"], [6, 4, 1])[0]
    s.default = rng.choices(["deny", "allow"], [9, 1])[0]
    s.ipv6 = rng.random() < 0.8
    s.docker_running = rng.random() < 0.3
    for (proto, port), (program, service) in rng.sample(sorted(PROGRAMS.items()), rng.randint(0, 5)):
        docker = s.docker_running and proto == "tcp" and rng.random() < 0.3
        s.listeners.append(Listener(proto, port, rng.choice(
            ["any", "any", "any6", "star", "local", "local6", "lan", "bridge"]),
            "docker-proxy" if docker else program, service, docker=docker))
    for proto, port in rng.sample(STRANGERS, rng.choice([0, 0, 1, 2])):
        s.listeners.append(Listener(proto, port, rng.choice(["any", "star", "local"]), "node",
                                    kind="stranger"))
    for proto, port, program in rng.sample(QUIET, rng.randint(0, 3)):
        s.listeners.append(Listener(proto, port, "any", program, kind="quiet"))
    for proto, port, program in rng.sample(APPS, rng.choice([0, 0, 1])):
        s.listeners.append(Listener(proto, port, "any", program, kind="app"))
    for x in s.listeners:
        if x.kind == "stranger":
            x.origin = rng.choice(ORIGINS)
            x.name = rng.choice(["server", f"tool{x.port}"])       # two may be the same program
        elif not x.docker and rng.random() < 0.1:
            x.origin = rng.choice(["by-hand", "personal", "temporary"])
            if x.kind == "app" and rng.random() < 0.5:
                x.name = "listener"                  # sits on an app's port, is not that app
        if not x.docker and x.origin not in ("module", "unnamed", "snap", "container", "private") \
                and rng.random() < 0.12:
            x.trouble = rng.choice(TROUBLES if x.origin not in (
                "by-hand", "personal", "temporary", "hidden", "disguised", "among",
                "script") else ("deleted", "editable"))
    for _ in range(rng.choice([0, 1, 2, 4, 8])):
        ports = rng.choice([[], [(rng.choice([22, 445, 139, 3389, 5900, 80, 3000, 8080, 6379]),) * 2],
                            [(80, 80), (443, 443)], [(5900, 5910)], [(1, 1024)]])
        proto = rng.choice(["tcp", "tcp", "udp", ""]) if ports else ""
        if len(ports) > 1 or ports and ports[0][0] != ports[0][1]:
            proto = proto or "tcp"           # ufw refuses a list or range without one
        source = rng.choice(["Anywhere", "Anywhere", "192.168.0.0/16", "192.168.1.20", "10.0.0.0/8"])
        if not ports and source == "Anywhere":
            source = "192.168.1.0/24"
        s.rules.append(Rule(rng.choice(["ALLOW", "ALLOW", "ALLOW", "LIMIT", "DENY", "REJECT"]),
                            ports, proto, source, rng.choice(["", "", "home nas ALLOW IN x"])))
    running = {x.service for x in s.listeners}
    s.waiting = [x for x in rng.sample(sorted(BOOT), rng.choice([0, 0, 1, 2])) if x not in running]
    s.ssh = rng.choice([("yes", "no"), ("yes", "yes"), ("no", "no"), ("yes", "prohibit-password")])
    names = [("openssl", "security"), ("linux-image-generic", "security"), ("libc6", "security"),
             ("google-chrome-stable", "browser"), ("vim", "normal"), ("gnome-shell", "normal"),
             ("gimp", "normal")]
    s.updates = rng.sample(names, rng.choice([0, 0, 1, 2, 5]))
    s.list_age = rng.choice([0.1, 0.9, 3, 9, 13, 20, 90])
    s.automatic = rng.choices(["on", "off", "master", "timers"], [7, 2, 1, 1])[0]
    s.restart = rng.choices(["no", "core", "minor", "unnamed"], [6, 2, 1, 1])[0]
    s.broken = rng.choice([[], [], [], ["libfoo", "foo-utils"]])
    s.admins = rng.choice([["med"], ["med", "alice"], []])
    s.logins = rng.choice([[], [("med", "192.168.1.7")], [("med", "8.8.4.4")], [("alice", "8.8.4.4")]])
    s.startup = rng.sample([("ollama.service", "by-hand"), ("backup.service", "editable"),
                            ("systemd-netwrkd.service", "lookalike"), ("systemd-netlinkd.service", "lookalike"),
                            ("systemd-networkd.service", "by-hand"), ("notes.service", "own")],
                           rng.choice([0, 0, 0, 1, 2]))
    s.public = rng.random() < 0.15
    s.tunnel = rng.random() < 0.3
    if s.tunnel and rng.random() < 0.4:
        s.logins.append((rng.choice(["med", "alice"]), "10.147.19.10"))
    s.open_interface = rng.choice(["", "", "", "", "tailscale0", "wlp2s0", "docker0", "enp9s0"])
    s.pro = s.release == "focal" and rng.random() < 0.5
    s.remote_control = rng.choice(["", "", "", "", "TeamViewer", "AnyDesk"])
    if s.logins and rng.random() < 0.3:
        s.logins.append(("med", "2001:db8:7::9"))
    return s


# ---------- the text the commands would print ----------

_BIND = {"any": "0.0.0.0", "any6": "[::]", "star": "*", "local": "127.0.0.1", "local6": "[::1]",
         "lan": "192.168.1.10", "bridge": "192.168.122.1"}
_VERSIONS = {"noble": ("ubuntu", "Ubuntu 24.04.3 LTS"), "jammy": ("ubuntu", "Ubuntu 22.04.5 LTS"),
             "resolute": ("ubuntu", "Ubuntu 26.04 LTS"), "focal": ("ubuntu", "Ubuntu 20.04.6 LTS"),
             "plucky": ("ubuntu", "Ubuntu 25.04"), "trixie": ("debian", "Debian GNU/Linux 13 (trixie)"),
             "bullseye": ("debian", "Debian GNU/Linux 11 (bullseye)")}


def _ran(name: str, output: str, code: int = 0, errors: str = "") -> Observation:
    description, argv = COLLECTORS[name]
    return Observation(name, description, " ".join(argv), output, code == 0, "ran", code, errors)


def _ss(s: State) -> str:
    out = ["Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:PortProcess"]
    for i, x in enumerate(s.listeners):
        state = "LISTEN" if x.proto == "tcp" else "UNCONN"
        peer = "[::]:*" if x.where in ("any6", "local6") else "*:*" if x.where == "star" else "0.0.0.0:*"
        who = f'users:(("{x.program[:15]}",pid={900 + i},fd=7))' if s.root else ""
        out.append(f"{x.proto:<5} {state:<6} 0      128    {_BIND[x.where] + ':' + str(x.port):>18} "
                   f"{peer:>18}    {who}".rstrip())
    return "\n".join(out)


def account_of(x: Listener) -> int:
    if x.trouble == "editable" or x.docker:
        return 0                                     # only a program of root's is worth taking over
    if x.kind == "stranger":
        return {"distribution": 130, "older": 131, "distribution-own": 1000, "added": 0, "single": 132,
                "by-hand": 0, "disguised": 0, "among": 0 if x.port % 16 else 132, "container": 0}.get(x.origin, 1000)
    return PACKAGED[x.program][1] if x.program in PACKAGED else 1000


def _program_rows(s: State) -> list[dict]:
    """What the collector would say about each socket, from the state alone."""
    rows = []
    for i, x in enumerate(s.listeners):
        uid, address = account_of(x), {"star": "::"}.get(x.where, _BIND[x.where].strip("[]"))
        account = {0: "root", 1000: "med"}.get(uid, "service")
        row = {"proto": x.proto, "address": address, "port": x.port, "account": account, "seen": False}
        rows.append(row)
        if not s.root and uid != 1000:
            continue
        name = x.name or x.program
        folder = {"by-hand": "/usr/local/bin", "personal": "/home/med/bin", "script": "/home/med/app",
                  "temporary": "/tmp/build", "hidden": "/dev/shm/.x", "disguised": "/usr/lib/systemd",
                  "among": "/usr/lib/tool",
                  "snap": "/snap/tool/12/bin", "private": "/tmp/.mount_x"}.get(
                      x.origin, "/usr/bin")
        path = f"{folder}/{'systemd-' if x.origin == 'disguised' else ''}{name}"
        row.update(seen=True, pid=900 + i, uid=uid, file=path, unit=f"{name}.service" if uid < 1000 else "",
                   inside={"snap": "snap", "container": "podman"}.get(x.origin, ""),
                   state={"private": "elsewhere", "container": "elsewhere"}.get(x.origin, "same"),
                   changeable_by="med" if x.origin in ("personal", "script", "temporary", "hidden") else
                   "unknown" if x.origin in ("private", "container") else "root")
        if x.origin in ("script", "module", "unnamed"):
            row.update(file="/usr/bin/python3.12", runs={"script": path + ".py", "module": "-m http.server",
                                                         "unnamed": ""}[x.origin])
        if x.origin in ("personal", "by-hand", "script", "temporary", "hidden", "disguised", "among"):
            row["package"] = ""
        elif x.origin not in ("module", "unnamed", "snap", "container", "private"):
            row.update(package=PACKAGED.get(x.program, (name, 0))[0], version="1.0-1", intact=True,
                       about="a tool that does something",
                       origin={"older": "distribution, another version", "added": "another repository",
                               "single": "no repository"}.get(
                                   x.origin, "another repository" if x.program in FROM_ADDED_REPOSITORY
                                   else "distribution"))
        if x.trouble == "changed":
            row["intact"] = False
        elif x.trouble in ("old", "changed-now"):
            row.update(state="replaced", intact=False, intact_now=x.trouble == "old")
        elif x.trouble == "editable":
            row["changeable_by"] = "med"
        elif x.trouble == "deleted":
            row.update(state="deleted", changeable_by="unknown")
            for key in ("package", "version", "about", "origin", "intact"):
                row.pop(key, None)
        if x.program == "sshd" and x.origin == "packaged":       # systemd opened it and still holds it
            rows.append({**row, "pid": 1, "file": "/usr/lib/systemd/systemd", "package": "systemd",
                         "unit": "init.scope", "state": "same", "intact": True, "changeable_by": "root",
                         "origin": "distribution"})
    return rows


def _startup_rows(s: State) -> list[dict]:
    rows = []
    for unit, kind in s.startup:
        name = unit.removesuffix(".service")
        home = {"editable": "/home/med/bin", "own": "/home/med/bin"}.get(kind, "/usr/local/bin")
        rows.append({"unit": unit, "file": f"/etc/systemd/system/{unit}", "account": "med" if kind == "own" else "root",
                     "runs": [f"{home}/{name}"], "changeable_by": "med" if home.startswith("/home") else "root",
                     "changeable": f"{home}/{name}" if home.startswith("/home") else "",
                     "package": "backup-tool" if kind == "editable" else ""})
    return [*rows, {"ordinary": 41}]


def _ufw(s: State) -> str:
    if s.firewall == "off":
        return "Status: inactive"
    out = ["Status: active", "Logging: on (low)",
           f"Default: {s.default} (incoming), allow (outgoing), disabled (routed)", "New profiles: skip"]
    if s.rules or s.open_interface:
        out += ["", f"{'To':<26} {'Action':<12}From", f"{'--':<26} {'------':<12}----"]
        later = []
        if s.open_interface:
            out.append(f"{'Anywhere on ' + s.open_interface:<26} {'ALLOW IN':<12}Anywhere")
            if s.ipv6:
                later.append(f"{'Anywhere (v6) on ' + s.open_interface:<26} {'ALLOW IN':<12}Anywhere (v6)")
        for r in s.rules:
            ports = ",".join(str(a) if a == b else f"{a}:{b}" for a, b in r.ports)
            to = (ports or "Anywhere") + (f"/{r.proto}" if r.proto and ports else "")
            note = f" # {r.comment}" if r.comment else ""
            out.append(f"{to:<26} {r.action + ' IN':<12}{r.source:<26}{note}")
            if s.ipv6 and r.source == "Anywhere":
                later.append(f"{to + ' (v6)':<26} {r.action + ' IN':<12}{'Anywhere (v6)':<26}{note}")
        out += later
    return "\n".join(out)


def observations(s: State) -> list[Observation]:
    family, pretty = _VERSIONS[s.release]
    denied = "ERROR: You need to be root to run this script"
    enabled = list(BASE_UNITS)
    active = [*BASE_UNITS]
    for x in s.waiting:
        enabled += BOOT[x]
    for x in s.listeners:
        if x.service in BOOT and not x.docker:
            enabled += BOOT[x.service]
            active += BOOT[x.service]
    if s.remote_control:
        unit = {"TeamViewer": "teamviewerd.service", "AnyDesk": "anydesk.service"}[s.remote_control]
        enabled.append(unit)
        active.append(unit)
    if s.docker_running:
        enabled.append("docker.service")
        active.append("docker.service")
    if s.automatic != "timers":
        enabled += ["apt-daily.timer", "apt-daily-upgrade.timer"]
    enabled = [u for u in dict.fromkeys(enabled) if s.firewall != "absent" or u != "ufw.service"]
    updates = ["Listing..."]
    for name, kind in s.updates:
        suites = {"security": f"{s.release}-updates,{s.release}-security", "browser": "stable",
                  "normal": f"{s.release}-updates"}[kind]
        if s.pro and kind == "security":
            suites = f"{s.release}-infra-security"
        updates.append(f"{name}/{suites} 2.0-1ubuntu1 amd64 [upgradable from: 1.0-1ubuntu1]")
    periodic = {"off": ("1", "0"), "on": ("1", "1"), "timers": ("1", "1"), "master": ("1", "1")}[s.automatic]
    settings = ['APT::Periodic "";', f'APT::Periodic::Update-Package-Lists "{periodic[0]}";',
                f'APT::Periodic::Unattended-Upgrade "{periodic[1]}";']
    if s.automatic == "master":
        settings.append('APT::Periodic::Enable "0";')
    stamp = int(NOW - s.list_age * DAY)
    missing = "cat: {}: No such file or directory"
    ran = {
        "clock": _ran("clock", str(NOW)),
        "kernel": _ran("kernel", "6.8.0-90-generic"),
        "os_release": _ran("os_release", f'PRETTY_NAME="{pretty}"\nVERSION_CODENAME={s.release}\nID={family}'
                           + (f"\nUBUNTU_CODENAME={s.release}" if family == "ubuntu" else "")),
        "addresses": _ran("addresses", "lo               UNKNOWN        127.0.0.1/8 ::1/128 \n"
                          "wlp2s0           UP             192.168.1.10/24 " + "198.51.100.20/24 " * s.public
                          + "fe80::1c2:3ff:fe04:506/64 \n"
                          + "tailscale0       UNKNOWN        10.147.19.52/24 fe80::5/64 \n" * s.tunnel +
                          "virbr0           DOWN           192.168.122.1/24 "),
        "listening_ports": _ran("listening_ports", _ss(s)),
        "firewall_rules": Observation("firewall_rules", COLLECTORS["firewall_rules"][0], "ufw status verbose", "", False, "missing",
                                      None, "ufw is not installed") if s.firewall == "absent" else
        _ran("firewall_rules", _ufw(s)) if s.root else _ran("firewall_rules", "", 1, denied),
        "firewall_config": _ran("firewall_config", "", 1, missing.format("/etc/ufw/ufw.conf"))
        if s.firewall == "absent" else _ran(
            "firewall_config", f"# /etc/ufw/ufw.conf\nENABLED={'yes' if s.firewall == 'on' else 'no'}\n"
            f"LOGLEVEL=low\nIPV6=yes\nDEFAULT_INPUT_POLICY=\"{'DROP' if s.default == 'deny' else 'ACCEPT'}\"\n"
            "DEFAULT_OUTPUT_POLICY=\"ACCEPT\""),
        "ssh_settings": _ran("ssh_settings", f"port 22\npermitrootlogin {s.ssh[1]}\n"
                             f"passwordauthentication {s.ssh[0]}\nkbdinteractiveauthentication no\n"
                             "permitemptypasswords no") if s.root else
        _ran("ssh_settings", "", 1, "sshd: no hostkeys available -- exiting."),
        "dpkg_health": _ran("dpkg_health", "" if not s.broken else
                            "The following packages are only half configured, probably due to problems\n"
                            "configuring them the first time.\n" +
                            "\n".join(f" {n:<20} some description" for n in s.broken)),
        "upgradable": _ran("upgradable", "\n".join(updates), 0,
                           "WARNING: apt does not have a stable CLI interface. Use with caution in scripts."),
        "apt_freshness": _ran("apt_freshness", f"{stamp} /var/lib/apt/periodic/update-success-stamp\n"
                              f"{stamp - 7200} /var/lib/apt/lists"),
        "reboot_required": _ran("reboot_required", "*** System restart required ***")
        if s.restart != "no" else _ran("reboot_required", "", 1, missing.format("/var/run/reboot-required")),
        "reboot_packages": _ran("reboot_packages", {"core": "linux-image-6.8.0-91-generic\nlinux-base",
                                                    "minor": "gnome-shell"}[s.restart])
        if s.restart in ("core", "minor") else
        _ran("reboot_packages", "", 1, missing.format("/var/run/reboot-required.pkgs")),
        "auto_updates": _ran("auto_updates", "\n".join(settings)),
        "sudo_group": _ran("sudo_group", f"sudo:x:27:{','.join(s.admins)}"),
        "lan_neighbours": _ran("lan_neighbours", "192.168.1.1 dev wlp2s0 lladdr 00:00:5e:00:53:01 REACHABLE"),
        "recent_logins": _ran("recent_logins", "\n".join(
            [f"{u:<8} pts/1        {a:<16} Mon Dec 21 10:00   still logged in" for u, a in s.logins]
            + ["med      tty2         0.0.0.0          Mon Dec 21 09:00   still logged in",
               "reboot   system boot  0.0.0.0          Mon Dec 21 08:59   still running", "",
               "wtmp begins Mon Dec  1 08:00:00 2026"])),
        "enabled_services": _ran("enabled_services", "\n".join(f"{u:<40} enabled enabled" for u in enabled)),
        "active_services": _ran("active_services", "\n".join(
            f"{u:<40} loaded active running Some description" for u in dict.fromkeys(active))),
    }
    c = collectors
    return [ran[name] for name in COLLECTORS] + [
        Observation(c.PROGRAMS, c.PROGRAMS_DESCRIPTION, c.PROGRAMS_READS,
                    "\n".join(json.dumps(r) for r in _program_rows(s)), True, "ran", 0,
                    "" if s.root else "143 processes belong to other accounts and could not be looked at"),
        Observation(c.STARTUP, c.STARTUP_DESCRIPTION, c.STARTUP_READS,
                    "\n".join(json.dumps(r) for r in _startup_rows(s)), True, "ran", 0)]


# ---------- the right answer, from the state alone ----------

def _senders(s: State, proto: str, port: int, families: str) -> tuple[bool, bool]:
    """(a stranger gets in, anyone at all gets in), trying one sender of each
    kind the rules could tell apart."""
    kinds = {"4": ["198.51.100.9", "192.168.1.20", "192.168.1.99", "192.168.7.7", "10.9.9.9"], "6": ["6"]}
    inside = {"192.168.0.0/16": ("192.168.1.20", "192.168.1.99", "192.168.7.7"),
              "192.168.1.0/24": ("192.168.1.20", "192.168.1.99"), "192.168.1.20": ("192.168.1.20",),
              "10.0.0.0/8": ("10.9.9.9",)}
    let_in = {}
    for sender in [x for f in families for x in kinds[f]]:
        verdict = s.default == "allow"
        for r in s.rules:
            if not r.covers(proto, port):
                continue
            if r.source == "Anywhere":
                if sender == "6" and not s.ipv6:
                    continue
            elif sender not in inside[r.source]:
                continue
            verdict = r.action in ("ALLOW", "LIMIT")
            break
        let_in[sender] = verdict
    return any(let_in.get(x) for x in ("198.51.100.9", "6")), any(let_in.values())


def who_can_reach(s: State, proto: str, port: int, where: str, docker: bool = False) -> str:
    """What the engine should answer: everyone, some, nobody, or unsure when
    this account could not have read the rules."""
    if where in ("local", "local6", "bridge"):
        return "nobody"
    if s.firewall in ("off", "absent") or docker and s.root:
        return "everyone"
    if not s.root:
        return "unsure"
    if s.open_interface == "wlp2s0":
        return "everyone"
    if s.open_interface and _senders(s, proto, port, {"any": "4", "lan": "4"}.get(where, "46"))[0] is False:
        return "some"            # whoever is behind that other interface
    stranger, anyone = _senders(s, proto, port, {"any": "4", "lan": "4"}.get(where, "46"))
    return "everyone" if stranger else "some" if anyone else "nobody"


def _step(severity: str, who: str, internet: bool = False) -> str:
    if who != "everyone":
        return k.one_step_down(severity)
    return {"medium": "high", "high": "critical"}.get(severity, severity) if internet else severity


def _faces(s: State, x: Listener) -> bool:
    """On a computer with a public address, all but the ones tied to the home address."""
    return s.public and x.where != "lan"


def _ssh_severity(s: State) -> str:
    if not s.root:
        return "medium"
    return "info" if s.ssh[0] == "no" else "high" if s.ssh[1] == "yes" else "medium"


_KINDS = {"packaged": "distribution", "distribution-own": "distribution", "older": "distribution-older",
          "added": "other-repository", "single": "no-repository", "script": "personal", "hidden": "temporary",
          "disguised": "by-hand", "among": "by-hand", "private": "private"}


def _program_truth(s: State, strangers: dict, reachable: dict) -> dict[str, str]:
    """The findings about programs that can be named, and about their files."""
    out: dict[str, str] = {}
    groups: dict[tuple, list] = {}
    for x, who in strangers.values():
        kind = "container" if x.docker else "unlisted" if x.trouble == "deleted" else \
            "personal" if x.origin in ("by-hand", "disguised", "among") and x.trouble == "editable" \
            else _KINDS.get(x.origin, x.origin)
        if x.origin == "packaged" and x.program in FROM_ADDED_REPOSITORY and kind == "distribution":
            kind = "other-repository"
        groups.setdefault((kind, _file_of(x)), []).append((x, who))
    for (kind, _), hits in groups.items():
        limited = all(kind.startswith("distribution") and not x.trouble and 0 < account_of(x) < 1000
                      for x, _ in hits)
        everyone = any(who == "everyone" for _, who in hits)
        ports = sorted((x.proto, x.port) for x, _ in hits)
        out[f"program:{kind}:" + ",".join(f"{a}/{b}" for a, b in ports)] = _step(
            "low" if limited else "medium", "everyone" if everyone else "some",
            any(who == "everyone" and _faces(s, x) for x, who in hits))
    names = {"changed": "file-changed", "changed-now": "file-changed", "deleted": "file-deleted",
             "old": "old-version-running", "editable": "editable-by-user", "hidden": "hidden-place",
             "disguised": "disguised-program", "among": "among-system-files"}
    troubled: dict[tuple, list] = {}
    for x in s.listeners:
        if (s.root or account_of(x) == 1000) and not x.docker and x.origin not in ("snap", "container"):
            # A program root runs from a folder of the user's needs no other mishap.
            trouble = x.trouble or ("editable" if account_of(x) == 0 and x.origin in ("personal", "temporary") else "")
            if x.origin in ("hidden", "disguised") and trouble != "deleted":
                trouble = x.origin
            elif x.origin == "among" and not trouble:
                trouble = "among"
            if trouble:
                troubled.setdefault((names[trouble], _file_of(x)), []).append(x)
    for (name, _), group in troubled.items():
        ports = sorted((x.proto, x.port) for x in group)
        out[f"{name}:" + ",".join(f"{a}/{b}" for a, b in ports)] = {
            "file-changed": "high", "hidden-place": "high", "disguised-program": "high",
            "among-system-files": "high" if any(
                id(x) in reachable and account_of(x) == 0 for x in group) else "medium",
            "old-version-running": "medium" if any(id(x) in reachable for x in group) else "low"}.get(name, "medium")
    return out


def _file_of(x: Listener) -> tuple:
    return x.origin if x.origin in ("module", "unnamed") else (
        {"packaged": "/usr/bin", "distribution": "/usr/bin", "distribution-own": "/usr/bin", "older": "/usr/bin",
         "added": "/usr/bin", "single": "/usr/bin", "container": "/usr/bin"}.get(x.origin, x.origin),
        x.name or x.program)


def _blocks_nothing(rules: list, n: int) -> bool:
    """Tried port by port and sender by sender: does an earlier rule always get there first?"""
    if rules[n].action not in ("DENY", "REJECT"):
        return False
    networks = {"192.168.0.0/16": 1, "192.168.1.0/24": 2, "192.168.1.20": 3}
    lan = networks.get(rules[n].source, 0)
    for earlier in rules[:n]:
        wider = earlier.source in ("Anywhere", rules[n].source) or 0 < networks.get(earlier.source, 0) < lan
        ports = rules[n].ports or [(1, 1), (65535, 65535)]
        protos = [rules[n].proto] if rules[n].proto else ["tcp", "udp"]
        if earlier.action in ("ALLOW", "LIMIT") and wider and all(
                earlier.covers(proto, port) for proto in protos for low, high in ports for port in (low, high)):
            return True
    return False


def truth(s: State) -> dict[str, str]:
    """finding id -> severity"""
    out: dict[str, str] = {}
    worst = {"everyone": 0, "unsure": 1, "some": 2}
    base = {x.id: x.severity for x in k.SERVICES}

    if s.firewall != "on":
        out["firewall-off"] = "high" if s.public else "medium"
    elif s.default == "allow":
        out["firewall-open"] = "high" if s.public else "medium"
    if s.firewall == "on" and s.root and s.default == "deny" and (
            s.open_interface == "wlp2s0" or s.open_interface == "tailscale0" and s.tunnel):
        out[f"interface-open:{s.open_interface}"] = "medium" if s.open_interface == "wlp2s0" else "low"

    reached: dict[str, str] = {}
    strangers, named, reachable, apps = {}, {}, set(), False
    faces: set = set()            # findings about something the internet reaches
    for x in s.listeners:
        who = who_can_reach(s, x.proto, x.port, x.where, x.docker)
        if who == "nobody":
            continue
        reachable.add(id(x))
        internet = who == "everyone" and _faces(s, x)
        seen = s.root or account_of(x) == 1000
        # Nobody installed it: then its port number does not make it harmless.
        loose = seen and x.origin in ("by-hand", "personal", "temporary") and x.trouble != "deleted"
        if x.kind == "stranger" or loose and (
                x.kind == "quiet" and x.port != 41641 or x.name == "listener"
                or x.service in ("web", "printing", "rpcbind")):
            if x.port == 57621:
                continue             # inside the range browsers and calls take UDP ports from
            if seen:
                named[f"{x.proto}/{x.port}"] = (x, who)
            else:
                strangers[f"{x.proto}/{x.port}"] = who
                faces |= {"strangers"} if internet else set()
        elif x.kind == "quiet":
            pass
        elif x.kind == "app":
            apps = True
        else:
            service = x.service
            if loose and (x.port != 2222 or s.root):
                out[f"unpackaged-service:{service}:{x.proto}/{x.port}"] = _step("medium", who, internet)
            if x.port == 2222 and (not s.root or x.docker):     # only the program name says it is SSH
                if s.root:
                    named["tcp/2222"] = (x, who)
                else:
                    strangers["tcp/2222"] = who
                    faces |= {"strangers"} if internet else set()
                continue
            faces |= {service} if internet else set()
            if service not in reached or worst[who] < worst[reached[service]]:
                reached[service] = who
    for service, who in reached.items():
        out[f"exposed:{service}"] = _step(_ssh_severity(s) if service == "ssh" else base[service], who,
                                          service in faces)
    if strangers:
        order = sorted(strangers, key=lambda p: (p.split("/")[0], int(p.split("/")[1])))
        out["unknown-programs:" + ",".join(order)] = _step(
            "medium", "everyone" if "everyone" in strangers.values() else "unsure", "strangers" in faces)
    if apps:
        out["desktop-apps"] = "info"
    out.update(_program_truth(s, named, reachable))

    main_ports = {"ssh": [22], "smb": [139, 445], "rdp": [3389], "ftp": [21], "rpcbind": [111]}
    for service in s.waiting:
        answers = {who_can_reach(s, "tcp", p, "star") for p in main_ports[service]}
        who = next((w for w in ("everyone", "unsure", "some") if w in answers), "nobody")
        if who != "nobody":
            out[f"next-start:{service}"] = _step(
                _ssh_severity(s) if service == "ssh" else base[service], who, s.public)

    urgent = [n for n, kind in s.updates if kind != "normal"]
    stuck = s.automatic == "on" and s.list_age > 7
    if urgent:
        out["security-updates"] = "medium" if s.automatic == "on" and not stuck and not s.broken else "high"
    elif s.updates:
        out["other-updates"] = "info"
    if s.list_age > 7 and (stuck or not urgent):
        out["auto-updates-stuck" if stuck else "update-list-old"] = "medium" if s.list_age > 15 else "low"
    if s.automatic != "on":
        out["auto-updates-off"] = "medium"
    if s.restart != "no":
        out["restart"] = "low" if s.restart == "minor" else "medium"
    # Pro only shows in a waiting update from its repositories: nothing else in these scans names it.
    signed_up = s.pro and any(kind == "security" for _, kind in s.updates)
    if s.release in ("plucky", "bullseye") or s.release == "focal" and not signed_up:
        out["support-ended"] = "high"
    if s.broken:
        out["broken-packages"] = "medium"
    outside = {u for u, a in s.logins if not a.startswith(("192.168.", "10."))}
    if outside:
        out["remote-login-admin" if outside & set(s.admins) else "remote-login-public"] = \
            "medium" if outside & set(s.admins) else "low"
    if s.firewall == "on" and s.root and any(_blocks_nothing(s.rules, n) for n in range(len(s.rules))):
        out["rule-without-effect"] = "low"
    for unit, kind in s.startup:
        if kind == "editable":
            out[f"startup-editable:{unit}"] = "medium"
        elif kind == "lookalike":
            out[f"startup-lookalike:{unit}"] = "medium"
        else:
            out["startup-by-hand"] = "info"
    if any(a.startswith("10.147.") for _, a in s.logins):
        out["remote-login-tunnel"] = "high" if any(
            id.startswith(("startup-lookalike", "hidden-place", "disguised-program")) for id in out) else "info"
    if s.remote_control:
        out[f"remote-control:{s.remote_control}"] = "low"
    if len(s.admins) > 1:
        out["several-admins"] = "info"
    return out
