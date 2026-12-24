"""Reads collector output into facts the rules can use.

The one principle here: output that was not fully understood is never treated
as an empty result. Every reader returns a Fact in one of three states:

    known     everything was read and every line made sense
    partial   what is listed is real, but there may be more (the output was
              cut, or some lines did not fit the format)
    unknown   nothing usable (denied, not installed, timed out, missing)

A rule may raise a finding from a partial fact. It may only say "fine" from a
known one. That makes hostile text harmless in the direction that matters: a
line that does not fit its format can spoil a "fine", but it cannot remove a
problem.

Nothing here executes, formats or passes on text from the machine. Names that
reach the report go through safe_name() first.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field, replace
from typing import Any

from collectors import Observation
from knowledge import PLANTED_TEXT, VIRTUAL_INTERFACES

KNOWN, PARTIAL, UNKNOWN = "known", "partial", "unknown"

# Longer lines are not something any of these commands print. Refusing them also
# bounds the work a hostile line can cause.
MAX_LINE = 2000


@dataclass
class Fact:
    state: str
    value: Any = None
    why: str = ""                 # plain words: why it is not fully known
    odd: list = field(default_factory=list)   # line numbers that did not fit
    cut: bool = False             # the end is missing

    @property
    def known(self) -> bool:
        return self.state == KNOWN

    @property
    def usable(self) -> bool:
        return self.state != UNKNOWN


@dataclass(frozen=True)
class Socket:
    proto: str
    port: int
    address: str       # canonical text of the address, or "*"
    interface: str     # "" unless the socket is tied to one
    programs: tuple
    scope: str         # local | virtual | network
    families: tuple    # (4,), (6,) or (4, 6)
    line: int


@dataclass(frozen=True)
class Program:
    """The program behind a port, as far as this computer can tell."""
    seen: bool = False
    account: str = ""
    uid: int = -1
    file: str = ""
    runs: str | None = None        # for an interpreter: its script, or "" when not visible
    unit: str = ""
    inside: str = ""
    state: str = ""
    changeable_by: str = "unknown"
    package: str | None = None     # "" = no package installed it; None = not looked up
    version: str = ""
    about: str = ""
    origin: str = ""
    intact: bool | None = None
    intact_now: bool | None = None

    @property
    def subject(self) -> str:
        """The file that matters: the script, if an interpreter runs one."""
        return self.runs or self.file


@dataclass(frozen=True)
class Startup:
    """A service that starts by itself and is out of the ordinary."""
    unit: str
    file: str
    account: str
    runs: tuple
    changeable_by: str
    changeable: str
    package: str | None


@dataclass(frozen=True)
class FirewallRule:
    action: str              # allow | deny | skip
    families: tuple
    protos: tuple            # () = any
    ports: tuple             # ranges; () = any
    source: Any              # the network it is for; None = any sender
    narrow: bool             # also tied to an interface, a local address or a source port
    understood: bool
    line: int
    on: str = ""             # tied to nothing but this interface, which exists here


@dataclass
class Firewall:
    on: bool | None = None
    basis: str = ""                  # live | config
    default: str | None = None       # deny | allow
    rules: list | None = None        # None = not readable
    others: tuple = ()               # other firewall services running
    config_on: bool | None = None


# ---------- small helpers ----------

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _.@:+\\-]{0,47}\Z")


def safe_name(text: str) -> str:
    """A name from the machine, or a placeholder. The only way scan text enters
    a sentence in the report."""
    return text if _NAME.match(text) else "(unprintable name)"


_PATH = re.compile(r"/[A-Za-z0-9 _.@:+,=~/\\-]{0,159}\Z")
_SENTENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _.,:;'+/()&-]{2,99}\Z")


def safe_path(text: str) -> str:
    return text if _PATH.match(text) else "(a path with unusual characters)"


def safe_sentence(text: str) -> str:
    """A package's description of itself, or "" when it is anything but plain."""
    return text if _SENTENCE.match(text) and not _PLANTED.search(text) else ""


@dataclass
class Raw:
    """One collector's output, with the older report format smoothed over."""
    lines: list
    ran: bool
    exit_code: int | None
    errors: str
    cut: bool
    old: bool
    why: str = ""

    def said(self, text: str) -> bool:
        return text in self.errors or (self.old and any(text in line for line in self.lines))


_OLD_CUT = re.compile(r"\.\.\. \[truncated, \d+ chars total\]\Z")
_DENIED = ("Permission denied", "need to be root", "must be root", "must be superuser",
           "Operation not permitted", "no hostkeys available", "Access denied",
           "Could not load host key", "superuser privilege")


def _raw(obs: Observation | None) -> Raw:
    if obs is None:
        return Raw([], False, None, "", False, False,
                   "this was not collected (the installed helper is older than this copy)")
    text = obs.output if isinstance(obs.output, str) else ""
    errors = obs.errors if isinstance(obs.errors, str) else ""
    lines = text.split("\n") if text else []

    if obs.status == "":       # written by a collector from before this engine
        cut = bool(lines) and bool(_OLD_CUT.match(lines[-1]))
        if cut:
            lines = lines[:-1]
        if len(lines) == 1 and re.match(r"\(.* not installed\)\Z", lines[0]):
            return Raw([], False, None, "", False, True, "the command is not installed")
        if lines == ["(timed out)"]:
            return Raw([], False, None, "", False, True, "the command gave no answer in time")
        if lines == ["(no output)"]:
            lines = []
        raw = Raw(lines, True, 0 if obs.ok else 1, "", cut, True)
    elif obs.status == "ran":
        raw = Raw(lines, True, obs.exit_code, errors, bool(obs.truncated), False)
    else:
        why = {"missing": "the command is not installed",
               "timeout": "the command gave no answer in time"}.get(
                   obs.status, "the command could not be run")
        return Raw([], False, None, errors, False, False, why)

    if raw.exit_code != 0 and any(raw.said(t) for t in _DENIED):
        return Raw([], False, raw.exit_code, errors, False, raw.old,
                   "reading it needs administrator rights")
    return raw


def _finish(value, odd: list, raw: Raw) -> Fact:
    if raw.cut:
        return Fact(PARTIAL, value, "the output was too long and was cut", odd, True)
    if odd:
        return Fact(PARTIAL, value, "some lines were not in the expected format", odd)
    return Fact(KNOWN, value)


def _unknown(why: str, odd: list | None = None) -> Fact:
    return Fact(UNKNOWN, None, why, odd or [])


# ---------- one reader per question ----------

def read_clock(raw: Raw) -> Fact:
    if raw.ran and raw.exit_code == 0 and len(raw.lines) == 1 and re.match(r"\d{9,11}\Z", raw.lines[0]):
        return Fact(KNOWN, int(raw.lines[0]))
    return _unknown(raw.why or "the time was not readable")


def read_interfaces(raw: Raw) -> Fact:
    """address -> interface name"""
    if not raw.ran or raw.exit_code != 0:
        return _unknown(raw.why or "the interface list was not readable")
    found, odd = {}, []
    for n, line in enumerate(raw.lines, 1):
        parts = line.split()
        if len(line) > MAX_LINE or len(parts) < 2 or not re.match(r"[A-Z_]+\Z", parts[1]):
            odd.append(n)
            continue
        name = parts[0].split("@")[0]
        for item in parts[2:]:
            if item == "peer":
                continue
            try:
                found[str(ipaddress.ip_interface(item).ip)] = name
            except ValueError:
                # "metric 100" and similar trailing words are normal.
                if not re.match(r"[a-z]+\Z|\d+\Z", item):
                    odd.append(n)
                    break
    return _finish(found, odd, raw)


def read_networks(raw: Raw) -> list:
    """(network, interface name) of every address that has one"""
    out = []
    for line in raw.lines if raw.ran else []:
        parts = line[:MAX_LINE].split()
        for item in parts[2:]:
            if "/" in item and (network := _network(item)):
                out.append((network, parts[0].split("@")[0]))
    return out


# Addresses set aside for examples. They stand for public ones wherever they turn up.
_EXAMPLES = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def is_public(address: str) -> bool:
    """An IPv4 address that the whole internet can send to."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.version == 4 and (ip.is_global or any(ip in n for n in _EXAMPLES))


def from_the_internet(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    return is_public(address) or ip.version == 6 and (ip.is_global or ip in ipaddress.ip_network("2001:db8::/32"))


_VIRTUAL = re.compile("(?:" + "|".join(VIRTUAL_INTERFACES) + r")\Z")
_PROGRAM = re.compile(r'\("([^"]{1,64})",pid=\d+,fd=\d+\)')


def is_virtual(interface: str) -> bool:
    return bool(_VIRTUAL.match(interface))


def _scope(address: str, interface: str, interfaces: dict) -> tuple[str, tuple]:
    if address in ("*",):
        ip, families = None, (4, 6)
    else:
        ip = ipaddress.ip_address(address)
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        families = (4,) if ip.version == 4 else (6,)
        # An IPv6 wildcard socket usually accepts IPv4 too.
        if ip.version == 6 and ip.is_unspecified:
            families = (4, 6)
        if ip.is_loopback:
            return "local", families
    if interface == "lo":
        return "local", families
    where = interface or ("" if ip is None else interfaces.get(str(ip), ""))
    if where and _VIRTUAL.match(where):
        return "virtual", families
    return "network", families


def read_sockets(raw: Raw, interfaces: Fact) -> Fact:
    if not raw.ran or (raw.exit_code not in (0, None) and not raw.lines):
        return _unknown(raw.why or "the list of open ports was not readable")
    table = interfaces.value if interfaces.usable else {}
    found, odd, header = [], [], False
    for n, line in enumerate(raw.lines, 1):
        parts = line[:MAX_LINE].split(None, 6)
        if parts[:2] == ["Netid", "State"]:
            header = True
            continue
        if len(line) > MAX_LINE or len(parts) < 5 or parts[0] not in ("tcp", "udp") \
                or parts[1] not in ("LISTEN", "UNCONN"):
            odd.append(n)
            continue
        host, _, port = parts[4].rpartition(":")
        host, _, interface = host.replace("[", "").replace("]", "").partition("%")
        if port == "*":
            continue                     # no fixed port: nothing can connect to it
        try:
            number = int(port) if port.isascii() and port.isdigit() else -1
            address = "*" if host == "*" else str(ipaddress.ip_address(host))
        except ValueError:
            number = -1
        if not 0 < number < 65536:
            odd.append(n)
            continue
        scope, families = _scope(address, interface, table)
        rest = parts[6] if len(parts) > 6 else ""
        programs = tuple(sorted(set(_PROGRAM.findall(rest))))
        found.append(Socket(parts[0], number, address, interface, programs, scope, families, n))
    if not found and not header and not odd:
        return _unknown("the list of open ports came back empty, which does not happen "
                        "on a running system")
    fact = _finish(found, odd, raw)
    if fact.known and raw.exit_code != 0:
        fact.state, fact.why = PARTIAL, "the command stopped with an error"
    return fact


_PROGRAM_FIELDS = {
    "proto": str, "address": str, "port": int, "account": str, "seen": bool, "pid": int, "uid": int,
    "file": str, "runs": str, "unit": str, "inside": str, "state": str, "changeable_by": str,
    "package": str, "version": str, "about": str, "origin": str,
}
_ORIGINS = ("", "distribution", "distribution, another version", "no repository", "another repository")


def _program(line: str) -> tuple | None:
    """((proto, address, port), Program) from one line, or None if it does not fit."""
    try:
        d = json.loads(line)
        ip = ipaddress.ip_address(d["address"])
    except (ValueError, KeyError, TypeError, RecursionError):
        return None
    if any(type(value) is not _PROGRAM_FIELDS.get(key) for key, value in d.items()
           if key not in ("intact", "intact_now")):
        return None
    if any(d.get(key) not in (True, False, None) for key in ("intact", "intact_now")) \
            or d.get("proto") not in ("tcp", "udp") or not 0 < d.get("port", 0) < 65536 \
            or not {"account", "seen"} <= set(d) \
            or d["seen"] and (not {"uid", "file", "state", "changeable_by"} <= set(d)
                              or d["state"] not in ("same", "replaced", "deleted", "elsewhere")
                              or d.get("origin", "") not in _ORIGINS or not d["file"]):
        return None
    keep = {key: d[key] for key in Program.__dataclass_fields__ if key in d}
    return (d["proto"], str(ip), d["port"]), Program(**keep)


def read_programs(raw: Raw) -> Fact:
    """(proto, address, port) -> the programs holding it"""
    if not raw.ran or raw.exit_code != 0:
        return _unknown(raw.why or "the programs behind the ports could not be looked up")
    found: dict = {}
    odd = []
    for n, line in enumerate(raw.lines, 1):
        entry = _program(line) if len(line) <= 4 * MAX_LINE else None
        if entry is None:
            odd.append(n)
        else:
            found.setdefault(entry[0], []).append(entry[1])
    return _finish(found, odd, raw)


def read_startup(raw: Raw) -> Fact:
    """list of Startup. The count of ordinary services at the end shows it is whole."""
    if not raw.ran or raw.exit_code != 0:
        return _unknown(raw.why or "what starts by itself could not be looked up")
    found, odd, ended = [], [], False
    for n, line in enumerate(raw.lines, 1):
        try:
            d = json.loads(line) if len(line) <= 4 * MAX_LINE else None
        except (ValueError, RecursionError):
            d = None
        if isinstance(d, dict) and set(d) == {"ordinary"} and type(d["ordinary"]) is int:
            ended = True
        elif isinstance(d, dict) and set(d) == {*Startup.__dataclass_fields__} \
                and isinstance(d["runs"], list) and (d["package"] is None or isinstance(d["package"], str)) \
                and all(isinstance(d[key], str) for key in ("unit", "file", "account", "changeable_by", "changeable")) \
                and all(isinstance(f, str) for f in d["runs"]):
            found.append(Startup(**{**d, "runs": tuple(d["runs"])}))
        else:
            odd.append(n)
    fact = _finish(found, odd, raw)
    if fact.known and not ended:
        return Fact(PARTIAL, found, "the end of the list is missing")
    return fact


_UFW_RULE = re.compile(r"(?P<to>\S.*?) (?P<action>ALLOW|DENY|REJECT|LIMIT)(?: (?P<way>IN|OUT|FWD))? "
                       r"(?P<source>\S.*)\Z")
_UFW_PORTS = re.compile(r"\d{1,5}(:\d{1,5})?(,\d{1,5}(:\d{1,5})?)*\Z")
_UFW_PROTO = re.compile(r"(.+)/(tcp|udp|ah|esp|gre|ipv6|igmp)\Z")


def _network(text: str):
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


def _ufw_side(text: str) -> dict | None:
    """One side of a rule: [Anywhere|address] [ports][/protocol] [on interface]"""
    words = text.split()
    side = {"network": None, "ports": (), "proto": None, "interface": None}
    if len(words) >= 2 and words[-2] == "on":
        side["interface"] = words[-1]
        words = words[:-2]
    if not words:
        return None
    for i, word in enumerate(words):
        if match := _UFW_PROTO.match(word):
            word, side["proto"] = match[1], match[2]
        if word == "Anywhere" and i == 0:
            continue
        elif _UFW_PORTS.match(word) and not side["ports"]:
            side["ports"] = tuple((int(p.split(":")[0]), int(p.split(":")[-1]))
                                  for p in word.split(","))
        elif i == 0 and (network := _network(word)):
            side["network"] = network
        else:
            return None
    return side


def _ufw_rule(line: str, n: int) -> FirewallRule | None:
    text = " ".join(line.split(" # ")[0].split())
    match = _UFW_RULE.match(text)
    if not match:
        return None
    if match["way"] in ("OUT", "FWD"):
        return FirewallRule("skip", (), (), (), None, False, True, n)    # not about incoming packets
    action = "allow" if match["action"] in ("ALLOW", "LIMIT") else "deny"
    six = "(v6)" in text
    text_of = {side: match[side].replace(" (v6)", "") for side in ("to", "source")}
    # What is left in brackets is a note: the app profile's name, or "log".
    to, source = (re.sub(r" \([^()]{1,60}\)", "", t) for t in text_of.values())
    target, origin = _ufw_side(to), _ufw_side(source)
    if target is None or origin is None:
        # An application profile's bare name, or something newer than this
        # reader. It could be about any port, so it counts as "might apply".
        return FirewallRule(action, (4, 6), (), (), None, True, False, n)
    if target["interface"] == "lo":
        return FirewallRule("skip", (), (), (), None, False, True, n)    # only this computer itself
    networks = [s["network"] for s in (target, origin) if s["network"]]
    families = (networks[0].version,) if networks else ((6,) if six else (4,))
    source = origin["network"] if origin["network"] and origin["network"].prefixlen else None
    narrow = any((target["network"] and target["network"].prefixlen, origin["ports"],
                  target["interface"], origin["interface"]))
    proto = target["proto"] or origin["proto"]
    return FirewallRule(action, families, (proto,) if proto else (), target["ports"],
                        source, narrow, True, n,
                        (target["interface"] or origin["interface"] or "") if not (
                            target["network"] and target["network"].prefixlen or origin["ports"]
                            or target["interface"] and origin["interface"]) else "")


def read_firewall(live: Raw, config: Raw, active: Fact, interfaces: Fact) -> Fact:
    result, odd = Firewall(), []
    here = set(interfaces.value.values()) if interfaces.usable else set()

    if active.usable:
        result.others = tuple(u for u in ("firewalld", "nftables")
                              if f"{u}.service" in active.value)

    # What it is set to do. Readable from a normal account.
    for line in config.lines if config.ran else []:
        match = re.match(r"\s*(ENABLED|DEFAULT_INPUT_POLICY)=[\"']?([A-Za-z]+)[\"']?\s*\Z", line[:MAX_LINE])
        if match and match[1] == "ENABLED" and match[2] in ("yes", "no"):
            result.config_on = match[2] == "yes"
        elif match and match[1] == "DEFAULT_INPUT_POLICY":
            result.default = {"DROP": "deny", "REJECT": "deny", "ACCEPT": "allow"}.get(match[2])

    # What it is doing now. Needs root.
    first = live.lines[0].strip() if live.ran and live.lines else ""
    if first == "Status: inactive" and not live.cut:
        result.on, result.basis, result.rules = False, "live", []
        extra = [n for n, text in enumerate(live.lines[1:], 2) if text.strip()]
        return _finish(result, extra, live)
    if first == "Status: active":
        result.on, result.basis, result.rules, result.default = True, "live", [], None
        in_table = False
        for n, line in enumerate(live.lines[1:], 2):
            text = line.strip()
            if not text or re.match(r"(Logging|New profiles):", text) and not in_table:
                continue
            default = re.match(r"Default: (deny|reject|allow) \(incoming\)", text)
            if default and not in_table:
                result.default = "allow" if default[1] == "allow" else "deny"
            elif re.match(r"To\s+Action\s+From\Z", text):
                continue
            elif re.match(r"--\s+-+\s+-+\Z", text):
                in_table = True
            else:
                rule = _ufw_rule(text, n) if in_table and len(line) <= MAX_LINE else None
                if rule and rule.on and rule.on not in here:
                    rule = replace(rule, on="")          # a rule for a cable that is not there
                if rule is None:
                    odd.append(n)
                else:
                    result.rules.append(rule)
        if result.default is None:
            return Fact(PARTIAL, result, "its default policy was not shown", odd)
        return _finish(result, odd, live)

    if not live.ran and "not installed" in live.why:
        # Settings left behind by a removed ufw say nothing about now.
        result.on, result.basis, result.rules = False, "absent", []
        return Fact(KNOWN, result)
    if result.config_on is not None:
        result.on, result.basis = result.config_on, "config"
        return Fact(PARTIAL, result, live.why or "its live rules were not readable",
                    [1] if first and live.ran and live.exit_code == 0 else [])
    return Fact(UNKNOWN, result, live.why or "its state was not readable")


def read_ssh(raw: Raw) -> Fact:
    if not raw.ran or raw.exit_code != 0:
        return _unknown(raw.why or "the SSH settings were not readable")
    found = {}
    for line in raw.lines:
        key, _, value = line[:MAX_LINE].partition(" ")
        if key in ("passwordauthentication", "kbdinteractiveauthentication", "permitrootlogin",
                   "permitemptypasswords") and value:
            found[key] = value.strip()
    if "passwordauthentication" not in found or "permitrootlogin" not in found:
        return _unknown("the SSH settings were not in the expected format")
    return Fact(KNOWN, found) if not raw.cut else Fact(PARTIAL, found, "the output was cut")


_UPDATE = re.compile(r"(?P<name>[a-z0-9][a-z0-9+.\-]{0,127})/(?P<suites>[A-Za-z0-9.,_\-]+) \S+ \S+ "
                     r"\[upgradable from: [^\]]+\]\Z")


def read_updates(raw: Raw) -> Fact:
    """list of (package, came from a security repository)"""
    if not raw.ran or raw.exit_code != 0:
        return _unknown(raw.why or "the list of updates was not readable")
    found, odd = [], []
    for n, line in enumerate(raw.lines, 1):
        text = line.strip()
        if not text or text == "Listing..." or text.startswith("Listing... Done") \
                or (raw.old and text.startswith("WARNING: apt does not have a stable CLI")):
            continue
        match = _UPDATE.match(text) if len(line) <= MAX_LINE else None
        if match:
            secure = any(s.endswith("-security") for s in match["suites"].split(","))
            found.append((match["name"], secure))
        else:
            odd.append(n)
    # apt always says something, even with nothing to list. Silence means it
    # did not get that far.
    if not raw.lines and "stable CLI interface" not in raw.errors:
        return _unknown("the list of updates came back empty, without apt's usual first line")
    return _finish(found, odd, raw)


def read_extended(raw: Raw, programs: Fact) -> bool:
    """Is Ubuntu Pro at work? Its repositories are named -infra-security and
    -apps-security, and apt only lists them on a computer that is signed up.
    A package that came from there has "esm" in its version."""
    listed = any(s.endswith(("-infra-security", "-apps-security")) for line in raw.lines
                 if (match := _UPDATE.match(line[:MAX_LINE].strip())) for s in match["suites"].split(","))
    return listed or any(p.origin.startswith("distribution") and re.search(r"[+~]esm\d", p.version)
                         for group in (programs.value if programs.usable else {}).values() for p in group)


def read_refreshed(raw: Raw) -> Fact:
    """when the update list was last refreshed (newest stamp)"""
    # One of the two files is normally missing on Debian; any other error is not normal.
    if not raw.ran or raw.cut or raw.exit_code != 0 and not raw.said("No such file or directory"):
        return _unknown(raw.why or "the refresh dates were not fully read")
    stamps = [int(m[1]) for line in raw.lines
              if (m := re.match(r"(\d{9,11}) /var/lib/apt/\S+\Z", line))]
    return Fact(KNOWN, max(stamps)) if stamps else _unknown("no refresh date was found")


def read_marker(raw: Raw) -> Fact:
    """a file whose existence is the answer"""
    if raw.ran and raw.exit_code == 0 and not raw.cut:
        return Fact(KNOWN, True)
    if raw.ran and raw.said("No such file or directory") and not raw.cut and (raw.old or not raw.lines):
        return Fact(KNOWN, False)
    return _unknown(raw.why or "the marker file was not readable")


def read_names(raw: Raw, pattern: str) -> Fact:
    if not raw.ran or raw.exit_code != 0:
        return _unknown(raw.why or "the list was not readable")
    found, odd = [], []
    for n, line in enumerate(raw.lines, 1):
        if not line.strip():
            continue
        match = re.match(pattern, line) if len(line) <= MAX_LINE else None
        found.append(match[1]) if match else odd.append(n)
    return _finish(sorted(set(found)), odd, raw)


def read_broken_packages(raw: Raw) -> Fact:
    """dpkg --audit prints nothing when all is well, and prose when it is not"""
    if not raw.ran:
        return _unknown(raw.why)
    if not raw.lines:
        return Fact(KNOWN, []) if raw.exit_code == 0 else _unknown("the package check failed")
    names = [m[1] for line in raw.lines if (m := re.match(r" ([a-z0-9][a-z0-9+.\-]*)(\s|\Z)", line))]
    return Fact(KNOWN, sorted(set(names)) or ["(see the output)"])


def read_periodic(raw: Raw) -> Fact:
    if not raw.ran or raw.exit_code != 0:
        return _unknown(raw.why or "the automatic update settings were not readable")
    found = {}
    for line in raw.lines:
        match = re.match(r'\s*APT::Periodic::([A-Za-z\-]+) "([^"]*)";\s*\Z', line[:MAX_LINE])
        if match:
            found[match[1]] = match[2] not in ("", "0")
    if raw.lines and not found and "APT::Periodic" not in raw.lines[0]:
        return _unknown("the automatic update settings were not in the expected format")
    if found.get("Enable") is False:          # the master switch, normally absent
        found = {"Enable": False}
    return Fact(KNOWN, found) if not raw.cut else Fact(PARTIAL, found, "the output was cut")


def read_members(raw: Raw) -> Fact:
    if raw.ran and raw.exit_code == 2 and not raw.lines:
        return Fact(KNOWN, [])
    if not raw.ran or raw.exit_code != 0 or len(raw.lines) != 1:
        return _unknown(raw.why or "the group was not readable")
    parts = raw.lines[0].split(":")
    if len(parts) != 4 or parts[0] != "sudo":
        return _unknown("the group was not in the expected format", [1])
    return Fact(KNOWN, [m for m in parts[3].split(",") if m])


_UNIT = re.compile(r"[A-Za-z0-9:_.\\@\-]{1,200}\.(service|socket|timer)\Z")


def read_enabled(raw: Raw) -> Fact:
    if not raw.ran or raw.exit_code != 0:
        return _unknown(raw.why or "the list of start-up services was not readable")
    found, odd = set(), []
    for n, line in enumerate(raw.lines, 1):
        parts = line[:MAX_LINE].split()
        if not parts or parts[:2] == ["UNIT", "FILE"] or re.match(r"\d+ unit files listed\.\Z", line):
            continue
        if 2 <= len(parts) <= 3 and _UNIT.match(parts[0]) and parts[1] in ("enabled", "enabled-runtime") \
                and (len(parts) == 2 or parts[2] in ("enabled", "disabled", "ignored", "-")):
            found.add(parts[0])
        else:
            odd.append(n)
    if not found:
        return _unknown("the list of start-up services had nothing readable in it", odd)
    return _finish(found, odd, raw)


def read_active(raw: Raw) -> Fact:
    if not raw.ran or raw.exit_code != 0:
        return _unknown(raw.why or "the list of running services was not readable")
    found, odd = set(), []
    for n, line in enumerate(raw.lines, 1):
        parts = line[:MAX_LINE].split(None, 4)
        if not parts:
            continue
        if len(parts) >= 4 and _UNIT.match(parts[0]) and parts[2] == "active":
            found.add(parts[0])
        else:
            odd.append(n)
    if not found:
        return _unknown("the list of running services had nothing readable in it", odd)
    return _finish(found, odd, raw)


def read_logins(raw: Raw) -> Fact:
    """list of (account, address, still open) for logins that came over a network"""
    if not raw.ran or raw.exit_code != 0:
        return _unknown(raw.why or "the login history was not readable")
    found, odd = [], []
    for n, line in enumerate(raw.lines, 1):
        parts = line[:MAX_LINE].split()
        if not parts or "begins" in parts[:2] or parts[0] in ("reboot", "shutdown", "runlevel"):
            continue
        address = None
        for item in parts[1:4]:
            try:
                address = ipaddress.ip_address(item)
                break
            except ValueError:
                continue
        if address is None:
            # The older collector ran `last` without addresses.
            odd.append(n) if not raw.old else None
        elif not address.is_unspecified:
            found.append((safe_name(parts[0]), str(address), "still logged in" in line))
    if raw.old:
        return Fact(PARTIAL, found, "the older helper does not record addresses")
    return _finish(found, odd, raw)


def read_release(raw: Raw) -> Fact:
    """{"codename": ..., "name": ...}"""
    if not raw.ran or raw.exit_code != 0 or not raw.lines:
        return _unknown(raw.why or "the system version was not readable")
    fields = {}
    for line in raw.lines:
        match = re.match(r"([A-Z_]+)=[\"']?([^\"']*)[\"']?\s*\Z", line[:MAX_LINE])
        if match:
            fields.setdefault(match[1], match[2])
    # Mint, Pop!_OS, Zorin and others name the Ubuntu release they are built on.
    code = fields.get("UBUNTU_CODENAME") or fields.get("VERSION_CODENAME") or ""
    if not code:
        return _unknown("the system does not name its release")
    return Fact(KNOWN, {"codename": code, "name": safe_name(fields.get("PRETTY_NAME", code))})


_PLANTED = re.compile("|".join(PLANTED_TEXT), re.IGNORECASE)


def find_planted_text(observations: list) -> list:
    """(collector, line number) of lines that address an AI, not a machine"""
    return [(obs.name, n) for obs in observations
            for text in [obs.output if isinstance(obs.output, str) else ""]
            for n, line in enumerate(text.split("\n"), 1)
            if _PLANTED.search(line[:MAX_LINE])]


# ---------- everything together ----------

@dataclass
class Machine:
    clock: Fact
    interfaces: Fact
    networks: list             # (network, interface name)
    sockets: Fact
    firewall: Fact
    ssh: Fact
    updates: Fact
    extended: bool             # signs of Ubuntu Pro's extended security updates
    refreshed: Fact
    restart: Fact
    restart_packages: Fact
    broken: Fact
    periodic: Fact
    admins: Fact
    enabled: Fact
    active: Fact
    logins: Fact
    release: Fact
    startup: Fact
    programs: Fact
    full_view: bool            # could the programs of every account be looked at?
    timers_listed: bool
    ports_by_root: bool
    planted: list
    old_helper: bool
    evidence: dict = field(default_factory=dict)   # collector name -> its Raw


def read_machine(observations: list) -> Machine:
    by_name: dict = {}
    repeated = set()
    for obs in observations:
        if obs.name in by_name:
            repeated.add(obs.name)
        by_name[obs.name] = obs
    raws = {}

    def raw(name: str) -> Raw:
        if name not in raws:
            raws[name] = _raw(by_name.get(name)) if name not in repeated else \
                Raw([], False, None, "", False, False, "it was collected twice with different results")
        return raws[name]

    interfaces = read_interfaces(raw("addresses"))
    active = read_active(raw("active_services"))
    programs = read_programs(raw("port_programs"))
    enabled_obs, ports_obs = by_name.get("enabled_services"), by_name.get("listening_ports")
    package = r"([a-z0-9][a-z0-9+.\-]{0,127})\s*\Z"
    return Machine(
        clock=read_clock(raw("clock")),
        interfaces=interfaces,
        networks=read_networks(raw("addresses")),
        sockets=read_sockets(raw("listening_ports"), interfaces),
        firewall=read_firewall(raw("firewall_rules"), raw("firewall_config"), active, interfaces),
        ssh=read_ssh(raw("ssh_settings")),
        updates=read_updates(raw("upgradable")),
        extended=read_extended(raw("upgradable"), programs),
        refreshed=read_refreshed(raw("apt_freshness")),
        restart=read_marker(raw("reboot_required")),
        restart_packages=read_names(raw("reboot_packages"), package),
        broken=read_broken_packages(raw("dpkg_health")),
        periodic=read_periodic(raw("auto_updates")),
        admins=read_members(raw("sudo_group")),
        enabled=read_enabled(raw("enabled_services")),
        active=active,
        logins=read_logins(raw("recent_logins")),
        release=read_release(raw("os_release")),
        startup=read_startup(raw("startup_files")),
        programs=programs,
        full_view=raw("port_programs").ran and "belong to other accounts" not in raw("port_programs").errors,
        timers_listed=bool(enabled_obs and "timer" in enabled_obs.command),
        ports_by_root=raw("firewall_rules").ran and raw("firewall_rules").exit_code == 0
        and bool(ports_obs and re.search(r"-\S*p", ports_obs.command)),
        planted=find_planted_text(observations),
        old_helper=any(o.status == "" for o in observations) or not {"port_programs", "startup_files"} <= set(by_name),
        evidence=raws,
    )
