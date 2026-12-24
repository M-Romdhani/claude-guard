#!/usr/bin/env python3
"""Checks a Claude Guard report against the raw scan output it came from.

    python3 checker.py report.json        # exit 0 = every claim holds, 1 = not

This file shares no code and no tables with the engine, on purpose: it imports
only the standard library, reads the raw output its own way, and asks

  1. Is every problem it can see in the output in the report? (nothing dropped)
  2. Does every finding have something in the output that shows it? (nothing made up)
  3. Was everything called "ok" actually read, whole and without errors?
  4. Is every port called "blocked" really refused, for every sender it can try?
  5. Do the severities, the overall verdict and the commands follow the rules?

It is a second reading by a different method, not a proof: where both readings
share a wrong idea about how a tool prints something, both are wrong.
"""

from __future__ import annotations

import json
import re
import socket
import sys

LEVELS = ["info", "low", "medium", "high", "critical"]

# Severity when anyone can reach it. Written out again rather than imported, so
# a slip in the engine's table shows up as a disagreement.
EXPOSED = {
    "docker-api": "critical", "r-services": "critical", "telnet": "high", "x11": "high",
    "redis": "high", "mongodb": "high", "elasticsearch": "high", "memcached": "high",
    "vnc": "high", "rdp": "medium", "smb": "medium", "ftp": "medium", "nfs": "medium",
    "mysql": "medium", "postgres": "medium", "printer-discovery": "medium",
    "printing": "low", "rpcbind": "low", "web": "low",
}
FIXED = {
    "desktop-apps": {"info"},
    "security-updates": {"medium", "high"}, "other-updates": {"info"},
    "update-list-old": {"low", "medium"}, "auto-updates-off": {"medium"},
    "restart": {"low", "medium"}, "support-ended": {"high"}, "support-ending": {"low"},
    "broken-packages": {"medium"}, "remote-login-public": {"low"}, "several-admins": {"info"},
    "planted-text": {"medium"}, "odd-output": {"low"},
    "file-changed": {"high"}, "file-deleted": {"medium"}, "editable-by-user": {"medium"},
    "old-version-running": {"low", "medium"}, "hidden-place": {"high"},
    "rule-without-effect": {"low"},
    "auto-updates-stuck": {"low", "medium"}, "startup-editable": {"medium"},
    "startup-lookalike": {"medium"}, "startup-by-hand": {"info"}, "remote-login-admin": {"medium"},
    "disguised-program": {"high"}, "remote-control": {"low", "medium"},
}
# Ports whose meaning the checker knows by itself: (protocol, port) -> service.
WELL_KNOWN = {
    ("tcp", 2375): "docker-api", ("tcp", 23): "telnet", ("tcp", 6379): "redis",
    ("tcp", 27017): "mongodb", ("tcp", 9200): "elasticsearch", ("tcp", 11211): "memcached",
    ("tcp", 5900): "vnc", ("tcp", 3389): "rdp", ("tcp", 22): "ssh", ("tcp", 445): "smb",
    ("tcp", 139): "smb", ("tcp", 21): "ftp", ("tcp", 2049): "nfs", ("tcp", 3306): "mysql",
    ("tcp", 5432): "postgres", ("udp", 631): "printer-discovery", ("tcp", 111): "rpcbind",
}
QUIET_UDP = {68, 123, 500, 546, 1900, 4500, 5353, 5355, 51820}
LAST_SUPPORTED = {     # codename -> last month with regular (Debian: LTS) security updates
    "xenial": "2021-04", "bionic": "2023-05", "focal": "2025-05", "jammy": "2027-06",
    "kinetic": "2023-07", "lunar": "2024-01", "mantic": "2024-07", "noble": "2029-05",
    "oracular": "2025-07", "plucky": "2026-01", "questing": "2026-07", "resolute": "2031-05",
    "stonking": "2027-07", "buster": "2024-06", "bullseye": "2026-08", "bookworm": "2028-06",
    "trixie": "2030-06",
}
EXTENDED = {"xenial": "2026-04", "bionic": "2028-04", "focal": "2030-04", "jammy": "2032-04", "noble": "2034-04",
            "resolute": "2036-04"}                   # with Ubuntu Pro
UNITS = {
    "telnetd", "telnet.socket", "redis-server", "mongod", "elasticsearch", "memcached", "vino-server",
    "xrdp", "gnome-remote-desktop", "ssh", "sshd", "ssh.socket", "smbd", "nmbd", "samba-ad-dc",
    "vsftpd", "nfs-server", "mysql", "mariadb", "postgresql", "cups-browsed", "rpcbind",
    "rpcbind.socket", "apache2", "nginx",
}
COMMANDS = {
    "", "sudo apt update && sudo apt upgrade", "sudo apt update", "sudo ufw enable",
    "sudo apt install ufw && sudo ufw enable", "sudo ufw default deny incoming",
    "sudo ufw default deny incoming && sudo ufw enable",
    "sudo dpkg-reconfigure --priority=low unattended-upgrades", "sudo systemctl reboot",
    "sudo dpkg --configure -a", "sudo do-release-upgrade",
    "sudo systemctl enable --now apt-daily.timer apt-daily-upgrade.timer",
}
# What must have been read, in full, before a check may be called ok.
NEEDED = {
    "firewall": (("firewall_rules",), ("firewall_config",)),     # either one
    "network": (("listening_ports",),),
    "next-start": (("enabled_services",),),
    "updates": (("upgradable", "apt_freshness", "clock"),),
    "auto-updates": (("auto_updates",),),
    "restart": (("reboot_required",),),
    "support": (("os_release", "clock"),),
    "packages": (("dpkg_health",),),
    "logins": (("recent_logins",),),
    "admins": (("sudo_group",),),
    "programs": (("port_programs",),),
    "startup": (("startup_files",),),
}
ESSENTIAL = set(NEEDED) - {"logins", "admins", "programs"}      # programs: see Scan.saw_everyone
# A check cannot be ok while one of its own findings is in the report.
BELONGS = {
    "firewall-off": "firewall", "firewall-open": "firewall", "exposed": "network",
    "unknown-programs": "network", "program": "network", "file-changed": "programs",
    "file-deleted": "programs", "hidden-place": "programs", "startup-editable": "startup",
    "startup-lookalike": "startup", "auto-updates-stuck": "auto-updates", "remote-login-admin": "logins",
    "disguised-program": "programs", "among-system-files": "programs", "remote-login-tunnel": "logins",
    "unpackaged-service": "network", "editable-by-user": "programs", "old-version-running": "programs",
    "next-start": "next-start", "security-updates": "updates",
    "update-list-old": "updates", "auto-updates-off": "auto-updates", "restart": "restart",
    "support-ended": "support", "broken-packages": "packages", "remote-login-public": "logins",
}


class Scan:
    """The raw output, read without the engine's help."""

    def __init__(self, observations: list):
        self.obs = {o["name"]: o for o in observations}
        self.answers: dict = {}
        self.rows: list | None = None
        self.by_port: dict | None = None
        self.public: set | None = None
        self.hosts: dict | None = None

    def text(self, name: str) -> str:
        o = self.obs.get(name) or {}
        return o.get("output") if isinstance(o.get("output"), str) else ""

    def lines(self, name: str) -> list:
        return self.text(name).split("\n") if self.text(name) else []

    def complete(self, name: str) -> bool:
        """The command ran, was not cut, and either worked or said "no such file"."""
        o = self.obs.get(name)
        if not o or o.get("truncated") or "... [truncated" in self.text(name)[-60:]:
            return False
        if o.get("status", "") == "":            # an older collector: only the text to go by
            return not re.match(r"\((.* not installed|timed out)\)$", self.text(name)) and (
                bool(o.get("ok")) or "No such file or directory" in self.text(name)
                or name == "firewall_rules" and self.text(name).startswith("Status:"))
        if o["status"] != "ran":
            return False
        return o.get("exit_code") == 0 or "No such file or directory" in (o.get("errors") or "") \
            or (name == "sudo_group" and o.get("exit_code") == 2)

    # ---- ports ----

    def sockets(self) -> tuple[list, int]:
        found, strange = [], 0
        for n, line in enumerate(self.lines("listening_ports"), 1):
            m = re.match(r"(tcp|udp)\s+(?:LISTEN|UNCONN)\s+\d+\s+\d+\s+(\S+):(\d+|\*)(?=\s|$)(.*)", line)
            if m and m[3] != "*":
                found.append({"proto": m[1], "host": m[2], "port": int(m[3]), "line": n,
                              "local": _loopback(m[2]), "docker": '"docker-proxy"' in m[4]})
            elif not m and line.strip() and not line.startswith("Netid"):
                strange += 1
        return found, strange

    def on_a_bridge(self, host: str) -> bool:
        """Tied to an interface that is not a cable, Wi-Fi, mobile or VPN one."""
        address, _, interface = host.partition("%")
        if not interface:
            line = next((x.split() for x in self.lines("addresses")
                         if any(a.split("/")[0] == address.strip("[]") for a in x.split()[2:])), None)
            interface = line[0].split("@")[0] if line else "en"
        return _bridge(interface)

    def networks(self) -> list:
        """(interface, IP version, address, first, last) for every address of this computer"""
        out = []
        for line in self.lines("addresses"):
            words = line.split()
            for w in words[2:]:
                if "/" in w and (r := _range(w)):
                    out.append((words[0].split("@")[0], r[0], _number(w.split("/")[0]), r[1], r[2]))
        return out

    def faces_the_internet(self, host: str | None = None) -> bool:
        """Does this computer hold a public IPv4 address, and does this socket listen on it?"""
        if self.public is None:
            self.public = {(name, address) for name, version, address, *_ in self.networks()
                           if version == "4" and not _bridge(name)
                           and not any(low <= address <= high for _, low, high in _PRIVATE)}
        public = self.public
        if host is None or not public:
            return bool(public)
        address, _, interface = host.partition("%")
        if interface:
            return interface in {name for name, _ in public}
        return address in ("*", "0.0.0.0", "[::]") or "." in address and _number(address) in {a for _, a in public}

    def host(self, port: dict) -> str | None:
        """Where the raw list says this port listens. None stands for one that is still to open."""
        if self.hosts is None:
            self.hosts = {s["line"]: s["host"] for s in self.sockets()[0]}
        return self.hosts.get(port["line"])

    # ---- programs ----

    def saw_everyone(self) -> bool:
        """Could the scan look at the programs of every account?"""
        o = self.obs.get("port_programs") or {}
        return o.get("status") == "ran" and "other accounts" not in (o.get("errors") or "")

    def as_root(self) -> bool:
        rules = self.obs.get("firewall_rules") or {}
        ports = self.obs.get("listening_ports") or {}
        return rules.get("status") == "ran" and rules.get("exit_code") == 0 and "-tulnp" in ports.get("command", "")

    def startup(self) -> list:
        """One dict per service that is out of the ordinary, None for a strange line."""
        out = []
        for line in self.lines("startup_files"):
            try:
                row = json.loads(line)
            except (ValueError, RecursionError):
                row = None
            out.append(row if isinstance(row, dict) and ("unit" in row or "ordinary" in row) else None)
        return out

    def programs(self) -> list:
        """One dict per program and port. A line that is no JSON object is None."""
        if self.rows is None:
            self.rows = []
            for line in self.lines("port_programs"):
                try:
                    row = json.loads(line)
                except (ValueError, RecursionError):
                    row = None
                self.rows.append(row if isinstance(row, dict) else None)
        return self.rows

    def behind(self, s: dict) -> list:
        if self.by_port is None:
            self.by_port = {}
            for r in filter(None, self.programs()):
                self.by_port.setdefault(f"{r.get('proto')}/{r.get('port')}", []).append(r)
        host = s["host"].split("%")[0].strip("[]").replace("*", "::")
        rows = [r for r in self.by_port.get(f"{s['proto']}/{s['port']}", ())
                if _same_address(r.get("address"), host)]
        return [r for r in rows if not str(r.get("file", "")).endswith("/systemd")] or rows

    # ---- firewall ----

    def firewall(self) -> dict:
        lines = self.lines("firewall_rules")
        status = lines[0].strip() if lines else ""
        if status in ("Status: active", "Status: inactive"):
            default = re.search(r"^Default: (\w+) \(incoming\)", self.text("firewall_rules"), re.M)
            return {"on": status.endswith(" active"), "live": True,
                    "default": default[1] if default else None,
                    "rules": [r for r in map(_columns, enumerate(lines)) if r]}
        absent = (self.obs.get("firewall_rules") or {}).get("status") == "missing"
        setting = re.search(r"^ENABLED=(yes|no)\s*$", self.text("firewall_config"), re.M)
        return {"on": False if absent else (setting[1] == "yes" if setting else None),
                "live": False, "default": None, "rules": None}

    def accepted(self, s: dict, wall: dict) -> tuple[bool, bool]:
        """Sends made-up packets through the rules, one sender at a time.

        A sender is (IP version, address as a number, rule). The addresses are
        the edges of every network the rules name, and one step outside each
        edge, so every group of senders the rules can tell apart is tried. The
        last part marks a sender invented for a rule that also names an
        interface or a local address. Returns (some sender gets in, a stranger
        gets in).
        """
        rules = [r for r in wall["rules"]
                 if r["way"] == "IN" and _port_matches(r["to"], s["proto"], s["port"])]
        # An IPv4-only socket hears no IPv6 sender, and the other way round.
        host = s["host"].split("%")[0]
        hears = "46" if host in ("*", "[::]", "::") else "4" if "." in host else "6"
        key = (hears, *[r["line"] for r in rules])
        if key in self.answers:
            return self.answers[key]
        strangers = [("4", _number("203.0.113.77"), None), ("4", _number("198.18.7.7"), None),
                     ("6", _number("2001:db8:77::77"), None)]
        edges = {(v, x) for r in rules for v, low, high in r["ranges"]
                 for x in (low - 1, low, high, high + 1) if x >= 0}
        senders = set(strangers) | {(v, x, None) for v, x in edges}
        for r in rules:
            if r["extra"]:
                senders |= {(v, x, r["line"]) for v, x in edges | {t[:2] for t in strangers}}
        let_in = set()
        for sender in senders:
            if sender[0] not in hears:
                continue
            verdict = wall["default"] == "allow"
            for r in rules:
                if _sender_matches(r, *sender):
                    verdict = r["accept"]
                    break
            if verdict:
                let_in.add(sender)
        self.answers[key] = bool(let_in), any(t in let_in for t in strangers)
        return self.answers[key]


def _bridge(interface: str) -> bool:
    """One that only connects this computer with its own virtual machines and containers."""
    return bool(re.match(r"(virbr|docker|br-|lxc|lxd|incus|vmnet|vboxnet|podman|cni-|waydroid)", interface))


def _cable_or_wifi(interface: str) -> bool:
    return bool(re.match(r"(en|eth|wl|ww|usb|bond)", interface))


def _opened(wall: dict) -> list:
    """Interfaces from which a rule accepts everything."""
    out = []
    for n, r in enumerate(wall["rules"] or []):
        whole = re.fullmatch(r"Anywhere( on (\S+))?", r["to"]), re.fullmatch(r"Anywhere( on (\S+))?", r["from"])
        if r["way"] == "IN" and r["accept"] and all(whole) and whole[0][2] != whole[1][2] and not any(
                e["way"] == "IN" and not e["accept"] and e["to"] == e["from"] == "Anywhere"
                and e["versions"] == r["versions"] for e in wall["rules"][:n]):
            if not (whole[0][2] and whole[1][2]):
                out.append(whole[0][2] or whole[1][2])
    return out


def _same_address(a, b: str) -> bool:
    try:
        return isinstance(a, str) and (":" in a) == (":" in b) and _number(a) == _number(b)
    except (OSError, ValueError):
        return False


def _trustworthy(row: dict) -> bool:
    """Shipped by the distribution, unchanged, and boxed into a service account."""
    return row.get("seen") is True and row.get("intact") is True and row.get("state") == "same" \
        and str(row.get("origin", "")).startswith("distribution") and row.get("changeable_by") == "root" \
        and "runs" not in row and not row.get("inside") \
        and (1 <= row.get("uid", 0) <= 999 or 61184 <= row.get("uid", 0) <= 65534)


def _nobody_installed(row: dict) -> bool:
    """Seen, not in a container or app store package, and in no package."""
    if row.get("seen") is not True or row.get("inside") or str(row.get("file", "")).endswith("/docker-proxy"):
        return False
    script = row.get("runs")
    return row.get("state") == "elsewhere" or script is not None and not script.startswith("/") \
        or row.get("package") == "" and row.get("changeable_by") != "unknown"


def _file_trouble(row: dict) -> str:
    if row.get("seen") is not True or row.get("inside"):
        return ""
    state, package = row.get("state"), row.get("package")
    if state == "deleted":
        return "file-deleted"
    if package and (state == "same" and row.get("intact") is False
                    or state == "replaced" and row.get("intact_now") is False):
        return "file-changed"
    if package and state == "replaced":
        return "old-version-running"
    where = row.get("runs") or row.get("file") or ""
    folders = where.split("/")
    if package == "" and (folders[1:3] == ["dev", "shm"] or folders[1] in ("tmp", "var") and "tmp" in folders[1:3]
                          and any(f.startswith(".") and not f.startswith(".mount_") for f in folders)):
        return "hidden-place"
    if package == "" and re.match(r"\[?(systemd-|kworker|kswapd|ksoftirqd|kthreadd|kblockd|khugepaged|kdevtmpfs|rcu_)",
                                  folders[-1]):
        return "disguised-program"
    if row.get("uid") == 0 and row.get("changeable_by") not in ("root", "unknown"):
        return "editable-by-user"
    if package == "" and re.match(r"(/usr)?/(bin|sbin|lib|lib32|lib64|libexec)/", where):
        return "among-system-files"
    return ""


def _root_uses_an_open_file(row: dict) -> bool:
    """A start-up service whose unit file, or whose program while it runs as root,
    another account could change."""
    return row.get("changeable_by", "root") not in ("root", "unknown") and (
        row.get("account") == "root" or row.get("changeable") not in row.get("runs", []))


def _number(text: str) -> int:
    family = socket.AF_INET6 if ":" in text else socket.AF_INET
    return int.from_bytes(socket.inet_pton(family, text), "big")


def _range(text: str) -> tuple | None:
    """An address or network as (version, first, last)."""
    text, _, bits = text.partition("/")
    try:
        start = _number(text)
    except (OSError, ValueError):
        return None
    version, size = ("6", 128) if ":" in text else ("4", 32)
    free = size - int(bits) if bits.isdigit() else 0
    start = start >> free << free
    return version, start, start + (1 << free) - 1


def _sender_matches(rule: dict, version: str, address: int, only: int | None) -> bool:
    if version not in rule["versions"] or rule["extra"] and only != rule["line"]:
        return False
    return not rule["ranges"] or any(
        v == version and low <= address <= high for v, low, high in rule["ranges"])


def _loopback(host: str) -> bool:
    if host.endswith("%lo"):
        return True
    host = host.strip("[]").split("%")[0]
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            raw = socket.inet_pton(family, host)
        except (OSError, ValueError):
            continue
        return raw[0] == 127 if len(raw) == 4 else (
            raw == b"\0" * 15 + b"\1" or raw[:12] == b"\0" * 10 + b"\xff\xff" and raw[12] == 127)
    return False


def _columns(numbered: tuple) -> dict | None:
    """A rule line, found by its action word and cut there into its columns."""
    n, line = numbered
    line = line.split(" # ")[0]
    m = re.search(r"\s(ALLOW|DENY|REJECT|LIMIT)(?:\s+(IN|OUT|FWD))?\s", line)
    if not m or not line[:m.start()].strip():
        return None
    six = "(v6)" in line
    to, source = (re.sub(r"\([^)]*\)", "", part.replace("(v6)", "")).strip()
                  for part in (line[:m.start()], line[m.end():]))
    if to.endswith(" on lo"):
        return None                               # traffic this computer sends itself
    there = [r for w in source.split()[:1] if (r := _range(re.sub(r"/(tcp|udp)$", "", w)))]
    here = [r for w in to.split()[:1] if (r := _range(re.sub(r"/(tcp|udp)$", "", w)))]
    profile = not here and not re.match(r"(Anywhere|\d[\d,:]*(/\w+)?)(\s|$)", to)
    versions = "46" if profile else (there or here)[0][0] if there or here else "6" if six else "4"
    return {"to": " ".join(to.split()), "from": " ".join(source.split()), "line": n,
            "accept": m[1] in ("ALLOW", "LIMIT"), "way": m[2] or "IN",
            "versions": versions, "ranges": there,
            # Something besides the sender's address decides, or the port is unclear.
            "extra": profile or bool(here) or " on " in to
            or source != "Anywhere" and (not there or " " in source)}


def _port_matches(to: str, proto: str, port: int) -> bool:
    to = to.split(" on ")[0].strip()
    m = re.search(r"(?:^|\s)([\d,:]+)(?:/(tcp|udp))?$", to)
    if not m or m[1].count(":") > m[1].count(",") + 1:
        p = re.search(r"/(tcp|udp)$", to)
        return not p or p[1] == proto             # any port, or a profile name
    if m[2] and m[2] != proto:
        return False
    for piece in m[1].split(","):
        ends = [int(x) for x in piece.split(":") if x]
        if ends and ends[0] <= port <= ends[-1]:
            return True
    return False


# ---------- the questions ----------

def check(report: dict) -> list[str]:
    """Every disagreement, in plain words. An empty list means the report holds."""
    try:
        return _check(report)
    except Exception as exc:  # a checker that crashes has not checked anything
        return [f"the checker could not finish ({type(exc).__name__})"]


def _check(report: dict) -> list[str]:
    scan, bad = Scan(report["observations"]), []
    findings = {f["id"]: f for f in report["findings"]}
    checks = {c["id"]: c for c in report["checks"]}
    if len(findings) != len(report["findings"]):
        bad.append("two findings share an id")

    _ports(scan, report, findings, checks, bad)
    _missed(scan, findings, checks, bad)
    _witnesses(scan, findings, bad)
    for id, c in checks.items():
        if c["state"] == "ok" and not any(all(map(scan.complete, group)) for group in NEEDED[id]):
            bad.append(f"'{c['title']}' is called ok, but what it needs was not fully read")
    for id, f in findings.items():
        c = checks.get(BELONGS.get(id.partition(":")[0], ""))
        if c and c["state"] == "ok":
            bad.append(f"'{c['title']}' is called ok, but the report lists '{f['title']}'")
    if set(checks) != set(NEEDED):
        bad.append("the list of checks is not complete")
    _verdict(report, bad)
    _commands_and_text(report, scan, bad)
    return bad


def _ports(scan, report, findings, checks, bad) -> None:
    seen, strange = scan.sockets()
    ledger = {p["line"]: p for p in report["ports"]}
    if strange and checks.get("network", {}).get("state") == "ok":
        bad.append("the port list has lines that make no sense, yet the network check is ok")
    wall = scan.firewall()
    named = {p for f in findings if f.startswith("program:") for p in f.split(":")[-1].split(",")}
    for s in seen:
        entry = ledger.pop(s["line"], None)
        if entry is None or (entry["proto"], entry["port"]) != (s["proto"], s["port"]):
            if checks.get("network", {}).get("state") != "unknown":
                bad.append(f"{s['proto']} port {s['port']} is open but not in the report")
            continue
        result = entry["result"]
        if s["local"] != (result == "local"):
            bad.append(f"{s['proto']} port {s['port']}: wrong about whether it is local only")
            continue
        if result == "virtual" and not scan.on_a_bridge(s["host"]):
            bad.append(f"{s['proto']} port {s['port']} is on a real network, not a virtual one")
        if result in ("local", "virtual"):
            continue
        if result == "expected" and (s["proto"] != "udp" or s["port"] not in QUIET_UDP):
            bad.append(f"{s['proto']} port {s['port']} is not a port that can be waved through")
        if result == "short-lived" and (s["proto"] != "udp" or s["port"] < 32768):
            bad.append(f"{s['proto']} port {s['port']} is not a short-lived port")
        if result == "blocked":
            if s["docker"]:
                bad.append(f"port {s['port']} belongs to Docker, which the firewall does not cover")
            elif not (wall["on"] and wall["live"] and wall["rules"] is not None):
                bad.append(f"port {s['port']} is called blocked, but no working firewall was seen")
            else:
                if scan.accepted(s, wall)[0]:
                    bad.append(f"port {s['port']} is called blocked, but a firewall rule lets it in")
        elif result == "program":
            if f"{s['proto']}/{s['port']}" not in named:
                bad.append(f"port {s['port']} is marked as a known program, but there is no such finding")
        elif result.startswith("exposed:") or result in ("unknown-programs", "desktop-apps"):
            if not any(f == result or f.startswith(result + ":") for f in findings):
                bad.append(f"port {s['port']} is marked {result}, but there is no such finding")
        if result in ("expected", "exposed:web", "exposed:printing", "exposed:rpcbind") \
                and any(map(_nobody_installed, scan.behind(s))):
            bad.append(f"port {s['port']} is taken for something ordinary, but no package installed "
                       "the program behind it")
        known = WELL_KNOWN.get((s["proto"], s["port"]))
        if known and result not in (f"exposed:{known}", "blocked") \
                and not (known == "rpcbind" and result == "program"):
            bad.append(f"port {s['port']} should be judged as {known}")
        if entry["reach"] == "some" and wall["rules"] is not None and wall["live"] and wall["on"]:
            if scan.accepted(s, wall)[1]:
                bad.append(f"port {s['port']} is open to everyone, not only to some")
    if ledger:
        bad.append("the report lists a port that is not in the scan")


def _missed(scan, findings, checks, bad) -> None:
    """Problems visible in the raw output that the report must mention."""
    def must(present, id, what):
        if present and not any(f == id or f.startswith(id + ":") for f in findings):
            bad.append(f"the scan shows {what}, but the report does not say so")

    wall = scan.firewall()
    others = re.search(r"^(firewalld|nftables)\.service\s+\S+\s+active", scan.text("active_services"), re.M)
    must(wall["on"] is False and not others, "firewall-off", "that the firewall is off")
    must(wall["on"] and wall["default"] == "allow", "firewall-open", "a firewall that lets everything in")
    if wall["on"] is None and checks.get("firewall", {}).get("state") == "ok":
        bad.append("the firewall is called ok, but nothing says it is on")
    must(re.search(r"^[a-z0-9][^/\s]*/\S*-security[, ]", scan.text("upgradable"), re.M),
         "security-updates", "pending security updates")
    marker = scan.obs.get("reboot_required") or {}
    must(marker.get("ok") and "No such file" not in scan.text("reboot_required"), "restart",
         "that a restart is needed")
    broken = scan.obs.get("dpkg_health") or {}
    must(broken.get("status") == "ran" and scan.text("dpkg_health").strip(), "broken-packages",
         "half-installed packages")
    if scan.complete("auto_updates") and "APT::Periodic" in (scan.text("auto_updates") or "APT::Periodic"):
        settings = dict(re.findall(r'APT::Periodic::([\w-]+) "([^"]*)"', scan.text("auto_updates")))
        off = settings.get("Enable") == "0" or any(
            settings.get(name, "0") in ("", "0") for name in ("Update-Package-Lists", "Unattended-Upgrade"))
        must(off, "auto-updates-off", "that automatic updates are off")
    code = _codename(scan)
    today = _month(scan)
    if code in LAST_SUPPORTED and today:
        if _pays_for_more(scan) and code in EXTENDED:
            if today <= EXTENDED[code] and "support-ended" in findings:
                bad.append("the report says support has ended, but this system gets extended updates")
        else:
            must(today > LAST_SUPPORTED[code], "support-ended", "a system that is no longer supported")
    for row in filter(None, scan.programs()):
        if trouble := _file_trouble(row):
            must(True, trouble, f"something wrong with the file behind port {row.get('port')}")
    startup = scan.startup()
    told = {r.get("runs") or r.get("file") for r in filter(None, scan.programs())
            if _file_trouble(r) == "editable-by-user"}
    editable = sum(_root_uses_an_open_file(r) and r.get("changeable") not in told for r in filter(None, startup))
    if editable and sum(f.startswith("startup-editable:") for f in findings) < min(editable, 8):
        bad.append("something root starts can be changed by others, but the report does not say so")
    if checks.get("startup", {}).get("state") in ("ok", "note") and (
            None in startup or not any("ordinary" in r for r in startup if r)):
        bad.append("the start-up check is ok, but its list was not read to the end")
    login = _internet_login(scan)
    must(login == "admin", "remote-login-admin", "an administrator logging in from the internet")
    must(login == "other", "remote-login-public", "a login from the internet")
    must(_tunnel_logins(scan), "remote-login-tunnel", "a login over a private network")
    if wall["on"] and wall["live"] and wall["default"] != "allow":
        here = {name for name, *_ in scan.networks()}
        for name in _opened(wall):
            must(name in here and not _bridge(name), f"interface-open:{name}", f"that everything is let in from {name}")
    if None in scan.programs() and checks.get("programs", {}).get("state") == "ok":
        bad.append("the program list has lines that make no sense, yet that check is ok")
    if checks.get("programs", {}).get("state") == "ok":
        if not scan.saw_everyone():
            bad.append("the programs check is ok, but some programs could not be looked at")
        if any(s["proto"] == "tcp" and not scan.behind(s) for s in scan.sockets()[0]):
            bad.append("the programs check is ok, but an open port is missing from the program list")
    age = _list_age(scan)
    if age is not None and age > 15 and "auto-updates-stuck" not in findings \
            and "security-updates" not in findings and scan.complete("upgradable"):
        must(True, "update-list-old", "an update list more than 15 days old")
    if age is not None and age > 7 and findings.get("security-updates", {}).get("severity") == "medium":
        bad.append("updates are said to install themselves, but the list has not been refreshed for days")
    if scan.text("dpkg_health").strip() and findings.get("security-updates", {}).get("severity") == "medium":
        bad.append("updates are said to install themselves, but half-installed packages are in the way")


def _internet_login(scan) -> str:
    """admin, other or "": the most powerful account seen coming from the internet."""
    members = re.fullmatch(r"sudo:[^:]*:\d+:(\S*)", scan.text("sudo_group"))
    powerful = {"root", *(members[1].split(",") if members else ())}
    seen = ""
    for line in scan.lines("recent_logins"):
        words = line.split()
        if len(words) < 4 or words[0] in ("reboot", "wtmp"):
            continue
        address = next((r for w in words[1:4] if (r := _range(w)) and "/" not in w), None)
        if address and _from_the_internet(address[0], address[1]):
            seen = "admin" if seen == "admin" or words[0] in powerful else "other"
    return seen


def _pays_for_more(scan) -> bool:
    """Signs of Ubuntu Pro: its repositories in the update list, or one of its packages in use."""
    return bool(re.search(r"/\S*-(infra|apps)-security[, ]", scan.text("upgradable"))) or any(
        str(r.get("origin", "")).startswith("distribution") and re.search(r"[+~]esm\d", str(r.get("version", "")))
        for r in filter(None, scan.programs()))


def _tunnel_logins(scan) -> bool:
    """Did someone log in from a network that is neither a cable, Wi-Fi, nor virtual machines?"""
    tunnels = [(v, low, high) for name, v, _, low, high in scan.networks()
               if not _bridge(name) and not _cable_or_wifi(name) and name != "lo"]
    for line in scan.lines("recent_logins"):
        words = line.split()
        if len(words) < 4 or words[0] in ("reboot", "wtmp"):
            continue
        address = next((r for w in words[1:4] if (r := _range(w)) and "/" not in w), None)
        if address and any(v == address[0] and low <= address[1] <= high for v, low, high in tunnels):
            return True
    return False


# Networks that are not the internet, written out by hand (IANA's special-purpose lists).
# The ones kept for examples are left out: they stand for public addresses.
_PRIVATE = [_range(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3")]


def _from_the_internet(version: str, address: int) -> bool:
    if version == "6":
        return address >> 125 == 1                                       # 2000::/3
    return not any(low <= address <= high for _, low, high in _PRIVATE)


def _codename(scan) -> str:
    pairs = dict(re.findall(r'^(\w*CODENAME)="?([a-z]+)"?\s*$', scan.text("os_release"), re.M))
    return pairs.get("UBUNTU_CODENAME") or pairs.get("VERSION_CODENAME") or ""


def _month(scan) -> str | None:
    text = scan.text("clock").strip()
    if not re.fullmatch(r"\d{9,11}", text):
        return None
    import time
    return time.strftime("%Y-%m", time.gmtime(int(text)))


def _list_age(scan) -> float | None:
    stamps = [int(s) for s in re.findall(r"^(\d{9,11}) /var/lib/apt/", scan.text("apt_freshness"), re.M)]
    clock = scan.text("clock").strip()
    return (int(clock) - max(stamps)) / 86400 if stamps and re.fullmatch(r"\d{9,11}", clock) else None


def _witnesses(scan, findings, bad) -> None:
    """Every finding needs something in the raw output that shows it."""
    seen, _ = scan.sockets()
    outside = {f"{s['proto']}/{s['port']}" for s in seen if not s["local"]}
    rows = {f"{r.get('proto')}/{r.get('port')}" for r in scan.programs() if r and r.get("seen") is True}
    enabled = scan.text("enabled_services")
    wall = scan.firewall()
    age = _list_age(scan)
    shown = {
        "firewall-off": lambda: wall["on"] is False,
        "firewall-open": lambda: wall["default"] == "allow"
        or 'DEFAULT_INPUT_POLICY="ACCEPT"' in scan.text("firewall_config"),
        "security-updates": lambda: re.search(r"\[upgradable from: ", scan.text("upgradable")),
        "other-updates": lambda: re.search(r"\[upgradable from: ", scan.text("upgradable")),
        "update-list-old": lambda: age is not None and age > 7,
        "auto-updates-off": lambda: scan.text("auto_updates") or not scan.lines("auto_updates"),
        "restart": lambda: (scan.obs.get("reboot_required") or {}).get("ok"),
        "support-ended": lambda: _codename(scan) and _month(scan) >= LAST_SUPPORTED.get(_codename(scan), "0"),
        "support-ending": lambda: _codename(scan) in LAST_SUPPORTED,
        "broken-packages": lambda: scan.text("dpkg_health").strip(),
        "remote-login-public": lambda: _internet_login(scan) == "other",
        "remote-login-admin": lambda: _internet_login(scan) == "admin",
        "auto-updates-stuck": lambda: age is not None and age > 7
        and '::Unattended-Upgrade "1"' in scan.text("auto_updates"),
        "rule-without-effect": lambda: _shadowed(wall),
        "remote-login-tunnel": lambda: _tunnel_logins(scan),
        "remote-control": lambda: re.search(
            r"^(teamviewerd|anydesk|rustdesk|nxserver|splashtop-streamer|SRStreamer|dwagent|chrome-remote-desktop"
            r"|meshagent|connectwisecontrol|screenconnect|supremo)\S*\.service ",
            scan.text("enabled_services") + "\n" + scan.text("active_services"), re.M),
        "startup-by-hand": lambda: any(r.get("package") == "" for r in filter(None, scan.startup())),
        "several-admins": lambda: scan.text("sudo_group").count(",") >= 1,
        "planted-text": lambda: True, "odd-output": lambda: True,
        "desktop-apps": lambda: bool(outside),
    }
    for id, f in findings.items():
        kind, _, rest = id.partition(":")
        if kind == "exposed":
            ok = bool(outside)
        elif kind == "unknown-programs":
            ok = set(rest.split(",")) <= outside
        elif kind == "program":
            ok = set(rest.split(":")[-1].split(",")) <= outside & rows
        elif kind in ("startup-editable", "startup-lookalike"):
            ok = any(r.get("unit") == rest and (_root_uses_an_open_file(r) if kind == "startup-editable"
                                                else r.get("package") == "") for r in filter(None, scan.startup()))
        elif kind == "unpackaged-service":
            ok = any(_nobody_installed(r) for r in filter(None, scan.programs())
                     if f"{r.get('proto')}/{r.get('port')}" == rest.split(":")[-1])
        elif kind == "interface-open":
            ok = rest in _opened(wall)
        elif kind in ("file-changed", "file-deleted", "editable-by-user", "old-version-running", "hidden-place",
                      "disguised-program", "among-system-files"):
            ok = any(_file_trouble(r) == kind and f"{r.get('proto')}/{r.get('port')}" in rest.split(",")
                     for r in filter(None, scan.programs()))
        elif kind == "next-start":
            ok = any(re.search(rf"^{re.escape(u)}(\.service)?\s+enabled", enabled, re.M)
                     for u in UNITS)
        else:
            ok = kind in shown and shown[kind]()
        if not ok:
            bad.append(f"nothing in the scan shows '{f['title']}'")


def _shadowed(wall: dict) -> bool:
    """Is there a blocking rule that comes after one accepting the same or more?"""
    def reach(rule):
        ports = re.search(r"([\d,:]+)?(?:/(tcp|udp))?$", rule["to"].replace("Anywhere", "").strip())
        ranges = [[int(x) for x in p.split(":")] for p in (ports[1] or "0:65535").split(",")]
        return ports[2], [(r[0], r[-1]) for r in ranges]

    rules = [r for r in wall["rules"] or [] if r["way"] == "IN" and not r["extra"]]
    for n, late in enumerate(rules):
        for early in rules[:n]:
            if late["accept"] or not early["accept"] or late["versions"] != early["versions"]:
                continue
            (proto, ports), (wide, more) = reach(late), reach(early)
            if (wide is None or wide == proto) \
                    and all(any(a <= x and y <= b for a, b in more) for x, y in ports) \
                    and (not early["ranges"] or late["ranges"] and all(
                        any(v == w and a <= x and y <= b for w, a, b in early["ranges"])
                        for v, x, y in late["ranges"])):
                return True
    return False


def _severity_ok(f: dict, report: dict, scan) -> bool:
    kind, _, rest = f["id"].partition(":")
    ports, severity = report["ports"], f["severity"]

    def after_reach(base: str, here: list) -> str:
        """One step down when not everyone gets in, one up from medium when the internet does."""
        open_ones = [p for p in here if p["reach"] == "everyone"]
        if not open_ones:
            return LEVELS[max(0, LEVELS.index(base) - 1)]
        if base in ("medium", "high") and any(scan.faces_the_internet(scan.host(p)) for p in open_ones):
            return LEVELS[LEVELS.index(base) + 1]
        return base

    if kind in ("firewall-off", "firewall-open"):
        return severity == ("high" if scan.faces_the_internet() else "medium")
    if kind == "interface-open":
        return severity == ("medium" if _cable_or_wifi(rest) else "low")
    if kind == "among-system-files":
        rows = [r for r in filter(None, scan.programs()) if _file_trouble(r) == kind
                and f"{r.get('proto')}/{r.get('port')}" in rest.split(",")]
        reached = {(p["proto"], p["port"], p["address"].replace("*", "::")) for p in ports
                   if p["reach"] not in ("", "nobody")}
        loud = any(r.get("uid") == 0 and (r["proto"], r["port"], r["address"]) in reached for r in rows)
        return severity == ("high" if loud else "medium")
    if kind == "remote-login-tunnel":
        disguise = any(o["id"].startswith(("disguised-program", "hidden-place", "startup-lookalike"))
                       for o in report["findings"])
        return severity == ("high" if disguise else "info")
    if kind in ("exposed", "next-start"):
        if rest == "ssh":
            text = scan.text("ssh_settings")
            password = re.search(r"^(passwordauthentication|kbdinteractiveauthentication) yes$", text, re.M)
            if not text or not scan.complete("ssh_settings"):
                base = "medium"
            elif password and re.search(r"^permitemptypasswords yes$", text, re.M):
                base = "critical"
            else:
                base = "info" if not password else \
                    "high" if re.search(r"^permitrootlogin yes$", text, re.M) else "medium"
        else:
            base = EXPOSED.get(rest)
        if base is None:
            return False
        if kind == "next-start":
            higher = after_reach(base, [{"reach": "everyone", "line": 0}])
            return severity in (higher if scan.faces_the_internet() else base, LEVELS[max(0, LEVELS.index(base) - 1)])
        return severity == after_reach(base, [p for p in ports if p["result"] == f["id"]])
    if kind == "unknown-programs":
        return severity == after_reach("medium", [p for p in ports if p["result"] == kind])
    if kind == "unpackaged-service":
        return severity in {after_reach("medium", [p]) for p in ports
                            if f"{p['proto']}/{p['port']}" == rest.split(":")[-1]}
    if kind == "program":
        places = set(rest.split(":")[-1].split(","))
        here = [p for p in ports if p["result"] == "program" and f"{p['proto']}/{p['port']}" in places]
        lines = {p["line"] for p in here}
        rows = [r for s in scan.sockets()[0] if s["line"] in lines for r in scan.behind(s)]
        base = "low" if rows and all(map(_trustworthy, rows)) else "medium"
        return severity == after_reach(base, here)
    return severity in FIXED.get(kind, set())


def _verdict(report, bad) -> None:
    scan = Scan(report["observations"])
    levels = [f["severity"] for f in report["findings"]]
    if levels != sorted(levels, key=LEVELS.index, reverse=True):
        bad.append("the findings are not in order of severity")
    for f in report["findings"]:
        if not _severity_ok(f, report, scan):
            bad.append(f"the severity of '{f['title']}' does not follow the rules")
    essential = ESSENTIAL | ({"programs"} if scan.saw_everyone() or scan.as_root() else set())
    gaps = [c for c in report["checks"] if c["state"] == "unknown" and c["id"] in essential]
    expected = "at_risk" if {"critical", "high"} & set(levels) else \
        "needs_attention" if "medium" in levels else "incomplete" if gaps else "good"
    if report["overall"] != expected:
        bad.append(f"the overall verdict should be {expected}")


def _commands_and_text(report, scan, bad) -> None:
    for f in report["findings"]:
        command = f["fix_command"]
        units = re.fullmatch(r"sudo systemctl disable --now ((?:[a-z0-9.\-]+ ?)+)", command)
        if command not in COMMANDS and not (units and set(units[1].split()) <= UNITS):
            bad.append(f"the command for '{f['title']}' is not one this tool may suggest")
        if f["evidence_collector"] and f["evidence_collector"] not in scan.obs:
            bad.append(f"'{f['title']}' points to output that is not in the scan")
        if not 0 < len(f["title"]) < 70:
            bad.append("a finding has no title, or one that is too long")
    prose = [report["headline"], *report["points"], *[c["detail"] for c in report["checks"]]]
    prose += [f[key] for f in report["findings"]
              for key in ("title", "what_it_means", "evidence", "fix_command", "fix_explanation")]
    if any(not ch.isprintable() for text in prose for ch in text):
        bad.append("the report contains control characters")


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__.split("\n\n")[1].strip(), file=sys.stderr)
        return 2
    try:
        with (sys.stdin if sys.argv[1] == "-" else open(sys.argv[1], encoding="utf-8")) as handle:
            report = json.load(handle)
    except (OSError, ValueError) as exc:
        print(f"Could not read the report: {exc}", file=sys.stderr)
        return 2
    if not isinstance(report, dict) or "checks" not in report or "observations" not in report:
        print("This report was not made by the rules engine, so it cannot be checked.", file=sys.stderr)
        return 2
    problems = check(report)
    for p in problems:
        print(f"- {p}")
    print("The report holds." if not problems else f"{len(problems)} problem(s).")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
