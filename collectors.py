"""Deterministic, read-only system collectors.

Nothing in this module changes system state, and nothing here decides what is
good or bad. Every command is a fixed argv list in COLLECTORS or, for the two
collectors that are not a single command, in WHERE_FROM -- there is no path by
which text read from the machine can become a command executed here.

What the rules need from this layer is not only the text but how it was
obtained, so three things are recorded that a human reader would not miss:

- the exit code, and errors kept apart from output, so "empty because healthy"
  and "empty because denied" stay different;
- whether the output was cut, so a cut list is never mistaken for a short one;
- a fixed language and PATH, so the wording does not follow the user's locale
  and tools in /usr/sbin are found from a normal account.

This file is also installed root-owned beside the polkit helper, which imports
it on its own. Keep it free of imports from the rest of the project.
"""

from __future__ import annotations

import grp
import hashlib
import ipaddress
import json
import os
import pwd
import re
import shlex
import stat
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

# A desktop with thousands of pending packages stays well below this. It exists
# so a runaway command cannot fill the report, and a cut is always recorded.
MAX_OUTPUT_CHARS = 200_000

SEARCH_DIRS = ("/usr/sbin", "/usr/bin", "/sbin", "/bin")
ENVIRONMENT = {"PATH": ":".join(SEARCH_DIRS), "LC_ALL": "C", "LANG": "C"}


@dataclass
class Observation:
    name: str
    description: str
    command: str
    output: str
    ok: bool
    # Absent from reports made by an older installed helper. The rules treat a
    # blank status as "an older collector wrote this" and trust it less.
    status: str = ""             # ran | missing | timeout | failed
    exit_code: int | None = None
    errors: str = ""
    truncated: bool = False

    def as_dict(self) -> dict:
        return asdict(self)


# name -> (human description, argv)
COLLECTORS: dict[str, tuple[str, list[str]]] = {
    "clock": ("Current time, so the same scan always gives the same report",
              ["date", "-u", "+%s"]),
    "kernel": ("Running kernel version", ["uname", "-r"]),
    "os_release": ("Distribution and version", ["cat", "/etc/os-release"]),
    "addresses": ("Network interfaces and their addresses",
                  ["ip", "-brief", "address", "show"]),
    "listening_ports": (
        "Sockets the machine is listening on. Addresses on 127.0.0.1/::1 are "
        "local-only; 0.0.0.0/[::] are reachable from the network.",
        ["ss", "-tulnp"],
    ),
    "firewall_rules": ("Live ufw rule set (needs root; may be denied)", ["ufw", "status", "verbose"]),
    "firewall_config": ("Whether ufw is set to be on, and what it does by default",
                        ["cat", "/etc/ufw/ufw.conf", "/etc/default/ufw"]),
    "ssh_settings": ("Effective SSH server settings (needs root; may be denied)", ["sshd", "-T"]),
    "dpkg_health": ("Half-installed packages (empty output = healthy)", ["dpkg", "-C"]),
    "upgradable": ("Packages with pending updates", ["apt", "list", "--upgradable"]),
    "apt_freshness": ("When the update list was last refreshed",
                      ["stat", "-c", "%Y %n", "/var/lib/apt/periodic/update-success-stamp",
                       "/var/lib/apt/lists"]),
    "reboot_required": ("Pending-reboot marker", ["cat", "/var/run/reboot-required"]),
    "reboot_packages": ("Packages waiting for that reboot", ["cat", "/var/run/reboot-required.pkgs"]),
    "auto_updates": ("Automatic update settings, all files merged",
                     ["apt-config", "dump", "APT::Periodic"]),
    "sudo_group": ("Accounts holding sudo rights", ["getent", "group", "sudo"]),
    "lan_neighbours": ("Other devices seen on the local network", ["ip", "neigh", "show"]),
    "recent_logins": ("Recent login history, with addresses", ["last", "-i", "-n", "20"]),
    "enabled_services": (
        "Services, sockets and timers set to start automatically at next boot. "
        "One listed here but NOT currently listening may still open a network "
        "port after a reboot.",
        ["systemctl", "list-unit-files", "--type=service,socket,timer", "--state=enabled",
         "--no-pager", "--no-legend"],
    ),
    "active_services": (
        "Services and sockets running now",
        ["systemctl", "list-units", "--type=service,socket", "--state=active",
         "--no-pager", "--no-legend", "--plain"],
    ),
}


# The first of two collectors that are not a single command. It follows each listening
# socket to the process holding it, the file that process runs and the package
# that installed the file.
PROGRAMS = "port_programs"
PROGRAMS_DESCRIPTION = (
    "The program behind each open port: which file it runs, which package installed that file, "
    "whether the file is still as installed, and who could change it. Programs of other accounts "
    "need administrator rights.")
PROGRAMS_READS = "read /proc and the package database"

# The second one: the files behind what systemd starts by itself.
STARTUP = "startup_files"
STARTUP_DESCRIPTION = (
    "Services that start by themselves and are out of the ordinary: no package installed them, or an "
    "account other than root could change what they run. The last line counts the ordinary ones.")
STARTUP_READS = "read /etc/systemd/system and the package database"

COMMANDS = {**{name: " ".join(argv) for name, (_, argv) in COLLECTORS.items()},
            PROGRAMS: PROGRAMS_READS, STARTUP: STARTUP_READS}


def _find(binary: str) -> str | None:
    """Look in the system directories only. A normal account on Debian has no
    /usr/sbin in PATH, which used to read as "ufw not installed"."""
    for directory in SEARCH_DIRS:
        candidate = os.path.join(directory, binary)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def run_one(name: str) -> Observation:
    if name == PROGRAMS:
        return port_programs()
    if name == STARTUP:
        return startup_files()
    description, argv = COLLECTORS[name]
    command = " ".join(argv)

    binary = _find(argv[0])
    if binary is None:
        return Observation(name, description, command, "", False,
                           status="missing", errors=f"{argv[0]} is not installed")

    try:
        # Decoded leniently: one badly encoded byte in a device or unit name
        # must not be able to stop the whole scan.
        proc = subprocess.run([binary, *argv[1:]], capture_output=True, timeout=25,
                              stdin=subprocess.DEVNULL, env=ENVIRONMENT,
                              encoding="utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        return Observation(name, description, command, "", False,
                           status="timeout", errors="no answer within 25 seconds")
    except OSError as exc:
        return Observation(name, description, command, "", False,
                           status="failed", errors=str(exc))

    output = proc.stdout.rstrip()
    truncated = len(output) > MAX_OUTPUT_CHARS
    return Observation(name, description, command, output[:MAX_OUTPUT_CHARS],
                       proc.returncode == 0, status="ran", exit_code=proc.returncode,
                       errors=proc.stderr.strip()[:2000], truncated=truncated)


def collect_all(on_progress=None) -> list[Observation]:
    """Run every collector, optionally reporting progress as each one finishes.

    on_progress(index, total, name) is called after each command so a caller can
    show which command is running.
    """
    names = list(COMMANDS)
    total = len(names)
    results = []
    for i, name in enumerate(names, start=1):
        results.append(run_one(name))
        if on_progress is not None:
            on_progress(i, total, name)
    return results


# ---------- the program behind each open port ----------
#
# One JSON object per line. Everything in it is copied or measured, never judged:
#
#   proto, address, port   from the kernel's own socket table
#   account   who runs the program, or who opened the socket when it was not seen
#   seen      false when the process could not be looked at; nothing below then
#   uid       the account's number: 0 is root, 1 to 999 are accounts for services
#   pid, file the running file, as the kernel gives it (a program cannot fake it)
#   runs      the script, for an interpreter such as python3 or node. This one is
#             the program's own claim, because it comes from its command line
#   unit      the systemd unit or scope it belongs to
#   inside    docker, podman, lxc, flatpak or snap, when it is not a normal program
#   state     same      the file at that path is the one running
#             replaced  the file was exchanged after the program started
#             deleted   there is no file there any more
#             elsewhere the path means something else outside its container
#   package, version, about, intact, origin
#             who installed it. intact compares the running file with the checksum
#             the package brought, and intact_now the one that replaced it; about
#             is the package's own one-line description
#   changeable_by   root, or the first other account, group or "everyone" that
#             could change the file or a folder above it

MAX_SOCKETS = 400
MAX_HASHED_BYTES = 600_000_000

DISTRIBUTIONS = '"^(Ubuntu|UbuntuESM|UbuntuESMApps|Debian|Debian Backports|linuxmint)$"'
# Fixed questions for apt. The order matters: the first list a package is in wins.
WHERE_FROM = (
    ("distribution", ["apt", "list", f"?narrow(?installed,?origin({DISTRIBUTIONS}))"]),
    ("distribution, another version", ["apt", "list", f"?and(?installed,?any-version(?origin({DISTRIBUTIONS})))"]),
    ("no repository", ["apt", "list", "?and(?installed,?obsolete)"]),
    ("another repository", ["apt", "list", "?installed"]),
)

INTERPRETERS = re.compile(
    r"(python|pypy|perl|ruby|node|php|lua|gjs|java|tclsh|wish)[\d.]*(-cgi|-fpm|-console|js)?\Z"
    r"|(ba|da|z|k|fi)?sh\Z|deno\Z|bun\Z|dotnet\Z|mono(-sgen)?\Z")
_CONTAINER = re.compile(r"(docker|libpod|crio|cri-containerd)-[0-9a-f]{12}|/(docker|lxc|buildkit)/[^/]"
                        r"|(lxc)\.payload|(kubepods)")


def _hex_address(text: str) -> str:
    """/proc/net prints addresses as 32-bit words in the machine's byte order."""
    raw = bytes.fromhex(text)
    if sys.byteorder == "little":
        raw = b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))
    return str(ipaddress.ip_address(raw))


def _open_sockets() -> list:
    """(proto, address, port, account number, inode) of everything that waits for input."""
    found = []
    for proto, waiting in (("tcp", "0A"), ("tcp6", "0A"), ("udp", "07"), ("udp6", "07")):
        try:
            lines = Path(f"/proc/net/{proto}").read_text().split("\n")[1:]
        except OSError:
            continue
        for parts in (line.split() for line in lines):
            if len(parts) > 9 and parts[3] == waiting:
                address, _, port = parts[1].rpartition(":")
                found.append((proto[:3], _hex_address(address), int(port, 16), int(parts[7]), parts[9]))
    return sorted(set(found))


def _holders(inodes: set) -> tuple[dict, int]:
    """socket inode -> process ids holding it, and how many processes were closed to us"""
    held, closed = {}, 0
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            links = [os.readlink(f"/proc/{pid}/fd/{fd}") for fd in os.listdir(f"/proc/{pid}/fd")]
        except PermissionError:
            closed += 1
            continue
        except OSError:
            continue                     # it ended while we looked
        for link in links:
            if link.startswith("socket:[") and link[8:-1] in inodes:
                held.setdefault(link[8:-1], set()).add(int(pid))
    return held, closed


def _account(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def _used_group(gid: int) -> str:
    """The group's name if anyone is in it, else "". Debian gives /usr/local to a
    group that is normally empty, and an empty group can change nothing."""
    try:
        group = grp.getgrgid(gid)
    except KeyError:
        return str(gid)
    return group.gr_name if group.gr_mem or any(a.pw_gid == gid for a in pwd.getpwall()) else ""


def _who_could_change(path: str) -> str:
    """root, or the first other party with write access to the file or a folder above it."""
    while True:
        try:
            info = os.lstat(path)
        except OSError:
            return "unknown"
        sticky_folder = stat.S_ISDIR(info.st_mode) and info.st_mode & stat.S_ISVTX
        if info.st_uid != 0:
            return _account(info.st_uid)
        if not stat.S_ISLNK(info.st_mode) and not sticky_folder:
            if info.st_mode & stat.S_IWOTH:
                return "everyone"
            if info.st_mode & stat.S_IWGRP and info.st_gid != 0 and _used_group(info.st_gid):
                return f"group {_used_group(info.st_gid)}"
        if path == "/":
            return "root"
        path = os.path.dirname(path)


def _same_file(a: str, b: str) -> bool:
    try:
        return os.path.samestat(os.stat(a), os.stat(b))
    except OSError:
        return False


def _script(pid: int, arguments: list) -> str:
    """The file an interpreter was told to run. Only a path or a module name is
    kept, never the rest of the command line, which can hold passwords."""
    try:
        folder = os.readlink(f"/proc/{pid}/cwd")
    except OSError:
        folder = "/"
    for before, word in zip(arguments, arguments[1:]):
        if before == "-m" and re.match(r"[A-Za-z_][\w.]{0,99}\Z", word):
            return f"-m {word}"
        if word.startswith("-"):
            continue
        path = os.path.normpath(os.path.join(folder, word))
        # Looked up inside the process's own view, so a container's path is
        # never mistaken for one of ours.
        if os.path.isfile(f"/proc/{pid}/root{path}"):
            return path
    return ""


def _unit_and_container(groups: str) -> tuple[str, str]:
    """The systemd unit and the container kind, from /proc/<pid>/cgroup."""
    paths = [line.split(":", 2)[2] for line in groups.split("\n")
             if re.match(r"0::|\d+:name=systemd:", line)]
    match = next(filter(None, map(_CONTAINER.search, paths)), None)
    kind = next(filter(None, match.groups())) if match else ""
    unit = next((part for path in paths for part in reversed(path.split("/"))
                 if part.endswith((".service", ".scope"))), "")
    return unit, {"": "", "libpod": "podman", "lxc": "lxc"}.get(kind, "docker")


def _process(pid: int) -> dict | None:
    """What the kernel says about one process, or None when it will not say."""
    base = f"/proc/{pid}"
    try:
        path = os.readlink(f"{base}/exe")
        groups = Path(f"{base}/cgroup").read_text()
        arguments = Path(f"{base}/cmdline").read_bytes().decode("utf-8", "replace").split("\0")
        uid = int(re.search(r"^Uid:\s+\d+\s+(\d+)", Path(f"{base}/status").read_text(), re.M)[1])
    except OSError:
        return None
    gone = path.endswith(" (deleted)")
    path = re.sub(r"\.dpkg-(tmp|new)\Z", "", path.removesuffix(" (deleted)"))

    unit, inside = _unit_and_container(groups)
    if not inside and ("app-flatpak-" in unit or path.startswith("/app/")):
        inside = "flatpak"
    elif not inside and path.startswith("/snap/"):
        inside = "snap"

    here = _same_file(f"{base}/exe", path)
    state = "same" if here else "elsewhere" if not gone else \
        "replaced" if os.path.isfile(path) else "deleted"
    found = {"pid": pid, "account": _account(uid), "uid": uid, "file": path, "unit": unit,
             "inside": inside, "state": state,
             "changeable_by": _who_could_change(path) if state in ("same", "replaced") else "unknown"}
    if INTERPRETERS.match(os.path.basename(path)):
        script = _script(pid, arguments)
        found["runs"] = script
        if script.startswith("/") and found["changeable_by"] == "root" and state == "same":
            found["changeable_by"] = _who_could_change(script)
    return found


def _names_for(path: str) -> list:
    """/usr/bin/x may be listed as /bin/x by a package older than the merge of the two."""
    return [path] + ([path[4:]] if re.match(r"/usr/(bin|sbin|lib\w*)/", path) else [])


def _owners(paths: set, database: Path) -> dict:
    """path -> (package, the name under which the package lists it)"""
    moved_to, moved_from = {}, {}        # diversions: one package moves another's file aside
    try:
        lines = (database / "diversions").read_text().split("\n")
    except OSError:
        lines = []
    for original, new, mover in zip(lines[::3], lines[1::3], lines[2::3]):
        moved_to[new] = (original, mover)
        moved_from[original] = mover
    wanted = {}
    for path in paths:
        for name in _names_for(path):
            original, mover = moved_to.get(name, (name, ""))
            wanted.setdefault(original.encode(), []).append((path, mover, moved_from.get(name)))
    found = {}
    for listing in sorted((database / "info").glob("*.list")):
        try:
            text = b"\n" + listing.read_bytes()
        except OSError:
            continue
        for name, uses in wanted.items():
            if b"\n" + name + b"\n" not in text:
                continue
            package = listing.name[:-5]
            for path, not_from, only_from in uses:
                if package.split(":")[0] != not_from and only_from in (None, package.split(":")[0]):
                    found.setdefault(path, (package, name.decode()))
    return found


def _checksum(path: str) -> str:
    """MD5, because that is what packages carry. It shows a changed file; it is
    no defence against someone who can also change the package database."""
    digest = hashlib.md5(usedforsecurity=False)
    with open(path, "rb") as handle:
        if os.fstat(handle.fileno()).st_size > MAX_HASHED_BYTES:
            raise OSError("too large to check")
        while block := handle.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def _intact(running: str, package: str, listed_as: str, database: Path) -> bool | None:
    """Does this file match the checksum its package brought? None = cannot say."""
    try:
        sums = (database / "info" / f"{package}.md5sums").read_text().split("\n")
        expected = next((line[:32] for line in sums if line[34:] == listed_as[1:]), None)
        return None if expected is None else _checksum(running) == expected
    except (OSError, UnicodeDecodeError):
        return None


def _package_records(names: set, database: Path) -> dict:
    """package -> its record in the database, for the few that are wanted"""
    try:
        blocks = (database / "status").read_text(errors="replace").split("\n\n")
    except OSError:
        return {}
    records = {}
    for block in blocks:
        name = block[9:block.find("\n")] if block.startswith("Package: ") else ""
        if name in {n.split(":")[0] for n in names}:
            fields = dict(re.findall(r"^(Version|Architecture|Description): (.*)$", block, re.M))
            records[f"{name}:{fields.get('Architecture')}"] = records[name] = fields
    return records


def _origins(names: set) -> dict:
    """package -> the first of the WHERE_FROM lists it is in"""
    if not names or _find("apt") is None:
        return {}
    running = [(label, subprocess.Popen([_find("apt"), *argv[1:]], stdout=subprocess.PIPE, env=ENVIRONMENT,
                                        stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
               for label, argv in WHERE_FROM]
    lists, complete = {}, True
    for label, process in running:
        try:
            output, _ = process.communicate(timeout=25)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            output = b""
        # An empty answer with an error means an apt that does not know the question.
        complete = complete and process.returncode == 0
        lists[label] = {line.split(b"/")[0].decode("ascii", "replace") for line in output.split(b"\n") if b"/" in line}
    if not complete:
        return {}
    return {name: label for label in reversed(list(lists)) for name in names
            if name.split(":")[0] in lists[label]}


def port_programs(database: Path = Path("/var/lib/dpkg")) -> Observation:
    def answer(output: str, status: str = "ran", code: int | None = 0, errors: str = "", cut: bool = False):
        return Observation(PROGRAMS, PROGRAMS_DESCRIPTION, PROGRAMS_READS, output, status == "ran",
                           status, code, errors, cut)

    if not os.path.exists("/proc/net/tcp"):
        return answer("", "missing", None, "/proc is not available")
    sockets = _open_sockets()
    held, closed = _holders({inode for *_, inode in sockets})
    processes = {pid: _process(pid) for pid in sorted({p for pids in held.values() for p in pids})}

    # Whose file is it? For a script, the script counts: the interpreter is
    # nearly always a packaged file, and says nothing about what it runs.
    subject = {pid: p.get("runs", p["file"]) for pid, p in processes.items()
               if p and p["state"] in ("same", "replaced") and not p["inside"]
               and p.get("runs", "/").startswith("/")}
    owners = _owners(set(subject.values()), database) if (database / "info").is_dir() else None
    packages = {package for package, _ in (owners or {}).values()}
    records, origins = _package_records(packages, database), _origins(packages)
    for pid, path in subject.items():
        p = processes[pid]
        if owners is None:
            continue                     # not a dpkg system: say nothing rather than "no package"
        package, listed_as = owners.get(path, ("", ""))
        p["package"] = package.split(":")[0]
        if package:
            record = records.get(package) or records.get(package.split(":")[0]) or {}
            running = path if path != p["file"] else f"/proc/{pid}/exe"
            p.update(version=record.get("Version", ""), about=record.get("Description", "")[:200],
                     origin=origins.get(package, ""), intact=_intact(running, package, listed_as, database))
            if p["state"] == "replaced":
                p["intact_now"] = _intact(path, package, listed_as, database)

    lines = []
    for proto, address, port, uid, inode in sockets[:MAX_SOCKETS]:
        socket = {"proto": proto, "address": address, "port": port, "account": _account(uid)}
        seen = [processes[pid] for pid in sorted(held.get(inode, ())) if processes.get(pid)]
        unique = {json.dumps({**p, "pid": 0}, sort_keys=True): p for p in reversed(seen)}
        for p in sorted(unique.values(), key=lambda p: p["pid"]) or [None]:
            lines.append(json.dumps({**socket, "seen": bool(p), **(p or {})}))
    note = f"{closed} processes belong to other accounts and could not be looked at" if closed else ""
    output = "\n".join(lines)
    return answer(output[:MAX_OUTPUT_CHARS], errors=note,
                  cut=len(sockets) > MAX_SOCKETS or len(output) > MAX_OUTPUT_CHARS)


# ---------- the files behind what starts by itself ----------
#
# One JSON object per service that is out of the ordinary, then a count:
#
#   unit, file      the service and the unit file systemd reads
#   package         who installed that file; "" = no package, null = not looked up
#   account         who it runs as
#   runs            the files it starts, scripts included
#   changeable_by   root, or the first other account that could change the unit
#                   file, one of the files it runs, or a folder above them
#   changeable      which file that is

UNIT_FOLDERS = ("/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system",
                "/usr/lib/systemd/system", "/lib/systemd/system")


def _unit_file(name: str, folders: tuple) -> str:
    template = re.sub(r"@.*(\.\w+)\Z", r"@\1", name)
    for folder in folders:
        for candidate in (name, template):
            if os.path.isfile(f"{folder}/{candidate}"):
                return f"{folder}/{candidate}"
    return ""


def _settings(files: list) -> list:
    """(key, value) pairs of a unit and its drop-ins, long lines joined."""
    pairs = []
    for path in files:
        try:
            text = Path(path).read_text(errors="replace")
        except OSError:
            continue
        for line in text.replace("\\\n", " ").split("\n"):
            key, equals, value = line.partition("=")
            if equals and re.match(r"[A-Za-z]+\s*\Z", key):
                pairs.append((key.strip(), value.strip()))
    return pairs


def _started_files(settings: list) -> list:
    """The programs a service starts, and the scripts it hands to an interpreter."""
    commands: dict = {}
    for key, value in settings:
        if key.startswith("Exec"):
            # An empty value clears what came before, which is how a drop-in replaces it.
            commands[key] = commands.get(key, []) + [value] if value else []
    files = []
    for value in (v for values in commands.values() for v in values):
        try:
            words = shlex.split(value)
        except ValueError:
            words = value.split()
        words[:1] = [words[0].lstrip("-@:+!|")] if words else []
        script = words and INTERPRETERS.match(os.path.basename(words[0]))
        # Settings files and the like are handed over too; only what gets run counts.
        files += [w for i, w in enumerate(words) if w.startswith("/") and "%" not in w
                  and (i == 0 or os.path.isfile(w) and (script or os.access(w, os.X_OK)))]
    return list(dict.fromkeys(files))


def _enabled_services(folder: str, folders: tuple) -> list:
    """Services systemd starts at boot, directly or through a timer, socket or path."""
    names = set()
    for link in Path(folder).glob("*.*/*"):
        if not link.parent.name.endswith((".wants", ".requires")):
            continue
        name, kind = link.name, link.suffix
        if kind in (".timer", ".socket", ".path"):
            named = [v for k, v in _settings([_unit_file(name, folders)]) if k in ("Unit", "Service") and v]
            name = named[-1] if named else link.stem + ".service"
        if name.endswith(".service"):
            names.add(name)
    return sorted(names)


def startup_files(database: Path = Path("/var/lib/dpkg"), folders: tuple = UNIT_FOLDERS) -> Observation:
    def answer(output: str, status: str, code: int | None, errors: str = "") -> Observation:
        return Observation(STARTUP, STARTUP_DESCRIPTION, STARTUP_READS, output[:MAX_OUTPUT_CHARS], status == "ran",
                           status, code, errors, len(output) > MAX_OUTPUT_CHARS)

    if not os.path.isdir(folders[0]):
        return answer("", "missing", None, f"there is no {folders[0]}")
    found = []
    for name in _enabled_services(folders[0], folders):
        path = _unit_file(name, folders)
        if not path:
            continue                     # enabled, but its file is gone: nothing will start
        drop_ins = sorted(str(f) for folder in folders for f in Path(f"{folder}/{name}.d").glob("*.conf"))
        settings = _settings([path, *drop_ins])
        runs = _started_files(settings)
        account = next((v for k, v in reversed(settings) if k == "User" and v), "root")
        who = {f: _who_could_change(f) for f in [os.path.realpath(path), *drop_ins, *map(os.path.realpath, runs)]
               if os.path.exists(f)}
        loose = next((f for f, by in who.items() if by not in ("root", "unknown")), "")
        found.append({"unit": name, "file": os.path.realpath(path), "account": account, "runs": runs[:6],
                      "changeable_by": who.get(loose, "root"), "changeable": loose})
    known = (database / "info").is_dir()
    owners = _owners({row["file"] for row in found}, database) if known else {}
    lines, ordinary = [], 0
    for row in found:
        row["package"] = owners.get(row["file"], ("",))[0].split(":")[0] if known else None
        if row["package"] and row["changeable_by"] == "root":
            ordinary += 1
        else:
            lines.append(json.dumps(row))
    return answer("\n".join([*lines, json.dumps({"ordinary": ordinary})]), "ran", 0)
