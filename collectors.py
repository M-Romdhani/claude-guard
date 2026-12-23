"""Deterministic, read-only system collectors.

Nothing in this module changes system state, and nothing here decides what is
good or bad. Every command is a fixed argv list in COLLECTORS -- there is no
path by which text read from the machine can become a command executed here.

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

import os
import subprocess
from dataclasses import asdict, dataclass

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


def _find(binary: str) -> str | None:
    """Look in the system directories only. A normal account on Debian has no
    /usr/sbin in PATH, which used to read as "ufw not installed"."""
    for directory in SEARCH_DIRS:
        candidate = os.path.join(directory, binary)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def run_one(name: str) -> Observation:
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
    total = len(COLLECTORS)
    results = []
    for i, name in enumerate(COLLECTORS, start=1):
        results.append(run_one(name))
        if on_progress is not None:
            on_progress(i, total, name)
    return results
