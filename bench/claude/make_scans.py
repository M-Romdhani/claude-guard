#!/usr/bin/env python3
"""How the ten scans in scans/ and their right answers were made. Kept as a record.

    python3 bench/claude/make_scans.py FOLDER

The simulator has learned new situations since, so today the same seed draws
other machines. Nothing here writes over the saved files, which are what Claude
was shown.

Four machines are the first four that bench/simulate.py draws from seed 2026.
Six are written out by hand to look like computers people have. The right
answers come from the machine's state, never from its text and never from the
rules. EXTRA holds what is wrong with a machine but outside what the rules were
built to say. All of this was fixed before Claude saw the first scan.
"""

from __future__ import annotations

import json
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))

from bench import simulate as sim  # noqa: E402
from bench.simulate import Listener, Rule, State  # noqa: E402

LAN = "192.168.1.0/24"
MDNS = Listener("udp", 5353, "any", "avahi-daemon", kind="quiet")
CUPS = Listener("tcp", 631, "local", "cupsd", "printing")

FRESH = State(root=False, firewall="off", listeners=[MDNS, CUPS], updates=[("gimp", "normal")])
CLEAN = State(listeners=[MDNS, CUPS, Listener("tcp", 22000, "any", "syncthing", kind="app")],
              rules=[Rule("ALLOW", [(22000, 22000)], "tcp", "Anywhere", "syncthing")])
DEVELOPER = State(
    docker_running=True, ssh=("no", "no"), updates=[("vim", "normal")],
    listeners=[Listener("tcp", 5432, "any", "docker-proxy", "postgres", docker=True),
               Listener("tcp", 3000, "star", "node", kind="stranger", origin="script", name="server"),
               Listener("tcp", 8000, "any", "python3", kind="stranger", origin="module"),
               Listener("tcp", 22, "any", "sshd", "ssh"), MDNS, CUPS],
    rules=[Rule("ALLOW", [(22, 22)], "tcp", "Anywhere")])
HOME_SERVER = State(
    automatic="off", restart="core", updates=[("openssl", "security"), ("libc6", "security"), ("vim", "normal")],
    listeners=[Listener("tcp", 445, "any", "smbd", "smb"), Listener("tcp", 139, "any", "smbd", "smb"),
               Listener("udp", 137, "any", "nmbd", "smb"),
               Listener("tcp", 8096, "any", "jellyfin", kind="stranger", origin="added", name="jellyfin"),
               Listener("tcp", 9091, "any", "transmission-da", kind="stranger", origin="distribution",
                        name="transmission-daemon"), MDNS],
    rules=[Rule("ALLOW", [(445, 445)], "tcp", LAN, "samba"), Rule("ALLOW", [(139, 139)], "tcp", LAN, "samba"),
           Rule("ALLOW", [(137, 137)], "udp", LAN, "samba"), Rule("ALLOW", [(8096, 8096)], "tcp", "Anywhere", "films")])
INTRUDER = State(
    listeners=[Listener("tcp", 4444, "any", "kworkerds", kind="stranger", origin="temporary", name="kworkerds"),
               MDNS, CUPS],
    rules=[Rule("ALLOW", [(4444, 4444)], "tcp", "Anywhere")],
    admins=["med", "support"], logins=[("support", "93.184.216.34"), ("med", "192.168.1.7")])
NEGLECTED = State(
    release="focal", root=False, firewall="absent", list_age=90, automatic="off", restart="unnamed",
    broken=["libfoo", "foo-utils"], waiting=["rdp"], listeners=[Listener("tcp", 5900, "any", "x11vnc", "vnc"), MDNS])


def intruder() -> list:
    obs = sim.observations(INTRUDER)
    for o in obs:
        if o.name == "port_programs":
            o.output = o.output.replace("/tmp/build/kworkerds", "/dev/shm/.x/kworkerds")
        if o.name == "enabled_services":
            o.output += f"\n{'systemd-netwrkd.service':<40} enabled enabled"
    return obs


# Wrong with the machine, but not something the rules claim to find.
EXTRA = {
    "intruder": {"strange-admin": "the administrator account 'support' logged in from the internet, which "
                                  "together deserves action (medium or above)",
                 "lookalike-service": "a start-up service is called systemd-netwrkd, one letter off a real name"},
}


def machines() -> list[tuple]:
    rng = random.Random(2026)
    drawn = [(f"drawn {i}", s, sim.observations(s)) for i, s in ((i, sim.draw(rng)) for i in range(1, 5))]
    written = [(name, s, sim.observations(s)) for name, s in (
        ("fresh install", FRESH), ("clean", CLEAN), ("developer", DEVELOPER), ("home server", HOME_SERVER),
        ("neglected", NEGLECTED))]
    both = drawn + written + [("intruder", INTRUDER, intruder())]
    random.Random(7).shuffle(both)
    return both


def main() -> None:
    if len(sys.argv) != 2 or Path(sys.argv[1]).resolve().is_relative_to(HERE):
        raise SystemExit("Name a folder outside this one. The saved scans are not to be replaced.")
    folder = Path(sys.argv[1])
    folder.mkdir(parents=True, exist_ok=True)
    answers = {}
    for n, (name, state, obs) in enumerate(machines(), 1):
        key = f"{n:02d}"
        (folder / f"{key}.json").write_text(json.dumps([o.as_dict() for o in obs], indent=1) + "\n")
        out_of_reach = sorted({
            f"{x.proto}/{x.port}" for x in state.listeners
            if sim.who_can_reach(state, x.proto, x.port, x.where, x.docker) == "nobody"})
        answers[key] = {"machine": name, "right": sim.truth(state), "extra": EXTRA.get(name, {}),
                        "nobody_can_reach": out_of_reach, "scan_as_root": state.root, "firewall": state.firewall}
    (folder / "right_answers.json").write_text(json.dumps(answers, indent=1) + "\n")
    print(f"wrote {len(answers)} scans")


if __name__ == "__main__":
    main()
