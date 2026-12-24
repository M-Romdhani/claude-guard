# Claude Guard

A security advisor for ordinary Linux desktops. It does not try to be another
scanner -- `ss`, `ufw`, `dpkg` and `lynis` already detect things perfectly well.
It closes the gap those tools leave: **telling a normal person which of it
matters and what single command to run.**

It decides by fixed rules, on your computer. No AI, no account, no key, no
network. The same scan always gives the same report. (The first versions had
Claude judge the scan, which is where the name comes from.)

## Install

```bash
git clone https://github.com/M-Romdhani/claude-guard.git
cd claude-guard
```

That is all: it needs Python 3.10 or newer and nothing from pip. It is written
for Ubuntu, Debian and systems built on them. Elsewhere most checks will say
"not read".

## Use

```bash
python3 guard.py                      # scan and explain -- changes nothing
python3 guard.py --full               # fuller data (firewall rules, SSH settings)
python3 guard.py --why                # the reason and source behind each severity
python3 guard.py --apply              # offer each fix, one confirmation each
python3 guard.py --json > scan.json   # machine-readable
python3 checker.py scan.json          # have the independent checker re-read it
```

`--full` needs the [helper](#privileged-helper-for-the-desktop-app), and your
desktop asks for your password. Please don't use `sudo python3 guard.py`: a file
your account can edit is a file any program you run can edit, so it should not
be what root runs.

## Design

| Layer | File | Responsibility |
|---|---|---|
| **Collectors** | `collectors.py` | Fixed, read-only commands. No state change. |
| **Readers** | `facts.py` | Turn output into facts: *known*, *partly known* or *unknown*. |
| **Rules** | `rules.py`, `knowledge.py` | Decide who can reach what and how bad it is. |
| **Checker** | `checker.py` | Re-reads the raw output its own way and objects if the report is wrong. |
| **Gate** | `guard.py`, `actions.py` | Every change needs a yes from a human. |

`engine.py` ties the middle three together. What each rule decides, why, and
the public source behind it are in [docs/rules.md](docs/rules.md); how it was
tested, how fast it is and **what fixed rules cannot judge** are in
[docs/report.md](docs/report.md).

### Three answers, not two

Every check ends in one of *fine*, *a problem*, or *could not be read*. Output
that was denied, cut, timed out, in another language or in an unknown format is
never taken as an empty, healthy result. A machine is only called **good** when
every check that could have raised something worth acting on was answered in
full; otherwise the verdict is **not fully checked**.

### Who can reach a port

The question behind most findings. The rules take each listening socket, the
address it is bound to and the firewall's rules in order, and answer *everyone*,
*some addresses*, *nobody* or *cannot tell*. That is where simple checks go
wrong, so these are built in:

- `ufw.service` is "active" on every Ubuntu, with the firewall on or off.
- Docker's published ports go past ufw's rules.
- Newer Ubuntu holds SSH's port open with `ssh.socket`, so stopping
  `ssh.service` alone leaves it open.
- "No updates" means nothing when the update list is weeks old.
- A service that is enabled but not running opens its port at the next start.
- A computer with a public address of its own is judged one step harder.

### What is behind a port

A port number is a hint, not an answer. For every open port the scan looks up the
file that runs, the package it came from and whether that is your distribution's,
whether the file still matches its checksum, and who could change it. It does the
same for services that start by themselves. No name is believed: a program called
`systemd-something` that no package installed is reported *because* of its name.

A normal scan can look up only your own programs. `--full`, **Full scan…** in the
app and the daily scan look up all of them.

## Desktop app

```bash
./install-desktop.sh     # adds it to the applications menu (no sudo)
```

Then search for **Claude Guard** in the activities overview. From a terminal:

```bash
/usr/bin/python3 app.py
```

Spell out `/usr/bin/python3`. GTK/PyGObject is a system package, and inside an
activated virtualenv `python3` means that environment's interpreter, which does
not have it. Launched the wrong way the app says so instead of raising
`ModuleNotFoundError: No module named 'gi'`.

GTK4 + libadwaita. Runs as your normal user and never as root. Findings are
grouped into "need action" and "for information" rather than shown as five
severities. Below
them, **What was checked** lists every question the rules asked, with its own
mark for the ones that could not be read.

Applying a fix maps the suggested command through `actions.py` and calls the
polkit helper, so the password prompt is your desktop's own. A command that does
**not** map to a known helper action offers *Copy command* instead of *Apply*,
and says plainly that Claude Guard will not run it -- the fail-closed path is a
normal explained state, not an error.

While a scan runs the app shows a progress bar and **the actual command being
run**. Applying a fix shows one row per privileged action, each ticking over as
it completes.

The summary is a headline plus standalone one-line points rather than a
paragraph -- a block of bold prose does not get read.

Decisions persist across scans in `~/.local/state/claude-guard/decisions.json`.
Applying a fix records it; a finding can also be ignored. Each finding has a
stable id, and that is the key. Decisions saved by versions that used Claude were
keyed on what the fix *does*, and are still found that way. A finding recorded as applied that shows up again is badged **came
back** -- either the fix did not hold or something switched it back on, and both
are worth knowing. Delete that file to start over.

Findings carry a severity pill in a fixed-width column, so a list is scanned
down one edge rather than read row by row, and each row states what its fix
would actually do (`2 privileged actions · systemctl disable --now smbd nmbd`)
before you open it — read straight off the same mapper that decides whether
Apply is offered at all.

A finding's evidence is the collector's **real output, verbatim**, shown next to
what the rule read in it, then the reason for the severity and its source.

The proposed fix lists the helper actions it maps to and **the argv that would
actually run**, read from `claude-guard-helper --list` rather than from a second
copy of the table, so the disclosure cannot drift from the behaviour.

On first run the app shows what the two scan modes differ on, the exact commands
that will be read (expandable), and what cannot happen, rather than an empty
screen.

The state of background scanning is shown permanently in the footer, including
the case that matters most: **on but never run yet**. A timer that looks
installed and is protecting nobody is the failure this project exists to avoid,
so it is never left to silence.

Not yet built, from the design: drift between scans, timer settings, and in-place
confirmation instead of a dialog.

## Scheduled scanning (systemd timer)

Turns Guard from something you remember to run into something that watches.

```bash
sudo ./install-timer.sh
```

From then on the scan runs daily by itself and notifies you if something needs
attention. **Run that command again after each `git pull`**, because the daily
scan uses its own copy (see below). The app tells you when the copy is old.
Everything below is optional: ways to check on it, or to remove it.

The timer runs as root so the scan can read firewall rules and unit state -- the
things a plain user run cannot see. It writes `/var/lib/claude-guard/latest.json`,
keeps the last 30 reports so you can watch drift over time, and raises a desktop
notification only when something is at medium severity or above, or when a check
that matters could not be completed.

```bash
sudo systemctl start claude-guard.service          # run one now
journalctl -u claude-guard.service -n 30           # what happened
python3 guard.py --observations /var/lib/claude-guard/latest.json   # read the report
```

```bash
sudo ./install-timer.sh --uninstall   # stop and remove the timer and its copy
```

**What root runs is not what you can edit.** The installer copies the scan to
`/usr/libexec/claude-guard-timer`, owned by root, and the timer runs only that
copy. Before switching the timer on it checks that nobody but root can change
the copy or any folder above it, and asks systemd what it would really run.
`scan.sh` checks again on every run and stops if the answer has changed. Python
is started so that it ignores your environment variables and any package outside
the standard library.

Versions before December 2026 ran the scan straight from your claude-guard
folder. `git pull` does not change a timer that is already installed. After it,
the old timer stops scanning and tells you to install it again.

Reports describe open ports, sudo membership, LAN neighbours and login history —
recon material for anyone else with a local account. `/var/lib/claude-guard` is
therefore closed to everyone but root and the installing user's group, so the app
can read its own history without a password prompt and nobody else can read it at
all.

**The timer never applies a fix.** It reports and notifies; you decide.

## Privileged helper (for the desktop app)

The GUI runs as your normal user and never as root. Privileged work goes through
a small helper authorised by polkit, so the authentication prompt is your
desktop's own and no password ever reaches Claude Guard.

```bash
sudo helper/install-helper.sh          # installs the helper + polkit policy
sudo helper/install-helper.sh --uninstall
helper/claude-guard-helper --list      # what it can do
```

**The helper never accepts a command to run.** It takes an *action id* from a
fixed table, plus -- for the parameterised actions -- a unit name checked against
an allowlist. The command string in the report is used only to *look up* an
action, then discarded:

```
report says: sudo systemctl disable --now smbd nmbd
mapped to:   service-disable(smbd), service-disable(nmbd)
executed:    /usr/bin/systemctl disable --now smbd     (fixed argv, no shell)
             /usr/bin/systemctl disable --now nmbd
```

Anything that does not map -- `ufw disable`, `systemctl disable systemd-logind`,
`rm -rf ...`, a piped download -- is not run at all. The UI shows the command and
the user runs it themselves. **Giving up is the normal, safe outcome.**

This is deliberately stronger than the CLI's `FORBIDDEN` deny-list. A deny-list
fails open: whatever nobody anticipated gets through. An allowlist fails closed.
The rules can only suggest commands from a fixed set, but a report is a file, and
a file can be tampered with.

### Privileged scanning, without root judging anything

A plain user run sees whether the firewall is set to be on, but not its rules, so
it cannot say whether an open port is blocked. The `collect` action fixes that
without handing the whole scan to root:

```
pkexec helper collect     root runs the read-only collectors, prints JSON
        |
        v
guard.py --observations - unprivileged: reads the output and judges it
```

Part of that output is text other people can choose, and root has no reason to
interpret it. That is why this is a `collect` action rather than a `scan` action.
The helper imports its collector table from a fixed root-owned path and refuses
to run if that file is writable by anyone else -- a caller-supplied path would
let any user choose what runs as root.

In the app this is the **Full scan…** button; `Scan now` stays unprivileged.

**Run `sudo helper/install-helper.sh` again whenever `collectors.py` changes.**
The installed copy is a snapshot. The report says so when it is out of date.

Each action re-authenticates (`auth_admin`, not `auth_admin_keep`) -- a cached
root credential inside a tool that runs privileged commands is precisely what
brief local access would wait for.

## Tests

```bash
python3 -m unittest discover -s tests -t .   # 179 tests, about 25 s
python3 bench/benchmark.py                   # invented machines with known answers
python3 bench/stress.py                      # sizes and inputs far beyond a desktop
python3 bench/claude/compare.py              # the rules beside Claude's saved answers
```

- `test_rules.py`: named situations a quick look gets wrong, plus 500 invented
  machines whose right answer is known before the text exists.
- `test_programs.py`, `test_startup.py`: what is behind a port and what starts by
  itself, on real processes and made-up package lists.
- `test_comparison.py`: the saved [comparison with Claude](bench/claude/README.md)
  still says what its page says.
- `test_unreadable.py`: every collector broken in every way it can break.
- `test_injection.py`: instructions planted in the output, among them the two
  payloads that used to need a real API call.
- `test_checker.py`: spoiled reports and planted bugs that the checker must catch.
- `test_actions.py`: the allowlist boundary, mostly refusals.
- `test_timer.py`: nothing the daily scan runs can be edited by a normal account.
  Seven of its tests run the real installer in a sealed-off copy of the system
  folders. They need root and are skipped without it.
- `test_decisions.py`, `test_collectors.py`, `test_project.py`: saved decisions,
  the commands themselves, and the promises on this page.

## Security properties

These are the reasons the code is shaped the way it is:

1. **Nothing leaves the computer.** There is no network code, and a test fails if
   any appears.
2. **Collected output is untrusted data.** Process names, unit descriptions and
   firewall comments can contain text someone else chose. The rules match it
   against fixed formats. They do not follow it, put it in a command, or take
   what they do not recognise as good news. Text that reads like instructions to
   an AI is reported.
3. **Commands come from a fixed set.** No text from the machine is ever part of
   one.
4. **Two readings.** `checker.py` shares no code or tables with the rules. If it
   disagrees, the report says so and is never shown as good.
5. **A deny-list backstops the rest.** `FORBIDDEN` in `guard.py` refuses anything
   that deletes data, pipes a download into a shell, or disables the firewall.
6. **Root runs only root's files.** The helper and the daily scan each use a copy
   that nobody but root can change, and check that before they start.
7. **No passwordless sudo, ever.** `--apply` runs the command in your own shell,
   so `sudo` prompts *you*. Do not "fix" the root-only collectors with a NOPASSWD
   sudoers rule: a security tool with standing root is a better target than the
   threats it looks for.

## Coming from a version that used Claude

```bash
git pull
sudo helper/install-helper.sh     # the commands it runs have changed
sudo ./install-timer.sh           # if you use the daily scan: the old timer no longer works
```

- Nothing reads the API key any more. You can delete `~/.config/claude-guard/env`,
  `/etc/claude-guard/env` and `.venv`, and revoke the key.
- `--model` is gone, and so is `requirements.txt`.
- Old reports still open from the scan history, marked as judged by Claude.

## Changing the rules

Severities, reasons, sources, ports and support dates are tables in
`knowledge.py`. After a change, run `python3 docs/make_rules_page.py` and update
the short table in `checker.py`; the tests fail until all three agree. Support
dates run to Ubuntu 26.10 and Debian 13. A newer release is reported as
"not read", never as fine.

## Licence

MIT — see [LICENSE](LICENSE).
