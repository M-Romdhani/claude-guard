# From a judging model to fixed rules: report

December 23, 2026. Built and tested in a cloud machine running Ubuntu 24.04, not
on the author's own computer.

## What changed

One part of Claude Guard asked Claude to decide: it read the scan, ranked the
problems and wrote the fixes. Fixed rules now do that. Claude is gone completely
rather than kept as an optional second opinion, because an optional call would
have kept the key, the SDK, the consent text and the privacy question for
something most runs would not use. `checker.py` is the second opinion now. The
old version is in the git history.

## How it decides

1. **Readers** (`facts.py`) turn output into facts that are known, partly known or
   unknown. A finding may come from a partly known fact; "fine" may not.
2. **Reach**: for each listening socket, the address it is bound to and the
   firewall rules in order give *everyone*, *some addresses*, *nobody* or *cannot
   tell*.
3. **Severity** comes from a table by what stands between a stranger and the
   machine: nothing, a weak barrier, a password. One step is taken off when only
   some addresses get in, or when the firewall could not be read. One is added when
   the computer itself holds a public address. Every line has a reason, and a
   public source where one was found ([rules.md](rules.md)).
4. **The checker** re-reads the raw output with its own code. It tests "blocked"
   by sending made-up packets through the rules, one from each group of senders
   the rules can tell apart. If it disagrees, the report says so and is never good.

## What is behind an open port

The first version named programs by port number and called the rest unrecognised.
Now `collectors.py` asks the computer, and nothing is guessed from a name:

- **Which file runs.** The kernel says so, and the program cannot fake it. For
  Python, Node and the like, also the script, which is the program's own word.
- **Who installed it.** The package that owns the file, whether that package comes
  from your distribution, and whether the file still has its original checksum.
- **Who could change it.** The first account other than root that could replace the
  file or a folder above it.
- **What starts by itself.** Services no package installed, and services that run as
  root from a file someone else can change.

From that, fixed rules name the program, and speak up when its file was changed
after it was installed, no longer exists, sits in a hidden place, is named like a
part of the system without being one, or can be swapped by a normal account.

A normal scan sees this only for your own programs. **Full scan** and the daily
scan see all of them.

## Results

| Test | Result |
|---|---|
| 24,000 invented machines, right answers known before the text exists | every finding and severity right, no report disputed |
| Broken output: 19 commands, 10 ways to break each | never "good" when something that matters was unread |
| Planted text: 300 machines with hostile lines, names and comments | no finding lost or softened, no hostile text repeated |
| Spoiled reports (21 kinds) and planted rule bugs (8 kinds) | the checker noticed all of them |
| One small change at a time in the code, 270 tried | the tests noticed 216; the rest were mostly wording, or changes that end in the same answer |
| A real Ubuntu 24.04 with planted trouble: a program in a hidden folder, a fake service, a service running a user's script, then a changed database file | all named, checker agreed, and a secret on a command line stayed out of the report |
| Real output of `ss`, `ufw`, `apt`, `systemctl` and others on Ubuntu 24.04 | read without a gap |

The invented machines found two real mistakes while this was being built. The
rules called a port "open to some addresses" when an earlier rule had already
turned all of those away. And they said automatic updates were on when the list of
timers had not been read.

**Against a simple script.** A short hand-written script reads the same commands
and looks for the obvious words. On 4,000 invented machines it got 3,075 wrong
somewhere. It called the firewall on 1,851 times when it was off, because the ufw
service runs either way, and 3,118 times called a service exposed that nobody
could reach. The invented machines are full of such traps on purpose, so this
shows what the traps cost, not how often they occur on real desktops.

## Compared with Claude

Claude answered fixed scans once, with this project's old instructions, and the
answers are saved. `python3 bench/claude/compare.py` replays the comparison without
a key. The tables, the disagreements and who was right are in
[bench/claude](../bench/claude/README.md).

| Scans | Problems | Claude named | Rules named at first | Rules name now |
|---|---|---|---|---|
| 10 made with this project's simulator, asked twice | 51 | 47 and 49 | 51 | 51 |
| 4 the rules had never seen | 12 | 12 | 10 | 12 |
| 4 more, after the rules had learned from those | 11 | not asked | 9 | 11 |

- The ten favour the rules, because their right answers use the same definitions.
- On the four new ones **Claude was better**. The rules called a hidden tunnel,
  named like a part of systemd, a minor matter. Claude called it critical and
  tied it to the logins that came through it.
- Everything the rules missed is a rule now. The "now" column is therefore no
  proof: only the "at first" column shows how the rules do on a computer nobody
  prepared them for, and it says about eight in ten.
- The model that answered is newer than the old default, and it also wrote the
  eight new scans and their right answers, in separate sessions. That favours Claude.

## Speed and limits

About 3 ms per report, rules and checker together. Collecting takes a few seconds,
mostly `apt` and the checksums of the programs behind open ports. A thousand open
ports take 0.25 s to judge; 3,000 firewall rules with 1,000 open ports take 9 s. The
slowest hostile input tried took under 0.2 s.

## What fixed rules cannot judge

- **What an unknown program is for.** The rules now say which file it is, who
  installed it and who can change it, but not whether it asks for a password or
  what it does. Claude could often guess that from the name.
- **A disguise nobody has written down.** Hidden places, false parts of systemd and
  programs among the system's own files are known now. A planted program called
  `backup-helper` in `/opt` looks like any other program put there by hand: it is
  listed, not suspected.
- **Whether something looks odd.** A login at a strange hour, an account nobody
  remembers, a firewall rule with a false name: these are shown, never suspected.
- **The combination**, with one exception: a login over a private network counts as
  serious when the same scan finds something in disguise.
- **Devices on the network.** They are collected and shown, never judged.
- **New kinds of trouble.** A new attack needs a new line in the table. Nothing
  updates the table by itself.
- **Systems outside Ubuntu, Debian and their relatives.** They get "not read"
  where Claude would have improvised.

What the new lookups cannot see:

- Programs of other accounts, in a normal scan. A full scan sees them.
- Files inside containers, and programs that run from a private file system, as
  AppImages do. They are named as that and nothing more.
- A package whose files were changed together with its list of checksums. Someone
  with full control of the computer can do that, and can also change what every
  scan on that computer reports.
- A program that only calls out and never listens, unless it starts as a service.
  Timers and scheduled jobs of single accounts, cron and login scripts are not read.
- How long an update has been waiting. A well-kept computer can show "security
  updates are waiting" on the day they come out.
- Public IPv6 addresses. Home routers normally block incoming traffic to them,
  and the scan cannot tell, so they do not raise a severity.

Also not covered, by either version: rules of firewalld or nftables, Docker ports
when its proxy is switched off, snap and Flatpak updates, and admin rights given
through sudoers files or the docker group.

## Tested only here

Still needs a run on a real desktop:

- **The window** ran here on a virtual screen with GTK 4: first screen, a scan,
  good, not fully checked, at risk, a finding, and an old report from Claude.
- **The helper** was installed here and its `collect` output judged. The password
  prompt (polkit) was not tested.
- **The timer** was installed over an older one, started by systemd and removed
  again on a throwaway Ubuntu 24.04 machine. The notification reached a stand-in
  for the desktop. A real desktop has not shown it yet.
- **Where programs came from** was read on Ubuntu 24.04 only, with real packages,
  real processes and real services. How long the checksums take on a desktop with
  many large programs behind ports is not measured.
- **Ubuntu 26.04 and Debian output** comes from invented text, not from a real
  machine. IPv6 firewall rules follow ufw's source code, not a real run.
