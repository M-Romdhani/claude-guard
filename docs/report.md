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
   some addresses get in, or when the firewall could not be read. Every line has a
   reason, and a public source where one was found ([rules.md](rules.md)).
4. **The checker** re-reads the raw output with its own code. It tests "blocked"
   by sending made-up packets through the rules, one from each group of senders
   the rules can tell apart. If it disagrees, the report says so and is never good.

## Results

| Test | Result |
|---|---|
| 40,000 invented machines, right answers known before the text exists | every finding and severity right, no report disputed |
| Broken output: 19 commands, 10 ways to break each | never "good" when something that matters was unread |
| Planted text: 300 machines with hostile lines, names and comments | no finding lost or softened, no hostile text repeated |
| Spoiled reports (21 kinds) and planted rule bugs (8 kinds) | the checker noticed all of them |
| One small change at a time in the rules' code, 110 tried | the tests noticed 86; the other 24 were mostly wording, or changes that end in the same answer |
| Real output of `ss`, `ufw`, `apt`, `systemctl` and others on Ubuntu 24.04 | read without a gap |

The invented machines found two real mistakes while this was being built. The
rules called a port "open to some addresses" when an earlier rule had already
turned all of those away. And they said automatic updates were on when the list of
timers had not been read.

**Against a simple script.** A short hand-written script reads the same commands
and looks for the obvious words. On 4,000 invented machines it got 3,237 wrong
somewhere. It called the firewall on 1,839 times when it was off, because the ufw
service runs either way, and 3,895 times called a service exposed that nobody
could reach. The invented machines are full of such traps on purpose, so this
shows what the traps cost, not how often they occur on real desktops.

**Against Claude: not measured.** That needs an API key and paid calls, and
nothing here shows that the rules match or beat its judgement.

## Speed and limits

About 2 ms per report on a normal desktop, rules and checker together. Collecting
takes a second or two, mostly `apt`. A thousand open ports take 0.04 s; 3,000
firewall rules with 1,000 open ports take 6 s. The slowest hostile input tried
took under 0.1 s.

## What fixed rules cannot judge

Claude could at least try these. The rules cannot.

- **What an unknown program is.** The rules know 20 kinds of network service and
  five desktop apps, mostly by port number. Anything else is "unrecognised", with
  the command to look it up. Claude could often guess from the name.
- **Whether something looks odd.** A service with a suspicious name, an account
  nobody created, a login at a strange hour: there is no rule, so nothing is said.
- **Devices on the network.** They are collected and shown, never judged.
- **New kinds of trouble.** A new attack needs a new line in the table. Nothing
  updates the table by itself.
- **The combination.** Each finding is explained by itself, not as one story.
- **Systems outside Ubuntu, Debian and their relatives.** They get "not read"
  where Claude would have improvised.

Also not covered, by either version: rules of firewalld or nftables, Docker ports
when its proxy is switched off, snap and Flatpak updates, admin rights given
through sudoers files or the docker group, and programs listed as normal by port
number that are something else.

## Tested only here

Still needs a run on a real desktop:

- **The window** ran here on a virtual screen with GTK 4: first screen, a scan,
  good, not fully checked, at risk, a finding, and an old report from Claude.
- **The helper** was installed here and its `collect` output judged. The password
  prompt (polkit) was not tested.
- **The timer** was installed over an older one, started by systemd and removed
  again on a throwaway Ubuntu 24.04 machine. The notification reached a stand-in
  for the desktop. A real desktop has not shown it yet.
- **Ubuntu 26.04 and Debian output** comes from invented text, not from a real
  machine. IPv6 firewall rules follow ufw's source code, not a real run.
