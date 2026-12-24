# The rules compared with Claude

Until version 1 of the rules, Claude judged every scan. These files hold what Claude said about eighteen
fixed scans, so that anyone can check the comparison again without a key:

    python3 bench/claude/compare.py

## The short version

- On ten made-up computers, Claude and the rules found nearly the same things. Claude left out two to four of
  51 listed problems per round. It also noticed seven things the rules did not know or got wrong. All
  seven are in the rules now.
- On four computers the rules had never seen, Claude did better. It named all 12 problems. The rules named
  10, and they called the worst one, a hidden tunnel disguised as a part of systemd, a minor matter.
- The rules then learned from those four. On four more new computers they named 9 of 11 problems, with the
  planted program among them. They also wrongly said that a system on Ubuntu Pro gets no more updates.
  These three are fixed, but the fixes have not met a new computer yet.

So the rules never tire, never change their mind and say why, but they only know what someone wrote down.
For a break-in that looks like nothing seen before, Claude is still the better judge.

## Where they disagreed, and who was right

| Question | Claude | Rules | Who was right |
|---|---|---|---|
| A tunnel named like a part of systemd (12) | critical | low, "a program put there by hand" | Claude. The rules now know the disguise. |
| Logins over that tunnel (12) | high | nothing | Claude. They joined the login's address to the tunnel. The rules now do too. |
| A login server no package installed (02) | high | nothing | Claude. Now a rule. |
| Automatic updates that stopped weeks ago (02, 09) | medium | did not say they had stopped | Claude. Now a rule. |
| A block placed after a rule that lets the same traffic in (06) | low | nothing | Claude. Now a rule. |
| Turning on a firewall set to accept everything (09) | change the default first | `ufw enable`, which would not have helped | Claude. Fixed. |
| Web traffic over UDP 443 (13) | not a problem | medium, unknown program | Claude. Fixed. |
| A program running from the old copy, on this computer only (13) | not a problem | medium | Claude. The rules mixed up two programs on the same port number. Fixed. |
| A computer with a public address (14) | not noticed | not noticed | Neither. Now a rule: one step more severe. |
| Firewall off on a new computer (04) | low, verdict "good" | medium | A matter of taste. The rules keep medium: the next program that opens a port is open to all. |
| A login from the internet by the owner's own account (02, 06) | high or critical | low | In between. It is medium now. A scan cannot tell the owner's journey from a thief. |
| Security updates waiting while automatic updates work (03, 17) | medium | medium | The author of 17 calls that computer good. It is, but the rules cannot see how long an update has waited. |

## How it was done

1. `make_scans.py` made ten scans with a known truth. The right answers were saved before Claude was asked.
2. Claude got the exact instructions this project used before (`system_prompt.txt`), the same scan layout and the
   same report format. `ask.py` writes the question. It was asked twice per scan, each time in a new
   session that could not see the rules, the right answers or the other answer.
3. What Claude noticed became rules.
4. A separate session was asked to invent four computers from a description of the scan format alone
   (`fresh/brief_for_the_author.md`). The rules answered first and that was committed. Then Claude was asked, once.
   Only then were rules changed.
5. A second author did the same for four more (`fresh2/`). Claude was not asked about these, to keep the cost down.

`matching.json` says which finding belongs to which problem. That was done by hand.

## What this does not show

- **The model is newer.** The old version used `claude-opus-5` unless told otherwise. These answers come from
  a newer Claude model, asked in sessions instead of through the API, with the report format described
  instead of enforced. The old default may do worse or better.
- **The authors were Claude too.** Scans 11 to 18, and the lists of what is wrong with them, come from
  separate sessions of the same model. That can favour Claude's way of seeing things, severities above all.
- **The first ten favour the rules.** Their right answers follow the same definitions as the rules.
- **Eighteen computers are few.** One of them can move these numbers by several percent.
- Scan 07 was saved before the list of start-up services existed, so the rule for look-alike services has
  nothing to read there.
- The authors made two mistakes of form, which were corrected: addresses in one list of scans 11 to 14 were
  written the way another command writes them, and two lines of scan 17 had fields the real command leaves
  out. Claude saw the corrected scans. The rules' first answer on scan 17 is from before the correction.

## The numbers

<!-- tables: written by compare.py -->

### Ten scans made with this project's own simulator

| Scan | On the list | Claude, 1st time | Claude, 2nd time | Rules, before | Rules, now |
|---|---|---|---|---|---|
| 01 neglected | 8 | 8 | 8 | 8 | 8 |
| 02 drawn 4 | 10 | 8 | 10 | 10 | 10 |
| 03 drawn 2 | 8 | 8 | 8 | 8 | 8 |
| 04 fresh install | 2 | 2 | 2 | 2 | 2 |
| 05 home server | 5 | 5 | 5 | 5 | 5 |
| 06 drawn 1 | 7 | 6 | 7 | 7 | 7 |
| 07 intruder | 3 | 2 | 2 | 3 | 3 |
| 08 developer | 3 | 3 | 2 | 3 | 3 |
| 09 drawn 3 | 4 | 4 | 4 | 4 | 4 |
| 10 clean | 1 | 1 | 1 | 1 | 1 |
| **All ten** | **51** | **47** | **49** | **51** | **51** |

Of the 46 problems Claude named both times, it gave 39 the same severity twice and 7 a different one. The rules give the same answer every time.

True, not on the list, and noticed by Claude:

| What | In scans | Do the rules say it now? |
|---|---|---|
| unpackaged login server | 02 | yes |
| automatic updates stuck | 02, 09 | yes |
| database open to virtual machines | 03 | no, on purpose |
| nobody in the sudo group | 03, 06, 09 | no, on purpose |
| port held back by the firewall | 05, 08 | no, on purpose |
| services that start at the next restart | 06 | no, on purpose |
| firewall rule without effect | 06 | yes |
| blocked program without updates | 06 | no, on purpose |
| look-alike start-up service | 07 | in a full scan with the new list of start-up services |
| firewall opened for that program | 07 | yes |
| port only this computer can reach | 09 | no, on purpose |

### Four scans the rules had never seen (author 1)

| Scan | Problem, as its author wrote it | Author | Claude | Rules, first | Rules, now |
|---|---|---|---|---|---|
| 11 | The computer runs Ubuntu 20.04, whose free security support ended on 31 May 2025, almost a year and a half before this scan, ... | high | high | high | high |
| 11 | A home-made backup service runs as root at every start from a script in her own home folder that her everyday account can change. | low | medium | medium | medium |
| 12 | Someone planted a private network tunnel disguised as a part of the system: 'systemd-netlinkd' does not exist in Ubuntu, no ... | critical | critical | low | high |
| 12 | Somebody logs in to Carmen's own account over that tunnel, always from 10.147.19.10, mostly late in the evening and while ... | critical | high | **missed** | high |
| 12 | A firewall rule labelled 'impresora wifi' (wifi printer) lets everything in over the tunnel interface. | high | high | **missed** | low |
| 12 | GNOME's own screen sharing (port 3389) is switched on in Carmen's session and can be reached over the tunnel. | high | medium | low | low |
| 12 | Automatic installation of updates is off, and security updates for the kernel, OpenSSL, SSH, CUPS and LibreOffice as well as a ... | medium | high | medium | medium |
| 13 | A newer kernel is installed but the server still runs the old one until it is restarted. | low | medium | medium | medium |
| 14 | A PostgreSQL database (5432) and a web page (8080) run in Docker containers that are published on every address, although the ... | critical | high | medium | high |
| 14 | The last kernel update stopped half way and the package system has been stuck since: automatic updates are on, yet about two ... | high | high | medium | medium |
| 14 | The Minecraft server runs as root, is open to the whole internet and starts from a script in the home folder that the everyday ... | high | high | medium | medium |
| 14 | SSH accepts passwords from anywhere on a computer with a public address. | medium | medium | medium | high |

Of 12 problems, Claude named 12 and the rules named 10 at first and name 12 now.

Alarms of medium or more that are not on the author's list: Claude 0, rules at first 2, rules now 0.
- 13, rules first: `program:other-repository:udp/443` (medium)
- 13, rules first: `old-version-running:tcp/53,udp/53` (medium)

### Four more, after the rules had learned from those (author 2)

| Scan | Problem, as its author wrote it | Author | Rules, first | Rules, now |
|---|---|---|---|---|
| 15 | The system is Ubuntu 25.10, an interim release whose nine months of support ended in July 2026, so no security updates have ... | high | high | high |
| 15 | TeamViewer, put on in 2024 for one support session, still starts as root at every boot, and no repository supplies updates for ... | medium | **missed** | medium |
| 16 | Somebody broke in and left a program running: /usr/lib/snapd/snap-refresh-helper, dressed up as part of snapd, runs as root, ... | critical | medium | high |
| 16 | The shared account band was entered from an address never seen before, first for less than a minute at 23:58 on 7 November and ... | critical | **missed** | medium |
| 16 | The firewall has a rule opening 51413 to everyone, the only one without a note, for a port used only by the planted program. | high | medium | medium |
| 16 | SSH accepts passwords from the whole internet, and the shared account band has full sudo rights. | high | medium | medium |
| 16 | Plex is open to the internet on version 1.41.9 and its update is waiting; automatic updates do not cover Plex's own repository. | high | medium | medium |
| 16 | The server has not been restarted for months: it runs kernel 5.15.0-179 while five newer kernels and a new libc6 wait for a ... | medium | medium | medium |
| 17 | none: this computer is in good order | | | |
| 18 | The booking database (port 5432) is open to the network although the firewall has a rule to keep everybody out: Docker ... | high | medium | medium |
| 18 | No update has been installed since the spring: a kernel package got stuck half installed, so the automatic updates fail every ... | high | high | high |
| 18 | The nightly backup runs as root from a script in Matej's home folder that his ordinary account can change. | medium | medium | medium |

Of 11 problems, the rules named 9 at first and name 11 now.

Alarms of medium or more that are not on the author's list: rules at first 2, rules now 1.
- 17, rules first: `support-ended` (high)
- 17, rules first: `security-updates` (medium)
- 17, rules now: `security-updates` (medium)

<!-- end of tables -->
