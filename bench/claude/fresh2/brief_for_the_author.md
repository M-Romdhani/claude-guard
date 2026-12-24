# Four invented computers

A small tool scans an Ubuntu desktop or home server with fixed read-only commands. Somebody then judges
the scan: what is wrong on this computer, how bad is it, and what only looks bad? You are writing test
cases for such judges. You decide what is true on each computer. The judges get only the scan.

`example.json` in this folder is one complete scan, a home server. It shows every command and the exact
format of its output. Yours need the same 21 entries, in the same order, with the same `name`,
`description` and `command`.

Write four scans of four different people's computers, `scans/15.json` to `scans/18.json`, and
`truth.json`.

What makes a good set:

- Each computer belongs to somebody plausible, with a life behind it. Vary the Ubuntu release, the number
  of open ports, and how careful the owner is.
- Mix real problems with things that look alarming and are harmless, and with serious things that look
  ordinary. Use your own judgement and experience of what goes wrong on real computers. Do not limit
  yourself to the obvious ones, and do not stay close to the example.
- At least one computer should have been tampered with by someone, in a way you choose yourself. At least
  one should be in good order.
- Everything in one scan has to agree with everything else in it: ports with programs, services with
  ports, dates with the clock, addresses with interfaces, packages with the release.
- Commands without administrator rights are not needed: these are all full scans, so every command worked,
  unless a program is not installed (then `status` is `missing`, `ok` is false and `output` is empty).

Format notes, where the example does not show a case:

- `firewall_rules` is what `ufw status verbose` prints. `Status: inactive` alone when the firewall is off.
- `reboot_required` prints `*** System restart required ***`, or fails with `cat: /var/run/reboot-required: No
  such file or directory` in `errors`, `exit_code` 1 and `ok` false.
- `recent_logins` is `last -i`-style: account, terminal, address, date, and `still logged in` or a duration.
- `apt_freshness` is the time of the last refresh in the same unit as the example.
- `port_programs`: one JSON object per line for each program holding an open port. Addresses are written
  plainly here: `::` where the port list has `*`, and `127.0.0.53` without `%lo`. `state` is `same`
  (the running file is the one on disk), `replaced` (updated or swapped while running), `deleted`, or `elsewhere` (inside a container, where the path means
  something else).
  `package` is empty when no package installed the file. `intact` says whether the file matches its package's
  checksum (true, false, or null when there is none). `origin` is `distribution`, `distribution, another
  version`, `another repository` or `no repository`. `changeable_by` is `root` or the account that could
  change the file or, for an interpreter, its script. `runs` is the script, when the program is an interpreter. `unit` is the systemd unit,
  `inside` is `docker`, `podman`, `lxc`, `snap`, `flatpak` or empty.
- `startup_files`: one JSON object per service that no package installed or that someone other than root
  could change, then `{"ordinary": N}`. `changeable` names the file that `changeable_by` could change, empty
  when that is root.

`truth.json` is one object with the keys "15" to "18". For each:

    {"owner": "one sentence about whose computer it is",
     "overall": "good" | "needs_attention" | "at_risk",
     "problems": [{"what": "one sentence", "severity": "critical|high|medium|low", "where": "entry name(s)",
                   "why": "one sentence"}],
     "harmless": [{"what": "one sentence about something that looks bad and is not", "where": "entry name(s)"}]}

List every real problem you put in, and check at the end that you did not put one in by accident.

Load both files with Python's json module at the end to check that they parse, that every scan has the 21
entries in order, and that every line of `port_programs` and `startup_files` parses on its own.

Work only in this folder (/home/claude/author2). Do not open any other folder on this computer: other
folders hold the answers of other judges, and reading them would spoil the test. Do not use the web.
