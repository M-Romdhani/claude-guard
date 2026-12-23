# The rules

Rules version 1.2. Written by `docs/make_rules_page.py` from `knowledge.py`; do not edit by hand.

"Own judgement" means no public source was found that rates it, so the reason is all there is. If you disagree with a severity, change it in `knowledge.py` and, for the second opinion, in the short table at the top of `checker.py`.

## How severity is set

For a program that can be reached from the network, the question is what stands between a stranger on the same network and this machine:

- **critical**: nothing, and they get control of the machine
- **high**: nothing (or a barrier known to be weak), and they get data or a session
- **medium**: a password, or a step the user has to take themselves
- **low**: it gives little away
- **info**: worth knowing, nothing to do

One step is taken off when the firewall only lets some addresses in, or when it could not be read and so might be blocking the port already. Nothing is taken off for "it only opens after the next restart", because restarts are routine.

## Programs that can be reached from the network

| Program | Ports | Severity | Why | Source |
|---|---|---|---|---|
| Docker remote control | TCP 2375 | critical | Nothing stands between a stranger and full control: Docker warns that remote access without TLS lets others gain root on the host. | [docker-api](https://docs.docker.com/engine/daemon/remote-access/) |
| Old remote shell (rsh, rlogin) | TCP 512-514 | critical | They hand out a shell on the caller's own claim of identity. CISA says to disable unencrypted remote administration. | [cisa-devices](https://www.cisa.gov/tips/st18-001) |
| Telnet login | TCP 23 | high | The password barrier is weak because it crosses the network in clear text. CISA says to disable Telnet. | [cisa-devices](https://www.cisa.gov/tips/st18-001) |
| Remote screen access (X11) | TCP 6000-6009 | high | Reaching it can mean seeing the screen and every keystroke. X has not listened on the network by default for years, so something turned this on. | none, own judgement |
| Redis database | TCP 6379 | high | Its makers say it is designed for trusted clients in trusted environments, and it asks for no password unless one is set. | [redis](https://redis.io/docs/latest/operate/oss_and_stack/management/security/) |
| MongoDB database | TCP 27017-27019 | high | Access control is something its owner has to switch on, and its makers say to allow only trusted clients to reach its port. | [mongodb](https://www.mongodb.com/docs/manual/administration/security-checklist/) |
| Elasticsearch database | TCP 9200, 9300 | high | Same reasoning as the other databases here: data behind a barrier that may not exist. | none, own judgement |
| Memcached | TCP 11211; UDP 11211 | high | It has no password by default, so nothing protects what it holds. | none, own judgement |
| Remote desktop (VNC) | TCP 5900-5910 | high | A known-weak barrier in front of the whole desktop: the VNC standard says its password check is cryptographically weak and not meant for untrusted networks. | [rfc-vnc](https://www.rfc-editor.org/rfc/rfc6143) |
| Remote desktop (RDP) | TCP 3389 | medium | A password stands in the way, but this is a login that gives the whole desktop. The FBI advises turning it off when unneeded. | [fbi-rdp](https://www.ic3.gov/PSA/2018/PSA180927) |
| Remote login (SSH) | TCP 22 | medium | A password stands in the way. Ubuntu's own guide calls SSH a primary target for password guessing. | [ubuntu-ssh](https://ubuntu.com/blog/how-to-harden-ubuntu-ssh-cloud) |
| File sharing (Samba) | TCP 139, 445; UDP 137-138 | medium | Shared folders usually ask for a password. CISA advises blocking this protocol at the network's edge because it is a common way in. | [cisa-smb](https://www.cisa.gov/news-events/alerts/2017/01/16/smb-security-best-practices) |
| File transfer (FTP) | TCP 21 | medium | A password stands in the way but travels in clear text. It reaches files, not the whole machine, so it sits one step below Telnet. | [cisa-devices](https://www.cisa.gov/tips/st18-001) |
| File sharing (NFS) | TCP 2049; UDP 2049 | medium | What is shared, and with whom, is a list the user wrote, and it cannot be judged from here. | none, own judgement |
| MySQL or MariaDB database | TCP 3306, 33060 | medium | It asks for a password. Its packages listen only locally by default, so something opened it. | none, own judgement |
| PostgreSQL database | TCP 5432 | medium | It asks for a password. Its packages listen only locally by default, so something opened it. | none, own judgement |
| Printer discovery (cups-browsed) | UDP 631 | medium | It takes a step by the user, printing, before anything runs. Updated versions no longer open this port. | [ubuntu-cups](https://ubuntu.com/blog/cups-remote-code-execution-vulnerability-fix-available) |
| Printer sharing (CUPS) | TCP 631 | low | CUPS listens only locally unless sharing was turned on, and it offers printing, not access. | none, own judgement |
| Service directory (rpcbind) | TCP 111; UDP 111 | low | It gives away information, not access. CISA says to disable services you do not need. | [cisa-home](https://www.cisa.gov/tips/st15-002) |
| Web server | TCP 80, 443; UDP 443 | low | Pages are meant to be read by others. What the pages allow cannot be judged from here. | none, own judgement |

SSH moves with its settings: keys only is info, passwords is medium, passwords with root login is high, and accounts without a password is critical. Settings that could not be read count as passwords.

These are waved through as normal by port number, unless the program behind them came from no package ([ubuntu-open-ports](https://documentation.ubuntu.com/security/security-features/network/open-ports/)): UDP 5353 device discovery (mDNS), UDP 5355 name lookup on the local network (LLMNR), UDP 68 getting an address from the router (DHCP), UDP 546 getting an address from the router (DHCPv6), UDP 123 clock synchronisation (NTP), UDP 1900 device discovery (UPnP), UDP 500 VPN key exchange (IPsec), UDP 4500 VPN key exchange (IPsec), UDP 51820 VPN (WireGuard). UDP ports from 32768 to 60999 are counted as short-lived.

## Programs without an entry above

The scan follows the port to the process, the file it runs and the package that installed the file. Nothing is guessed from a name. The first line that fits decides, and the severities are in the next table. Low needs all of this at once: it comes from the distribution, the file matches its package's checksum, only root can change it, it is not a script, and it runs under an account made for services (number 1 to 999, or 61184 to 65534). Everything else is medium. One step lower when only some addresses can reach it or the firewall could not be read.

| Where it came from | What the report says |
|---|---|
| private | It runs from a private file system that this scan cannot look into, as AppImage programs do. Nothing here says where it came from. |
| unlisted | Where it came from could not be looked up on this system. |
| unnamed | Something is being run by an interpreter, and what it runs is not visible. |
| module | It is a module that an interpreter was told to run, usually typed by hand in a terminal. |
| temporary | No package installed it, and it runs from a folder for temporary files, where programs are not normally kept. Programs being developed do this, and so does unwanted software. |
| personal | No package installed it, and a normal account can change its file. It was downloaded, built or written on this computer, like a development server, and nothing updates it by itself. |
| by-hand | No package installed it. Someone with administrator rights put it in a system folder, and nothing updates it by itself. |
| container | It runs inside a container, so its files belong to the container's image and not to this system. |
| no-repository | It came as a single package that no repository on this computer offers, so it gets no updates with the rest of the system. |
| packaged | A package installed it. Which repository that came from could not be looked up. |
| other-repository | It came from a repository that someone added to this computer, not from your distribution. That repository also decides its updates. |
| flatpak | It is a Flatpak app. |
| snap | It is a snap app. Snaps are read-only and update themselves. |
| distribution-older | Your distribution has this package, but the version here is not in its current list. That is normal when an update is waiting. |
| distribution | It comes from your distribution's own packages. |
| unseen | The port is listed as unrecognised, because the program belongs to another account and the scan ran without administrator rights. |

## Everything else

| Finding | Severity | Why | Source |
|---|---|---|---|
| The firewall is off | medium | On its own it exposes nothing: Ubuntu ships with no open ports. But it is the one control that also covers what you install later, CISA tells home users to have it on, and turning it on is one step. | [cisa-home](https://www.cisa.gov/tips/st15-002) |
| The firewall lets everything in | medium | Same effect as a firewall that is off, for the same reason. | [cisa-home](https://www.cisa.gov/tips/st15-002) |
| Programs these rules do not recognise can be reached | medium | Anyone on the same network can talk to them and nothing here can vouch for them. That needs a look by you, not an alarm. | none, own judgement |
| An identified program without a rule of its own can be reached | medium | Anyone on the same network can talk to it, and these rules have no entry for it. A break-in would get whatever its account can reach. | none, own judgement |
| An unchanged program of the distribution can be reached, under a limited account | low | Your distribution ships and updates it, the file is unchanged, and it runs under an account made for a service, so a break-in would not reach your own files. Whether it asks for a password is not known. | none, own judgement |
| A program's file differs from what its package installed | high | Packages carry a checksum for each file. A program that takes connections and no longer matches was changed after it was installed. That can be a repair by hand, and it is also what a break-in leaves behind. | none, own judgement |
| A program runs from a file that is gone | medium | Apps that update themselves do this until they are restarted. So does software that wants to hide, and nothing here can tell the two apart. | none, own judgement |
| A program runs as administrator from a file others can change | medium | Any program running under that account can rewrite the file and so take over the computer. Someone has to get into the account first, which is why this is not high. | none, own judgement |
| A program was updated, but the old version is still running | medium | The hole that the update closed stays open until the program restarts. One step lower when nobody on the network can reach it. | none, own judgement |
| Desktop apps your other devices can find | info | These apps are built to be found on a home network. | none, own judgement |
| Security updates are waiting | high | The holes they close are public from the day the update is. CISA gives agencies 15 days for critical ones and 30 for high ones. | [cisa-bod-19-02](https://www.cisa.gov/binding-operational-directive-19-02) |
| Security updates are waiting, and automatic updates are on | medium | Automatic updates normally install these within a day, so this usually clears by itself. It stays above the line because an update that never clears is stuck. | [ubuntu-auto-updates](https://ubuntu.com/server/docs/how-to/software/automatic-updates/) |
| Ordinary updates are waiting | info | Not labelled as security updates by the repository they come from. | none, own judgement |
| The update list is out of date | medium | 'No updates' means nothing when the list is old. The limit is CISA's 15 days for critical holes; between 7 and 15 days it is low, because a normal Ubuntu refreshes daily. | [cisa-bod-19-02](https://www.cisa.gov/binding-operational-directive-19-02) |
| Automatic updates are on but have stopped | medium | The settings promise fixes that are not arriving, which is worse than knowing they are off. Ubuntu refreshes the list every day. Up to 15 days it is low, because a computer that was switched off looks the same. | [ubuntu-auto-updates](https://ubuntu.com/server/docs/how-to/software/automatic-updates/) |
| Automatic security updates are off | medium | Every future fix now depends on you remembering. Ubuntu has this on by default. | [ubuntu-auto-updates](https://ubuntu.com/server/docs/how-to/software/automatic-updates/) |
| A restart is needed to finish a security-relevant update | medium | The old kernel or system library keeps running, holes included, until you restart. | [ubuntu-auto-updates](https://ubuntu.com/server/docs/how-to/software/automatic-updates/) |
| A restart is waiting | low | The updated packages are not the kernel or a core system library. | [ubuntu-auto-updates](https://ubuntu.com/server/docs/how-to/software/automatic-updates/) |
| This system no longer gets security updates | high | New holes stay open for good. CISA lists unsupported software first among its bad practices. | [cisa-eol](https://www.cisa.gov/stopransomware/bad-practices) |
| Security updates for this system end soon | low | Nothing is wrong yet; this is time to plan the upgrade. | [distro-info](https://packages.debian.org/sid/distro-info-data) |
| Some packages are only half installed | medium | A half-installed package can block every later update, security ones included. | none, own judgement |
| The firewall lets everything in on one network | medium | On that network the firewall does nothing, whatever its other rules say. For a cable or Wi-Fi that is as bad as having it off. For a private network such as Tailscale or WireGuard it is low, because people do that on purpose for their own devices. | none, own judgement |
| A firewall rule never applies | low | ufw stops at the first rule that fits. Whoever wrote the later one believes something is blocked that is not. | none, own judgement |
| A network service was not installed by a package | medium | It takes the place of a program your distribution ships and updates, gets no fixes itself, and nothing here can vouch for it. People do build their own; a replaced login server is also a known way to keep a door open. | none, own judgement |
| A program that takes connections runs from a hiding place | high | No package installed it, and it sits in shared memory or in a hidden folder among temporary files. Ordinary software does not install itself there. | none, own judgement |
| A program that takes connections pretends to be part of the system | high | Its file is named like a part of systemd or of the kernel, but no package installed it. Real parts of the system always come with a package, so the name is there to be overlooked. | none, own judgement |
| A program no package installed sits among the system's own files | medium | Folders such as /usr/bin and /usr/lib belong to the package system, and people's own programs go to /usr/local or /opt. A few installers ignore that, so it is not proof of anything, but it is where a program is least likely to be noticed. It is high when the program also runs as root and can be reached from the network. | none, own judgement |
| Remote control software starts by itself | low | It lets someone elsewhere see and use this computer, with a number and a password, straight through the firewall. Fine when you use it. Left over from one support call, it is a door nobody thinks of, and it is medium when no repository brings it updates. | none, own judgement |
| Something that starts as administrator can be changed by others | medium | Any program running under that account can change what root runs at the next start, and so take over the computer. Someone has to get into the account first, which is why this is not high. | none, own judgement |
| A start-up service has almost the name of a real one | medium | No package installed it, and its name is a letter or two away from one that belongs to the system, or starts with systemd- although systemd has no such part. That can be a mistake, and it is a common disguise. | none, own judgement |
| Start-up services that no package installed | info | Installers and people add these all the time. Listed so that one you do not know stands out. | none, own judgement |
| Someone logged in over a private network | info | Normal for people who use Tailscale, WireGuard or ZeroTier to reach their own computer. It is high when the same scan finds a program or service in disguise, because such a network is also how someone else keeps a way in. | none, own judgement |
| An administrator account was used from the internet | medium | Usually this is the owner, travelling. If not, someone else controls the computer, so it is worth the minute it takes to check. | none, own judgement |
| Someone logged in from the internet | low | Usually this is the owner, travelling. The rules cannot tell who it was, only that it came from outside the home network, so they ask you to check. | none, own judgement |
| More than one account can change the whole system | info | Normal on a shared computer. Listed so that an account you do not know stands out. | none, own judgement |
| Possible planted text in the scan output | medium | Someone may have put it there to steer an AI tool that reads it. It cannot steer these rules, but it did not get there by accident. | none, own judgement |
| The scan printed something the rules do not recognise | low | Unexpected text is never guessed at. The check it belongs to is marked as not fully read. | none, own judgement |

## When a machine is called good

Only when nothing is at medium or above and every check below that could have raised such a finding was read in full. Otherwise the verdict is "not fully checked". One exception: a scan without administrator rights cannot see which files other accounts' programs run from. It says so, and that alone does not change the verdict.

| Check | Worst it can raise | Needed for "good" | Reads |
|---|---|---|---|
| Firewall | medium | yes | `firewall_rules`, `firewall_config`, `active_services` |
| Programs reachable from the network | critical | yes | `listening_ports`, `addresses`, `firewall_rules`, `ssh_settings` |
| Files behind the open ports | high | in a full scan | `port_programs` |
| Files behind what starts by itself | medium | yes | `startup_files` |
| What opens at the next start | high | yes | `enabled_services`, `active_services` |
| Security updates | high | yes | `upgradable`, `apt_freshness`, `clock` |
| Automatic updates | medium | yes | `auto_updates`, `enabled_services` |
| Pending restart | medium | yes | `reboot_required`, `reboot_packages` |
| System still supported | high | yes | `os_release`, `clock` |
| Package health | medium | yes | `dpkg_health` |
| Logins from the internet | high | no: newer systems no longer keep this history | `recent_logins`, `sudo_group`, `addresses` |
| Administrator accounts | info | no | `sudo_group` |
