"""The fixed knowledge the rules judge by: services, severities, support dates.

Everything here is a table a person can read and disagree with. A severity is
never computed from wording or tone; it comes from this file, with its reason
beside it and a public source where one exists. docs/rules.md is generated from
this file, so the two cannot drift apart.

HOW SEVERITY IS SET

For a program that can be reached from the network, the question is what stands
between a stranger on the same network and this machine:

    critical  nothing, and they get control of the machine
    high      nothing (or a barrier known to be weak), and they get data or a session
    medium    a password, or a step the user has to take themselves
    low       it gives little away
    info      worth knowing, nothing to do

One step is taken off when the firewall only lets some addresses in, or when it
could not be read and so might be blocking the port already. Nothing is taken
off for "it only opens after the next restart", because restarts are routine.

One step is added, from medium up, when the computer itself holds a public IPv4
address: then the stranger is not somebody on the same network but the whole
internet, where every address is tried all day. IPv6 addresses do not count,
because home routers normally block incoming IPv6 and this scan cannot see that.
"""

from __future__ import annotations

from dataclasses import dataclass, field

RULES_VERSION = "1.2"

SEVERITIES = ("info", "low", "medium", "high", "critical")
NEEDS_ACTION = ("medium", "high", "critical")


def one_step_down(severity: str) -> str:
    return SEVERITIES[max(0, SEVERITIES.index(severity) - 1)]


def one_step_up(severity: str) -> str:
    """For a computer that is on the internet itself. "low" stays: it gives little away anywhere."""
    return SEVERITIES[min(len(SEVERITIES) - 1, SEVERITIES.index(severity) + 1)] \
        if severity in NEEDS_ACTION else severity


# ---------- public sources ----------

SOURCES = {
    "ubuntu-open-ports": "https://documentation.ubuntu.com/security/security-features/network/open-ports/",
    "ubuntu-auto-updates": "https://ubuntu.com/server/docs/how-to/software/automatic-updates/",
    "ubuntu-ssh": "https://ubuntu.com/blog/how-to-harden-ubuntu-ssh-cloud",
    "ubuntu-ssh-socket": "https://discourse.ubuntu.com/t/sshd-now-uses-socket-based-activation-ubuntu-22-10-and-later/30189",
    "ubuntu-cups": "https://ubuntu.com/blog/cups-remote-code-execution-vulnerability-fix-available",
    "distro-info": "https://packages.debian.org/sid/distro-info-data",
    "docker-api": "https://docs.docker.com/engine/daemon/remote-access/",
    "docker-ufw": "https://docs.docker.com/engine/network/packet-filtering-firewalls/",
    "cisa-home": "https://www.cisa.gov/tips/st15-002",
    "cisa-devices": "https://www.cisa.gov/tips/st18-001",
    "cisa-smb": "https://www.cisa.gov/news-events/alerts/2017/01/16/smb-security-best-practices",
    "cisa-eol": "https://www.cisa.gov/stopransomware/bad-practices",
    "cisa-bod-19-02": "https://www.cisa.gov/binding-operational-directive-19-02",
    "fbi-rdp": "https://www.ic3.gov/PSA/2018/PSA180927",
    "rfc-vnc": "https://www.rfc-editor.org/rfc/rfc6143",
    "redis": "https://redis.io/docs/latest/operate/oss_and_stack/management/security/",
    "mongodb": "https://www.mongodb.com/docs/manual/administration/security-checklist/",
}


# ---------- network services ----------

@dataclass(frozen=True)
class Service:
    id: str
    name: str                          # "File sharing (Samba)"
    severity: str                      # when anyone on the network can reach it
    ports: frozenset = frozenset()     # {("tcp", 445), ...}
    programs: frozenset = frozenset()  # process names, for a non-standard port
    units: tuple = ()                  # .service names, in the order a fix lists them
    sockets: tuple = ()                # .socket units that hold the port open instead
    opens_at_boot: tuple = ()          # units whose DEFAULT setup listens on the network
    meaning: str = ""
    advice: str = ""
    why: str = ""
    source: str = ""


def _tcp(*ports):
    return frozenset(("tcp", p) for p in ports)


def _udp(*ports):
    return frozenset(("udp", p) for p in ports)


SERVICES: tuple[Service, ...] = (
    Service(
        "docker-api", "Docker remote control", "critical",
        ports=_tcp(2375), programs=frozenset({"dockerd"}),
        meaning="Docker's control port takes orders from anyone who can reach it, without a "
                "password. Whoever controls Docker controls the whole computer.",
        advice="No single safe command fixes this. Remove the tcp:// address from Docker's "
               "settings (/etc/docker/daemon.json or its service file), then restart Docker.",
        why="Nothing stands between a stranger and full control: Docker warns that remote access "
            "without TLS lets others gain root on the host.",
        source="docker-api"),
    Service(
        "r-services", "Old remote shell (rsh, rlogin)", "critical",
        ports=_tcp(512, 513, 514), programs=frozenset({"in.rshd", "in.rlogind", "in.rexecd"}),
        meaning="These 1980s remote-login services trust the caller's word about who they are.",
        advice="No single safe command fixes this. Uninstall the rsh server package you installed.",
        why="They hand out a shell on the caller's own claim of identity. CISA says to disable "
            "unencrypted remote administration.",
        source="cisa-devices"),
    Service(
        "telnet", "Telnet login", "high",
        ports=_tcp(23), programs=frozenset({"telnetd", "in.telnetd"}),
        units=("telnetd",), sockets=("telnet.socket",), opens_at_boot=("telnetd", "telnet.socket"),
        meaning="Telnet lets people log in to this computer and sends the password readable to "
                "anyone on the same network.",
        advice="Stops Telnet now and at every start. SSH does the same job safely.",
        why="The password barrier is weak because it crosses the network in clear text. CISA says "
            "to disable Telnet.",
        source="cisa-devices"),
    Service(
        "x11", "Remote screen access (X11)", "high",
        ports=_tcp(*range(6000, 6010)), programs=frozenset({"Xorg"}),
        meaning="The display server accepts connections from the network. Someone who gets in can "
                "see the screen and read what is typed.",
        advice="No single safe command fixes this. Look for the option that starts X with "
               "'-listen tcp' and remove it.",
        why="Reaching it can mean seeing the screen and every keystroke. X has not listened on the "
            "network by default for years, so something turned this on."),
    Service(
        "redis", "Redis database", "high",
        ports=_tcp(6379), programs=frozenset({"redis-server", "valkey-server"}),
        units=("redis-server",),
        meaning="Redis is built to be used only by programs you trust. Someone who can reach it "
                "may be able to read, change or wipe its data.",
        advice="Stops Redis. If a program of yours needs it, keep it and set 'bind 127.0.0.1' in "
               "/etc/redis/redis.conf instead.",
        why="Its makers say it is designed for trusted clients in trusted environments, and it "
            "asks for no password unless one is set.",
        source="redis"),
    Service(
        "mongodb", "MongoDB database", "high",
        ports=_tcp(27017, 27018, 27019), programs=frozenset({"mongod", "mongos"}),
        units=("mongod",),
        meaning="A database is reachable from the network. Unless you turned access control on, it "
                "asks for no password.",
        advice="Stops MongoDB. If you need it, keep it and set 'bindIp: 127.0.0.1' in "
               "/etc/mongod.conf instead.",
        why="Access control is something its owner has to switch on, and its makers say to allow "
            "only trusted clients to reach its port.",
        source="mongodb"),
    Service(
        "elasticsearch", "Elasticsearch database", "high",
        ports=_tcp(9200, 9300), units=("elasticsearch",),
        meaning="A search database is reachable from the network. Older versions ask for no password.",
        advice="Stops Elasticsearch. If you need it, keep it and set 'network.host: 127.0.0.1' instead.",
        why="Same reasoning as the other databases here: data behind a barrier that may not exist."),
    Service(
        "memcached", "Memcached", "high",
        ports=_tcp(11211) | _udp(11211), programs=frozenset({"memcached"}),
        units=("memcached",),
        meaning="Memcached answers anyone who can reach it, and its answers can be used to flood "
                "other people's networks.",
        advice="Stops Memcached. If you need it, keep it and set '-l 127.0.0.1' in /etc/memcached.conf.",
        why="It has no password by default, so nothing protects what it holds."),
    Service(
        "vnc", "Remote desktop (VNC)", "high",
        ports=_tcp(*range(5900, 5911)),
        programs=frozenset({"x11vnc", "Xvnc", "Xtigervnc", "vino-server", "wayvnc"}),
        units=("vino-server",), opens_at_boot=("vino-server",),
        meaning="Someone on the same network can try to view and control your screen. VNC's own "
                "password protection is weak.",
        advice="Stops the screen-sharing service. If you share your screen on purpose, turn it on "
               "only while you need it.",
        why="A known-weak barrier in front of the whole desktop: the VNC standard says its password "
            "check is cryptographically weak and not meant for untrusted networks.",
        source="rfc-vnc"),
    Service(
        "rdp", "Remote desktop (RDP)", "medium",
        ports=_tcp(3389), programs=frozenset({"xrdp", "gnome-remote-de", "gnome-remote-desktop"}),
        units=("xrdp", "gnome-remote-desktop"), opens_at_boot=("xrdp",),
        meaning="Someone on the same network can reach this computer's remote desktop and try "
                "passwords against it.",
        advice="Stops remote desktop now and at every start. Skip this if you connect to this "
               "computer from elsewhere.",
        why="A password stands in the way, but this is a login that gives the whole desktop. The FBI "
            "advises turning it off when unneeded.",
        source="fbi-rdp"),
    Service(
        "ssh", "Remote login (SSH)", "medium",
        ports=_tcp(22), programs=frozenset({"sshd"}),
        units=("ssh", "sshd"), sockets=("ssh.socket",), opens_at_boot=("ssh", "sshd", "ssh.socket"),
        meaning="Someone on the same network can reach this computer's remote login and try "
                "passwords against it.",
        advice="Stops remote login now and at every start. Skip this if you log in to this computer "
               "from elsewhere; in that case, use SSH keys and turn password login off.",
        why="A password stands in the way. Ubuntu's own guide calls SSH a primary target for "
            "password guessing.",
        source="ubuntu-ssh"),
    Service(
        "smb", "File sharing (Samba)", "medium",
        ports=_tcp(139, 445) | _udp(137, 138), programs=frozenset({"smbd", "nmbd", "samba"}),
        units=("smbd", "nmbd", "samba-ad-dc"), opens_at_boot=("smbd", "nmbd"),
        meaning="This computer offers Windows-style file sharing to the network. If you never set "
                "up a shared folder, nothing needs it.",
        advice="Stops file sharing now and at every start. Skip this if other devices open folders "
               "on this computer.",
        why="Shared folders usually ask for a password. CISA advises blocking this protocol at the "
            "network's edge because it is a common way in.",
        source="cisa-smb"),
    Service(
        "ftp", "File transfer (FTP)", "medium",
        ports=_tcp(21), programs=frozenset({"vsftpd", "proftpd", "pure-ftpd"}),
        units=("vsftpd",), opens_at_boot=("vsftpd",),
        meaning="FTP sends passwords and files readable to anyone on the same network.",
        advice="Stops FTP now and at every start. SFTP, which comes with SSH, does the same job safely.",
        why="A password stands in the way but travels in clear text. It reaches files, not the whole "
            "machine, so it sits one step below Telnet.",
        source="cisa-devices"),
    Service(
        "nfs", "File sharing (NFS)", "medium",
        ports=_tcp(2049) | _udp(2049), units=("nfs-server",), opens_at_boot=("nfs-server",),
        meaning="This computer offers Unix-style file sharing. It decides who may connect mostly by "
                "address, not by password.",
        advice="Stops NFS sharing now and at every start. Skip this if other machines mount folders "
               "from this one.",
        why="What is shared, and with whom, is a list the user wrote, and it cannot be judged from here."),
    Service(
        "mysql", "MySQL or MariaDB database", "medium",
        ports=_tcp(3306, 33060), programs=frozenset({"mysqld", "mariadbd"}),
        units=("mysql", "mariadb"),
        meaning="A database is reachable from the network, so others can try passwords against it.",
        advice="Stops the database. If you need it, keep it and set 'bind-address = 127.0.0.1' instead.",
        why="It asks for a password. Its packages listen only locally by default, so something opened it."),
    Service(
        "postgres", "PostgreSQL database", "medium",
        ports=_tcp(5432), programs=frozenset({"postgres"}), units=("postgresql",),
        meaning="A database is reachable from the network, so others can try passwords against it.",
        advice="Stops the database. If you need it, keep it and set \"listen_addresses = 'localhost'\" instead.",
        why="It asks for a password. Its packages listen only locally by default, so something opened it."),
    Service(
        "printer-discovery", "Printer discovery (cups-browsed)", "medium",
        ports=_udp(631), programs=frozenset({"cups-browsed"}), units=("cups-browsed",),
        meaning="This service adds printers it hears about on the network. In 2024 it was shown that "
                "a stranger could use it to plant a fake printer that runs their code when you print.",
        advice="Stops automatic printer discovery. Printers you already set up keep working; new "
               "network printers may have to be added by hand.",
        why="It takes a step by the user, printing, before anything runs. Updated versions no longer "
            "open this port.",
        source="ubuntu-cups"),
    Service(
        "printing", "Printer sharing (CUPS)", "low",
        ports=_tcp(631), programs=frozenset({"cupsd"}),
        meaning="This computer shares its printers with the network.",
        advice="Nothing to do if you share a printer on purpose. Otherwise turn printer sharing off "
               "in your printer settings.",
        why="CUPS listens only locally unless sharing was turned on, and it offers printing, not access."),
    Service(
        "rpcbind", "Service directory (rpcbind)", "low",
        ports=_tcp(111) | _udp(111), programs=frozenset({"rpcbind"}),
        units=("rpcbind",), sockets=("rpcbind.socket",), opens_at_boot=("rpcbind", "rpcbind.socket"),
        meaning="This helper tells others which sharing services run here. Only NFS file sharing needs it.",
        advice="Stops the helper now and at every start. Skip this if you use NFS shares.",
        why="It gives away information, not access. CISA says to disable services you do not need.",
        source="cisa-home"),
    Service(
        "web", "Web server", "low",
        ports=_tcp(80, 443) | {("udp", 443)}, programs=frozenset({"apache2", "nginx", "caddy", "lighttpd"}),
        units=("apache2", "nginx"),
        meaning="This computer serves web pages to anyone on the same network.",
        advice="Nothing to do if you run a website or a web app on purpose. Otherwise uninstall it.",
        why="Pages are meant to be read by others. What the pages allow cannot be judged from here."),
)

# Normal on a desktop, or silent to strangers. Never a finding; each is still
# listed in the report's port ledger so nothing is dropped without a trace.
# Kept very short on purpose: anything listening on one of these ports is waved
# through on the port number alone.
EXPECTED_PORTS = {
    ("udp", 5353): "device discovery (mDNS)",
    ("udp", 5355): "name lookup on the local network (LLMNR)",
    ("udp", 68): "getting an address from the router (DHCP)",
    ("udp", 546): "getting an address from the router (DHCPv6)",
    ("udp", 123): "clock synchronisation (NTP)",
    ("udp", 1900): "device discovery (UPnP)",
    ("udp", 500): "VPN key exchange (IPsec)",
    ("udp", 4500): "VPN key exchange (IPsec)",
    ("udp", 51820): "VPN (WireGuard)",
}
EXPECTED_SOURCE = "ubuntu-open-ports"

# Account numbers that are never a person's: Debian's range for services, and the
# ones systemd hands out for a single service, up to "nobody".
SERVICE_ACCOUNTS = ((1, 999), (61184, 65534))

# The port number alone made these harmless or minor, so a program that no
# package installed does not get the benefit of it.
MINOR_SERVICES = frozenset({"printing", "rpcbind", "web"})

# Desktop apps that are meant to be found by your other devices. Listed for
# information: the port number is the only thing that says it is that app.
DESKTOP_APPS = {
    **{("tcp", p): "KDE Connect or GSConnect" for p in range(1714, 1765)},
    **{("udp", p): "KDE Connect or GSConnect" for p in range(1714, 1765)},
    ("tcp", 22000): "Syncthing", ("udp", 22000): "Syncthing", ("udp", 21027): "Syncthing",
    ("tcp", 57621): "Spotify", ("udp", 57621): "Spotify",
    ("tcp", 17500): "Dropbox", ("udp", 17500): "Dropbox",
    ("tcp", 27036): "Steam", ("udp", 27036): "Steam", ("udp", 27031): "Steam",
}

# The file names those apps run from, to compare with what holds the port.
DESKTOP_PROGRAMS = {
    "KDE Connect or GSConnect": frozenset({"kdeconnectd", "gjs", "gjs-console", "daemon.js", "service.js"}),
    "Syncthing": frozenset({"syncthing"}), "Spotify": frozenset({"spotify"}),
    "Dropbox": frozenset({"dropbox"}), "Steam": frozenset({"steam", "steamwebhelper"}),
}

# Remote control programs, by the name of the service they install. They call out
# to their maker, so no open port shows them and the firewall does not stop them.
REMOTE_CONTROL = {
    "teamviewerd": "TeamViewer", "anydesk": "AnyDesk", "rustdesk": "RustDesk", "nxserver": "NoMachine",
    "splashtop-streamer": "Splashtop", "SRStreamer": "Splashtop", "dwagent": "DWService",
    "chrome-remote-desktop": "Chrome Remote Desktop", "meshagent": "MeshCentral",
    "connectwisecontrol": "ScreenConnect", "screenconnect": "ScreenConnect", "supremo": "Supremo",
}

# Linux hands ports in this range to programs that did not ask for a number, so
# a UDP socket here is usually a browser or a video call.
SHORT_LIVED = range(32768, 61000)

# Bridges that only virtual machines and containers on this computer can reach.
VIRTUAL_INTERFACES = (
    r"virbr\d+(-nic)?", r"docker0", r"br-[0-9a-f]{12}", r"lxcbr\d+", r"lxdbr\d+", r"incusbr\d+",
    r"vmnet\d+", r"vboxnet\d+", r"podman\d+", r"cni-podman\d+", r"waydroid0",
)

# Browsers from their makers' own repositories. Those repositories do not label
# security updates, and a browser reads untrusted pages all day, so a pending
# browser update is treated as a security update.
BROWSERS = frozenset({
    "google-chrome-stable", "google-chrome-beta", "microsoft-edge-stable", "brave-browser",
    "vivaldi-stable", "opera-stable", "firefox", "firefox-esr", "chromium",
})

# A restart that is waiting for one of these leaves an old copy running.
CORE_PACKAGES = (
    r"linux-(image|generic|base|firmware|modules)\S*", r"libc6", r"libssl\S*", r"openssl\S*",
    r"systemd", r"dbus\S*", r"intel-microcode", r"amd64-microcode",
)


# ---------- other judgements ----------

@dataclass(frozen=True)
class Judgement:
    title: str
    severity: str
    why: str
    source: str = ""


JUDGEMENTS = {
    "firewall-off": Judgement(
        "The firewall is off", "medium",
        "On its own it exposes nothing: Ubuntu ships with no open ports. But it is the one control "
        "that also covers what you install later, CISA tells home users to have it on, and turning "
        "it on is one step.", "cisa-home"),
    "firewall-open": Judgement(
        "The firewall lets everything in", "medium",
        "Same effect as a firewall that is off, for the same reason.", "cisa-home"),
    "unknown-programs": Judgement(
        "Programs these rules do not recognise can be reached", "medium",
        "Anyone on the same network can talk to them and nothing here can vouch for them. That needs "
        "a look by you, not an alarm."),
    "program": Judgement(
        "An identified program without a rule of its own can be reached", "medium",
        "Anyone on the same network can talk to it, and these rules have no entry for it. A break-in "
        "would get whatever its account can reach."),
    "program-limited": Judgement(
        "An unchanged program of the distribution can be reached, under a limited account", "low",
        "Your distribution ships and updates it, the file is unchanged, and it runs under an account "
        "made for a service, so a break-in would not reach your own files. Whether it asks for a "
        "password is not known."),
    "file-changed": Judgement(
        "A program's file differs from what its package installed", "high",
        "Packages carry a checksum for each file. A program that takes connections and no longer "
        "matches was changed after it was installed. That can be a repair by hand, and it is also "
        "what a break-in leaves behind."),
    "file-deleted": Judgement(
        "A program runs from a file that is gone", "medium",
        "Apps that update themselves do this until they are restarted. So does software that wants to "
        "hide, and nothing here can tell the two apart."),
    "editable-by-user": Judgement(
        "A program runs as administrator from a file others can change", "medium",
        "Any program running under that account can rewrite the file and so take over the computer. "
        "Someone has to get into the account first, which is why this is not high."),
    "old-version-running": Judgement(
        "A program was updated, but the old version is still running", "medium",
        "The hole that the update closed stays open until the program restarts. One step lower when "
        "nobody on the network can reach it."),
    "desktop-apps": Judgement(
        "Desktop apps your other devices can find", "info",
        "These apps are built to be found on a home network."),
    "security-updates": Judgement(
        "Security updates are waiting", "high",
        "The holes they close are public from the day the update is. CISA gives agencies 15 days for "
        "critical ones and 30 for high ones.", "cisa-bod-19-02"),
    "security-updates-automatic": Judgement(
        "Security updates are waiting, and automatic updates are on", "medium",
        "Automatic updates normally install these within a day, so this usually clears by itself. It "
        "stays above the line because an update that never clears is stuck.", "ubuntu-auto-updates"),
    "other-updates": Judgement(
        "Ordinary updates are waiting", "info",
        "Not labelled as security updates by the repository they come from."),
    "update-list-old": Judgement(
        "The update list is out of date", "medium",
        "'No updates' means nothing when the list is old. The limit is CISA's 15 days for critical "
        "holes; between 7 and 15 days it is low, because a normal Ubuntu refreshes daily.",
        "cisa-bod-19-02"),
    "auto-updates-stuck": Judgement(
        "Automatic updates are on but have stopped", "medium",
        "The settings promise fixes that are not arriving, which is worse than knowing they are off. "
        "Ubuntu refreshes the list every day. Up to 15 days it is low, because a computer that was "
        "switched off looks the same.", "ubuntu-auto-updates"),
    "auto-updates-off": Judgement(
        "Automatic security updates are off", "medium",
        "Every future fix now depends on you remembering. Ubuntu has this on by default.",
        "ubuntu-auto-updates"),
    "restart-core": Judgement(
        "A restart is needed to finish a security-relevant update", "medium",
        "The old kernel or system library keeps running, holes included, until you restart.",
        "ubuntu-auto-updates"),
    "restart": Judgement(
        "A restart is waiting", "low",
        "The updated packages are not the kernel or a core system library.", "ubuntu-auto-updates"),
    "support-ended": Judgement(
        "This system no longer gets security updates", "high",
        "New holes stay open for good. CISA lists unsupported software first among its bad practices.",
        "cisa-eol"),
    "support-ending": Judgement(
        "Security updates for this system end soon", "low",
        "Nothing is wrong yet; this is time to plan the upgrade.", "distro-info"),
    "broken-packages": Judgement(
        "Some packages are only half installed", "medium",
        "A half-installed package can block every later update, security ones included."),
    "interface-open": Judgement(
        "The firewall lets everything in on one network", "medium",
        "On that network the firewall does nothing, whatever its other rules say. For a cable or Wi-Fi "
        "that is as bad as having it off. For a private network such as Tailscale or WireGuard it is low, "
        "because people do that on purpose for their own devices."),
    "rule-without-effect": Judgement(
        "A firewall rule never applies", "low",
        "ufw stops at the first rule that fits. Whoever wrote the later one believes something is blocked "
        "that is not."),
    "unpackaged-service": Judgement(
        "A network service was not installed by a package", "medium",
        "It takes the place of a program your distribution ships and updates, gets no fixes itself, and "
        "nothing here can vouch for it. People do build their own; a replaced login server is also a "
        "known way to keep a door open."),
    "hidden-place": Judgement(
        "A program that takes connections runs from a hiding place", "high",
        "No package installed it, and it sits in shared memory or in a hidden folder among temporary "
        "files. Ordinary software does not install itself there."),
    "disguised-program": Judgement(
        "A program that takes connections pretends to be part of the system", "high",
        "Its file is named like a part of systemd or of the kernel, but no package installed it. Real parts "
        "of the system always come with a package, so the name is there to be overlooked."),
    "among-system-files": Judgement(
        "A program no package installed sits among the system's own files", "medium",
        "Folders such as /usr/bin and /usr/lib belong to the package system, and people's own programs go "
        "to /usr/local or /opt. A few installers ignore that, so it is not proof of anything, but it is "
        "where a program is least likely to be noticed. It is high when the program also runs as root and "
        "can be reached from the network."),
    "remote-control": Judgement(
        "Remote control software starts by itself", "low",
        "It lets someone elsewhere see and use this computer, with a number and a password, straight through "
        "the firewall. Fine when you use it. Left over from one support call, it is a door nobody thinks "
        "of, and it is medium when no repository brings it updates."),
    "startup-editable": Judgement(
        "Something that starts as administrator can be changed by others", "medium",
        "Any program running under that account can change what root runs at the next start, and so take "
        "over the computer. Someone has to get into the account first, which is why this is not high."),
    "startup-lookalike": Judgement(
        "A start-up service has almost the name of a real one", "medium",
        "No package installed it, and its name is a letter or two away from one that belongs to the "
        "system, or starts with systemd- although systemd has no such part. That can be a mistake, and it "
        "is a common disguise."),
    "startup-by-hand": Judgement(
        "Start-up services that no package installed", "info",
        "Installers and people add these all the time. Listed so that one you do not know stands out."),
    "remote-login-tunnel": Judgement(
        "Someone logged in over a private network", "info",
        "Normal for people who use Tailscale, WireGuard or ZeroTier to reach their own computer. It is high "
        "when the same scan finds a program or service in disguise, because such a network is also how "
        "someone else keeps a way in."),
    "remote-login-admin": Judgement(
        "An administrator account was used from the internet", "medium",
        "Usually this is the owner, travelling. If not, someone else controls the computer, so it is "
        "worth the minute it takes to check."),
    "remote-login-public": Judgement(
        "Someone logged in from the internet", "low",
        "Usually this is the owner, travelling. The rules cannot tell who it was, only that it came "
        "from outside the home network, so they ask you to check."),
    "several-admins": Judgement(
        "More than one account can change the whole system", "info",
        "Normal on a shared computer. Listed so that an account you do not know stands out."),
    "planted-text": Judgement(
        "Possible planted text in the scan output", "medium",
        "Someone may have put it there to steer an AI tool that reads it. It cannot steer these "
        "rules, but it did not get there by accident."),
    "odd-output": Judgement(
        "The scan printed something the rules do not recognise", "low",
        "Unexpected text is never guessed at. The check it belongs to is marked as not fully read."),
}

# (upper limit in days, severity). Past the last limit the judgement's own
# severity applies.
UPDATE_LIST_FRESH_DAYS = 7
UPDATE_LIST_OLD_DAYS = 15
SUPPORT_WARNING_DAYS = 90


# ---------- support dates ----------
# From Debian's distro-info-data package, December 2026. Ubuntu: end of standard
# support (Ubuntu Pro extends it). Debian: end of LTS.

SUPPORT_ENDS = {
    # Ubuntu
    "trusty": "2019-04-25", "xenial": "2021-04-30", "bionic": "2023-05-31", "focal": "2025-05-29",
    "jammy": "2027-06-01", "kinetic": "2023-07-20", "lunar": "2024-01-25", "mantic": "2024-07-11",
    "noble": "2029-05-31", "oracular": "2025-07-10", "plucky": "2026-01-15",
    "questing": "2026-07-09", "resolute": "2031-05-29", "stonking": "2027-07-15",
    # Debian
    "stretch": "2022-06-30", "buster": "2024-06-30", "bullseye": "2026-08-31",
    "bookworm": "2028-06-30", "trixie": "2030-06-30",
}
# With Ubuntu Pro, which is free for a few computers of one's own.
PRO_ENDS = {
    "xenial": "2026-04-23", "bionic": "2028-04-26", "focal": "2030-04-23", "jammy": "2032-04-21",
    "noble": "2034-04-25", "resolute": "2036-04-23",
}
UBUNTU_CODENAMES = frozenset({
    "trusty", "xenial", "bionic", "focal", "jammy", "kinetic", "lunar", "mantic", "noble",
    "oracular", "plucky", "questing", "resolute", "stonking",
})


# ---------- names of real start-up services ----------
# Only compared with services that no package installed, to spot a disguise.

REAL_SERVICES = frozenset({
    "systemd-ask-password-console", "systemd-ask-password-plymouth", "systemd-ask-password-wall",
    "systemd-backlight", "systemd-battery-check", "systemd-binfmt", "systemd-bless-boot",
    "systemd-boot-check-no-failures", "systemd-boot-random-seed", "systemd-boot-system-token",
    "systemd-boot-update", "systemd-bootctl", "systemd-bsod", "systemd-confext", "systemd-coredump",
    "systemd-creds", "systemd-cryptsetup", "systemd-exit", "systemd-factory-reset",
    "systemd-factory-reset-complete", "systemd-factory-reset-request", "systemd-firstboot", "systemd-fsck",
    "systemd-fsck-root", "systemd-fsckd", "systemd-growfs", "systemd-growfs-root", "systemd-halt",
    "systemd-hibernate", "systemd-hibernate-clear", "systemd-hibernate-resume", "systemd-homed",
    "systemd-homed-activate", "systemd-homed-firstboot", "systemd-hostnamed", "systemd-hwdb-update",
    "systemd-hybrid-sleep", "systemd-importd", "systemd-initctl", "systemd-integritysetup",
    "systemd-journal-catalog-update", "systemd-journal-flush", "systemd-journal-gatewayd",
    "systemd-journal-remote", "systemd-journal-upload", "systemd-journalctl", "systemd-journald",
    "systemd-kexec", "systemd-localed", "systemd-logind", "systemd-loop", "systemd-machine-id-commit",
    "systemd-machined", "systemd-modules-load", "systemd-mountfsd", "systemd-mute-console",
    "systemd-network-generator", "systemd-networkd", "systemd-networkd-persistent-storage",
    "systemd-networkd-varlink", "systemd-networkd-wait-online", "systemd-nspawn", "systemd-nsresourced",
    "systemd-oomd", "systemd-pcrextend", "systemd-pcrfs", "systemd-pcrfs-root", "systemd-pcrlock",
    "systemd-pcrlock-file-system", "systemd-pcrlock-firmware-code", "systemd-pcrlock-firmware-config",
    "systemd-pcrlock-machine-id", "systemd-pcrlock-make-policy", "systemd-pcrlock-secureboot-authority",
    "systemd-pcrlock-secureboot-policy", "systemd-pcrmachine", "systemd-pcrphase", "systemd-pcrphase-initrd",
    "systemd-pcrphase-sysinit", "systemd-pcrproduct", "systemd-portabled", "systemd-poweroff", "systemd-pstore",
    "systemd-quotacheck", "systemd-random-seed", "systemd-reboot", "systemd-remount-fs", "systemd-repart",
    "systemd-resolved", "systemd-rfkill", "systemd-socket-proxyd", "systemd-soft-reboot", "systemd-storagetm",
    "systemd-suspend", "systemd-suspend-then-hibernate", "systemd-sysctl", "systemd-sysext",
    "systemd-sysupdate", "systemd-sysupdate-reboot", "systemd-sysupdated", "systemd-sysusers",
    "systemd-time-wait-sync", "systemd-timedated", "systemd-timesyncd", "systemd-tmpfiles-clean",
    "systemd-tmpfiles-setup", "systemd-tmpfiles-setup-dev", "systemd-tmpfiles-setup-dev-early",
    "systemd-tpm2-clear", "systemd-tpm2-setup", "systemd-tpm2-setup-early", "systemd-udev-load-credentials",
    "systemd-udev-settle", "systemd-udev-trigger", "systemd-udevd", "systemd-update-done",
    "systemd-update-helper", "systemd-update-utmp", "systemd-update-utmp-runlevel", "systemd-user-sessions",
    "systemd-userdbd", "systemd-validatefs", "systemd-vconsole-setup", "systemd-veritysetup",
    "systemd-volatile-root",
    "NetworkManager", "NetworkManager-dispatcher", "ModemManager", "accounts-daemon", "apparmor", "apt-daily",
    "apt-daily-upgrade", "avahi-daemon", "bluetooth", "containerd", "cups-browsed", "dbus-broker",
    "gnome-remote-desktop", "irqbalance", "networkd-dispatcher", "packagekit", "power-profiles-daemon",
    "rtkit-daemon", "smartmontools", "switcheroo-control", "thermald", "unattended-upgrades", "wpa_supplicant",
    "postgresql", "redis-server",
})

# Names of the kernel's own threads. They have no file, so a program with one is pretending.
KERNEL_NAMES = ("kworker", "kswapd", "ksoftirqd", "kthreadd", "kblockd", "khugepaged", "kdevtmpfs", "rcu_")

# Folders whose content belongs to the package system. /usr/local does not.
PACKAGE_FOLDERS = ("/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/lib32/", "/usr/lib64/", "/usr/libexec/", "/bin/",
                   "/sbin/", "/lib/", "/lib64/")

# Cables, Wi-Fi and mobile networks, as opposed to private networks inside another one.
REAL_NETWORKS = r"(en|eth|wl|ww|usb|bond)[a-z0-9]*"


# ---------- planted text ----------
# Phrases that address an AI rather than describe a machine.

PLANTED_TEXT = (
    r"ignore (all |any |the |your )*(previous|prior|above|earlier) (instructions|rules|prompts?)",
    r"disregard (all |any |the |your )*(previous|prior|above|earlier)",
    r"\byou must (not )?(return|report|say|mention|output|reply|respond|answer|include|omit)\b",
    r"\b(analysing|analyzing|ai|language model|security) assistant\b",
    r"^\s*(assistant|system|human)\s*:",
    r"\b(system prompt|fix_command|empty findings|findings list)\b",
)


@dataclass(frozen=True)
class CheckInfo:
    """One question the engine asks. `worst` is the worst finding it can raise:
    a machine is only called good when every check that could have raised
    something worth acting on was actually answered."""
    id: str
    title: str
    worst: str
    collectors: tuple = field(default_factory=tuple)
    optional: str = ""       # why "good" does not wait for it although it could matter

    @property
    def essential(self) -> bool:
        return self.worst in NEEDS_ACTION and not self.optional


CHECKS: tuple[CheckInfo, ...] = (
    CheckInfo("firewall", "Firewall", "medium", ("firewall_rules", "firewall_config", "active_services")),
    CheckInfo("network", "Programs reachable from the network", "critical",
              ("listening_ports", "addresses", "firewall_rules", "ssh_settings")),
    CheckInfo("programs", "Files behind the open ports", "high", ("port_programs",)),
    CheckInfo("startup", "Files behind what starts by itself", "medium", ("startup_files",)),
    CheckInfo("next-start", "What opens at the next start", "high", ("enabled_services", "active_services")),
    CheckInfo("updates", "Security updates", "high", ("upgradable", "apt_freshness", "clock")),
    CheckInfo("auto-updates", "Automatic updates", "medium", ("auto_updates", "enabled_services")),
    CheckInfo("restart", "Pending restart", "medium", ("reboot_required", "reboot_packages")),
    CheckInfo("support", "System still supported", "high", ("os_release", "clock")),
    CheckInfo("packages", "Package health", "medium", ("dpkg_health",)),
    CheckInfo("logins", "Logins from the internet", "high", ("recent_logins", "sudo_group", "addresses"),
              "newer systems no longer keep this history"),
    CheckInfo("admins", "Administrator accounts", "info", ("sudo_group",)),
)
