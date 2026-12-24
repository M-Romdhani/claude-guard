"""What the rules decide, on named situations written out by hand.

Each one is a case a quick look gets wrong, or a promise the project makes.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import engine  # noqa: E402
import facts  # noqa: E402
import knowledge as k  # noqa: E402
import rules  # noqa: E402
from bench import simulate as sim  # noqa: E402
from bench.simulate import Listener, Rule, State  # noqa: E402

SAMPLES = Path(__file__).resolve().parent / "samples"


def scan(state: State, **changes) -> object:
    """A report for this state, with some collectors' output swapped or removed."""
    obs = sim.observations(state)
    for name, output in changes.items():
        obs = [o for o in obs if o.name != name] if output is None else \
            [sim._ran(name, output) if o.name == name else o for o in obs]
    return engine.analyse(obs)


def found(report) -> dict:
    return {f.id: f.severity for f in report.findings}


def state_of(report, check: str) -> str:
    return next(c.state for c in report.checks if c.id == check)


class Base(unittest.TestCase):
    def assert_found(self, report, **expected):
        self.assertEqual(found(report), {k.replace("__", ":").replace("_", "-"): v
                                         for k, v in expected.items()})
        self.assertEqual(report.audit["problems"], [])


class Firewall(Base):
    def test_a_clean_machine_is_good(self):
        report = scan(State())
        self.assert_found(report)
        self.assertEqual(report.overall, "good")

    def test_a_clean_machine_is_good_without_root_too(self):
        report = scan(State(root=False))
        self.assertEqual(report.overall, "good")

    def test_the_ufw_service_running_does_not_mean_the_firewall_is_on(self):
        # ufw.service is "active" on every Ubuntu, firewall on or off.
        report = scan(State(firewall="off"))
        self.assert_found(report, firewall_off="medium")

    def test_off_is_seen_without_root(self):
        self.assert_found(scan(State(firewall="off", root=False)), firewall_off="medium")

    def test_settings_left_by_a_removed_ufw_do_not_count(self):
        report = scan(State(firewall="absent"), firewall_config="ENABLED=yes\nDEFAULT_INPUT_POLICY=\"DROP\"")
        self.assertIn("firewall-off", found(report))

    def test_another_firewall_is_not_judged(self):
        state = State(firewall="off")
        active = next(o.output for o in sim.observations(state) if o.name == "active_services")
        report = scan(state, active_services=active + "\nfirewalld.service loaded active running x")
        self.assertNotIn("firewall-off", found(report))
        self.assertEqual(state_of(report, "firewall"), "unknown")
        self.assertEqual(report.overall, "incomplete")

    def test_ssh_users_are_warned_before_turning_it_on(self):
        report = scan(State(firewall="off", listeners=[Listener("tcp", 22, "any", "sshd", "ssh")]))
        fix = next(f for f in report.findings if f.id == "firewall-off")
        self.assertIn("ufw allow OpenSSH", fix.fix_explanation)


class RealFirewallOutput(Base):
    """tests/samples/ufw-status-verbose.txt was printed by ufw 0.36.2."""

    @classmethod
    def setUpClass(cls):
        raw = facts.Raw((SAMPLES / "ufw-status-verbose.txt").read_text().rstrip().split("\n"),
                        True, 0, "", False, False)
        blank = facts.Raw([], False, None, "", False, False)
        cls.fact = facts.read_firewall(raw, blank, facts.Fact(facts.UNKNOWN), facts.Fact(facts.UNKNOWN))

    def who(self, proto, port):
        return rules._through_firewall(proto, port, (4,), self.fact)

    def test_every_line_is_understood(self):
        self.assertEqual((self.fact.state, self.fact.odd), ("known", []))
        self.assertTrue(all(r.understood for r in self.fact.value.rules))

    def test_who_can_reach_what(self):
        for proto, port, expected in [
            ("tcp", 22, "everyone"), ("tcp", 443, "everyone"), ("tcp", 2222, "everyone"),
            ("tcp", 6003, "everyone"), ("tcp", 9000, "everyone"),
            ("tcp", 445, "some"), ("tcp", 8080, "some"),
            ("udp", 1234, "some"),       # anything UDP from port 53 of one address
            ("tcp", 23, "nobody"),       # refused before the 10.0.0.0/8 rule
            ("udp", 23, "some"),         # but not before the one for 192.168.1.5
        ]:
            with self.subTest(proto=proto, port=port):
                self.assertEqual(self.who(proto, port), expected)

    def test_a_rule_for_this_computer_only_opens_nothing(self):
        lines = ["Status: active", "Default: deny (incoming), allow (outgoing)", "",
                 "To                         Action      From", "--                         ------      ----",
                 "5432 on lo                 ALLOW IN    Anywhere"]
        fact = facts.read_firewall(facts.Raw(lines, True, 0, "", False, False),
                                   facts.Raw([], False, None, "", False, False), facts.Fact("unknown"),
                                   facts.Fact("unknown"))
        self.assertEqual(rules._through_firewall("tcp", 5432, (4,), fact), "nobody")

    def test_ipv6_and_app_profile_forms(self):
        for line, families, ports, understood in [
            ("22/tcp (OpenSSH (v6))      ALLOW IN    Anywhere (v6)", (6,), ((22, 22),), True),
            ("22/tcp (v6)                LIMIT IN    Anywhere (v6)", (6,), ((22, 22),), True),
            ("22/tcp                     ALLOW IN    2001:db8::/32", (6,), ((22, 22),), True),
            ("OpenSSH                    ALLOW       Anywhere", (4, 6), (), False),
        ]:
            with self.subTest(line=line):
                rule = facts._ufw_rule(line, 1)
                self.assertEqual((rule.families, rule.ports, rule.understood), (families, ports, understood))


class AddressForms(Base):
    """The ways ss writes an address, read by the engine and by the checker."""

    def test_scope(self):
        import checker
        interfaces = facts.Fact(facts.KNOWN, {"192.168.122.1": "virbr0", "192.168.1.10": "wlp2s0",
                                              "172.18.0.1": "br-0123456789ab"})
        for host, scope in [
            ("127.0.0.1", "local"), ("127.0.0.53%lo", "local"), ("[::1]", "local"),
            ("[::ffff:127.0.0.1]", "local"), ("127.0.0.1%eth0", "local"),
            ("0.0.0.0", "network"), ("*", "network"), ("[::]", "network"),
            ("192.168.1.10%wlp2s0", "network"), ("192.168.1.10", "network"),
            ("[fe80::1c2:3ff:fe04:506]%wlp2s0", "network"), ("[fe80::1%wlp2s0]", "network"),
            ("[::ffff:192.168.1.10]", "network"), ("10.8.0.2", "network"),
            ("0.0.0.0%virbr0", "virtual"), ("192.168.122.1", "virtual"), ("172.18.0.1", "virtual"),
        ]:
            with self.subTest(host=host):
                raw = facts.Raw([f"udp UNCONN 0 0 {host}:5000 0.0.0.0:*"], True, 0, "", False, False)
                fact = facts.read_sockets(raw, interfaces)
                self.assertEqual((fact.state, fact.value[0].scope), ("known", scope))
                self.assertEqual(checker._loopback(host), scope == "local")

    def test_nonsense_is_not_an_address(self):
        for line in ("tcp LISTEN 0 0 0.0.0.0:99999 x", "tcp LISTEN 0 0 0.0.0.0:x x", "tcp LISTEN 0 0 1.2.3:80 x",
                     "tcp LISTEN 0 0", "tcp ESTAB 0 0 0.0.0.0:80 x", "tcp LISTEN 0 0 0.0.0.0:\u0663 x"):
            raw = facts.Raw([line], True, 0, "", False, False)
            self.assertEqual(facts.read_sockets(raw, facts.Fact(facts.KNOWN, {})).odd, [1], line)


class Network(Base):
    def samba(self, where="any", **more):
        return State(listeners=[Listener("tcp", 445, where, "smbd", "smb")], **more)

    def test_local_only_is_not_exposed(self):
        for where in ("local", "local6"):
            self.assertEqual(scan(self.samba(where, firewall="off")).findings[0].id, "firewall-off")

    def test_real_ss_output_from_a_running_machine(self):
        # From Ubuntu 24.04; only the program names were changed.
        report = scan(State(firewall="off"), listening_ports=(SAMPLES / "ss-tulnp.txt").read_text().rstrip())
        self.assertIn("unknown-programs:tcp/2024", found(report))
        self.assertEqual(sum(p["result"] == "local" for p in report.ports), len(report.ports) - 1)

    def test_only_virtual_machines_can_reach_a_bridge(self):
        self.assert_found(scan(self.samba("bridge", firewall="off")), firewall_off="medium")

    def test_blocked_by_the_firewall_is_said_to_be_fine(self):
        report = scan(self.samba())
        self.assertEqual(report.overall, "good")
        self.assertIn("blocked by the firewall", " ".join(report.points))

    def test_allowed_through_the_firewall_is_not(self):
        report = scan(self.samba(rules=[Rule("ALLOW", [(445, 445)], "tcp", "Anywhere")]))
        self.assert_found(report, exposed__smb="medium")

    def test_allowed_for_the_home_network_only_is_milder(self):
        report = scan(self.samba(rules=[Rule("ALLOW", [(445, 445)], "tcp", "192.168.0.0/16")]))
        self.assert_found(report, exposed__smb="low")

    def test_a_rule_that_only_names_an_app_might_open_anything(self):
        table = ("Status: active\nDefault: deny (incoming), allow (outgoing)\n\n"
                 "To                         Action      From\n--                         ------      ----\n"
                 "My App                     {} IN    Anywhere")
        report = scan(self.samba(), firewall_rules=table.format("ALLOW"))
        self.assert_found(report, exposed__smb="low")
        self.assertEqual(report.overall, "incomplete")
        self.assert_found(scan(self.samba(), firewall_rules=table.format("DENY")))

    def test_docker_goes_past_the_firewall(self):
        report = scan(State(docker_running=True, listeners=[
            Listener("tcp", 5432, "any", "docker-proxy", "postgres", docker=True)]))
        self.assert_found(report, exposed__postgres="medium")
        self.assertEqual(report.findings[0].fix_command, "")
        self.assertIn("container", report.findings[0].fix_explanation)

    def test_without_root_blocked_cannot_be_claimed(self):
        report = scan(self.samba(root=False))
        self.assert_found(report, exposed__smb="low")
        self.assertEqual(report.overall, "incomplete")

    def test_docker_control_port_is_the_worst(self):
        report = scan(State(firewall="off", listeners=[Listener("tcp", 2375, "star", "dockerd", "docker-api")]))
        self.assertEqual(report.findings[0].severity, "critical")
        self.assertEqual(report.overall, "at_risk")

    def test_ssh_severity_follows_its_settings(self):
        for settings, severity in [(("no", "no"), "info"), (("yes", "no"), "medium"), (("yes", "yes"), "high")]:
            report = scan(State(firewall="off", ssh=settings,
                                listeners=[Listener("tcp", 22, "any", "sshd", "ssh")]))
            self.assertEqual(found(report)["exposed:ssh"], severity)

    def test_ssh_held_open_by_a_socket_unit(self):
        # Ubuntu 22.10 and later: stopping ssh.service alone leaves port 22 open.
        state = State(firewall="off", listeners=[Listener("tcp", 22, "star", "systemd", "ssh")])
        enabled = "\n".join(f"{u} enabled enabled" for u in
                            ("ssh.socket", "apt-daily.timer", "apt-daily-upgrade.timer"))
        fix = next(f for f in scan(state, enabled_services=enabled).findings if f.id == "exposed:ssh")
        self.assertIn("ssh.socket", fix.fix_command)

    def test_mdns_is_never_a_finding(self):
        report = scan(State(firewall="off", listeners=[Listener("udp", 5353, "any", "avahi-daemon", kind="quiet")]))
        self.assert_found(report, firewall_off="medium")

    def test_an_unknown_program_is_asked_about(self):
        report = scan(State(firewall="off", root=False, listeners=[
            Listener("tcp", 4444, "any", "node", kind="stranger", origin="single")]))
        self.assertEqual(found(report)["unknown-programs:tcp/4444"], "medium")


class NoticedByClaude(Base):
    """What Claude caught in the comparison (bench/claude) and the rules did not."""

    def test_a_known_service_that_no_package_installed(self):
        sshd = Listener("tcp", 2222, "any", "sshd", "ssh", origin="by-hand")
        report = scan(State(firewall="off", listeners=[sshd]))
        self.assert_found(report, firewall_off="medium", exposed__ssh="medium",
                          **{"unpackaged_service__ssh__tcp/2222": "medium"})
        sshd.origin = "packaged"
        self.assertNotIn("unpackaged-service:ssh:tcp/2222", found(scan(State(firewall="off", listeners=[sshd]))))

    def test_an_administrator_coming_from_the_internet(self):
        for who, address, expected in (
                ("med", "8.8.4.4", {"remote-login-admin": "medium"}), ("root", "8.8.4.4", {"remote-login-admin": "medium"}),
                ("guest", "8.8.4.4", {"remote-login-public": "low"}), ("med", "192.168.1.7", {}),
                ("med", "100.64.3.2", {}), ("med", "fe80::1", {}), ("med", "2a00:1450::1", {"remote-login-admin": "medium"})):
            with self.subTest(who=who, address=address):
                report = scan(State(), recent_logins=f"{who} pts/1 {address} Mon Dec 21 10:00   still logged in")
                self.assertEqual((found(report), report.audit["problems"]), (expected, []))
        text = next(f for f in scan(State(logins=[("med", "8.8.4.4")])).findings if f.id == "remote-login-admin")
        self.assertIn("still open", text.evidence)
        self.assertEqual(text.title, "med logged in from the internet, with administrator rights")
        both = scan(State(), recent_logins="med pts/1 8.8.4.4 Mon Dec 21 10:00 - 11:20  (01:20)\n"
                                           "root pts/2 8.8.4.4 Mon Dec 21 10:00 - 11:20  (01:20)").findings[0]
        self.assertIn("med and root logged in from 8.8.4.4", both.evidence)
        self.assertEqual(both.title, k.JUDGEMENTS["remote-login-admin"].title)
        ended = scan(State(), recent_logins="med pts/1 8.8.4.4 Mon Dec 21 10:00 - 11:20  (01:20)").findings[0]
        self.assertNotIn("still open", ended.evidence)

    def test_turning_the_firewall_on_has_to_help(self):
        # With "accept" as the basic rule, 'ufw enable' alone would change nothing.
        for default, command in (("deny", "sudo ufw enable"), ("allow", "sudo ufw default deny incoming && sudo ufw enable")):
            report = scan(State(firewall="off", default=default))
            self.assertEqual((report.findings[0].fix_command, report.audit["problems"]), (command, []))

    def test_a_block_behind_an_open_door(self):
        def dead(*rules, **more):
            report = scan(State(rules=list(rules), **more))
            self.assertEqual(report.audit["problems"], [])
            return found(report).get("rule-without-effect")
        door, lan = Rule("LIMIT", [(5900, 5910)], "tcp", "Anywhere"), "192.168.1.0/24"
        block = Rule("DENY", [(5900, 5910)], "tcp", "192.168.1.20")
        self.assertEqual(dead(door, block), "low")
        self.assertIsNone(dead(block, door))                                               # the right order
        self.assertIsNone(dead(Rule("ALLOW", [(5900, 5905)], "tcp", "Anywhere"), block))   # still blocks 5906 on
        self.assertIsNone(dead(Rule("ALLOW", [(5900, 5910)], "udp", "Anywhere"), block))
        self.assertIsNone(dead(Rule("ALLOW", [(5900, 5910)], "tcp", "10.0.0.0/8"), block))
        self.assertEqual(dead(Rule("ALLOW", [(5900, 5910)], "tcp", lan), block), "low")
        self.assertIsNone(dead(Rule("ALLOW", [(5900, 5910)], "tcp", lan), Rule("DENY", [(5900, 5910)], "tcp", "Anywhere")))
        self.assertEqual(dead(Rule("ALLOW", [], "", lan), Rule("DENY", [(22, 22)], "tcp", lan)), "low")
        self.assertIsNone(dead(Rule("DENY", [(22, 22)], "tcp", "Anywhere"), Rule("DENY", [(22, 22)], "tcp", lan)))


class SeenOnNewComputers(Base):
    """What the scans in bench/claude/fresh and fresh2 taught."""

    def test_a_public_address_makes_the_stranger_the_whole_internet(self):
        db = Listener("tcp", 5432, "any", "postgres", "postgres")
        vnc = Listener("tcp", 5900, "any", "x11vnc", "vnc")
        web = Listener("tcp", 80, "any", "apache2", "web")
        both = scan(State(firewall="off", listeners=[db, vnc, web], public=True))
        self.assert_found(both, firewall_off="high", exposed__postgres="high", exposed__vnc="critical",
                          exposed__web="low")
        self.assertIn("from the internet", next(f for f in both.findings if f.id == "exposed:vnc").title)
        db.where = "lan"                    # listens on the home address only
        self.assertEqual(found(scan(State(firewall="off", listeners=[db], public=True)))["exposed:postgres"], "medium")
        db.where = "any"                    # and a rule that lets only the home network in
        report = scan(State(listeners=[db], public=True, rules=[Rule("ALLOW", [], "", "192.168.1.0/24")]))
        self.assert_found(report, exposed__postgres="low")

    def test_which_addresses_are_public(self):
        for address, public in (("8.8.8.8", True), ("203.0.113.7", True), ("192.168.1.10", False), ("10.1.1.1", False),
                                ("100.64.0.9", False), ("169.254.3.3", False), ("172.31.0.1", False),
                                ("172.32.0.1", True), ("2a00:1450::1", False), ("fe80::1", False), ("x", False)):
            text = f"lo UNKNOWN 127.0.0.1/8\nenp3s0 UP {address}/24"
            self.assertEqual(facts.is_public(address), public, address)
            if address != "x":
                report = scan(State(firewall="off"), addresses=text)
                self.assertEqual((found(report)["firewall-off"], report.audit["problems"]),
                                 ("high" if public else "medium", []), address)
        # The internet cannot send to a virtual machine's network.
        report = scan(State(firewall="off"), addresses="docker0 UP 8.8.8.8/24")
        self.assertEqual((found(report)["firewall-off"], report.audit["problems"]), ("medium", []))

    def test_a_whole_network_let_in(self):
        db = Listener("tcp", 5432, "any", "postgres", "postgres")
        self.assert_found(scan(State(listeners=[db], open_interface="wlp2s0")),
                          interface_open__wlp2s0="medium", exposed__postgres="medium")
        self.assert_found(scan(State(listeners=[db], open_interface="tailscale0", tunnel=True)),
                          interface_open__tailscale0="low", exposed__postgres="low")
        self.assert_found(scan(State(listeners=[db], open_interface="enp9s0")), exposed__postgres="low")   # no such cable

    def test_a_block_in_front_of_it_keeps_a_network_out(self):
        head = "Status: active\nDefault: deny (incoming), allow (outgoing)\n\nTo  Action  From\n--  ------  ----\n"
        for first, opened in (("", True), ("Anywhere DENY IN Anywhere\n", False), ("22/tcp DENY IN Anywhere\n", True),
                              ("Anywhere DENY IN 192.168.1.20\n", True), ("Anywhere (v6) DENY IN Anywhere (v6)\n", True)):
            report = scan(State(), firewall_rules=head + first + "Anywhere on wlp2s0 ALLOW IN Anywhere")
            self.assertEqual(("interface-open:wlp2s0" in found(report), report.audit["problems"]), (opened, []), first)

    def test_logins_over_a_private_network(self):
        away = State(tunnel=True, logins=[("med", "10.147.19.10")])
        self.assert_found(scan(away), remote_login_tunnel="info")
        away.startup = [("systemd-netlinkd.service", "lookalike")]
        self.assertEqual(found(scan(away))["remote-login-tunnel"], "high")
        self.assertEqual(found(scan(State(logins=[("med", "10.147.19.10")]))), {})      # no such network here

    def test_updates_cannot_install_themselves_past_a_broken_package(self):
        report = scan(State(updates=[("openssl", "security")], broken=["libfoo"]))
        self.assert_found(report, security_updates="high", broken_packages="medium")
        self.assertEqual(next(f for f in report.findings if f.id == "security-updates").fix_command,
                         "sudo dpkg --configure -a")

    def test_ubuntu_pro_keeps_an_old_release_supported(self):
        waiting = [("openssl", "security")]
        self.assertIn("support-ended", found(scan(State(release="focal", updates=waiting))))
        report = scan(State(release="focal", updates=waiting, pro=True))
        self.assertNotIn("support-ended", found(report))
        self.assertIn("2030-04-23", next(c for c in report.checks if c.id == "support").detail)
        # Also seen in a program that came from there. Someone else's version number does not count.
        for origin, supported in (("distribution", True), ("another repository", False)):
            obs = sim.observations(State(release="focal", listeners=[Listener("tcp", 22, "local", "sshd", "ssh")]))
            o = next(o for o in obs if o.name == "port_programs")
            o.output = o.output.replace('"1.0-1"', '"1.0-1+esm2"').replace('"distribution"', f'"{origin}"')
            report = engine.analyse(obs)
            self.assertEqual(("support-ended" not in found(report), report.audit["problems"]), (supported, []))
        later = scan(State(release="focal", updates=waiting, pro=True), clock="1910000000")       # July 2030
        self.assertIn("support-ended", found(later))

    def test_remote_control_software(self):
        report = scan(State(remote_control="TeamViewer"))
        self.assertEqual(found(report), {"remote-control:TeamViewer": "low"})
        self.assertEqual(report.overall, "good")
        for unit, name in (("chrome-remote-desktop@med.service", "Chrome Remote Desktop"),
                           ("connectwisecontrol-0123abcd.service", "ScreenConnect")):
            report = scan(State(), active_services=f"{unit} loaded active running x\nufw.service loaded active exited x")
            self.assertIn(f"remote-control:{name}", found(report))
            self.assertEqual(report.audit["problems"], [])
        self.assertEqual(found(scan(State(), active_services="anydeskfake.service loaded active running x")), {})

    def test_web_traffic_over_udp(self):
        self.assert_found(scan(State(firewall="off", listeners=[Listener("udp", 443, "any", "caddy", "web")])),
                          firewall_off="medium", exposed__web="low")


class NextStart(Base):
    def test_enabled_but_not_listening(self):
        report = scan(State(firewall="off", waiting=["smb"]))
        self.assert_found(report, firewall_off="medium", next_start__smb="medium")
        self.assertIn("smbd nmbd", " ".join(f.fix_command for f in report.findings))

    def test_running_without_opening_a_port_is_fine(self):
        state = State(firewall="off", waiting=["ssh"])
        active = next(o.output for o in sim.observations(state) if o.name == "active_services")
        report = scan(state, active_services=active + "\nssh.service loaded active running OpenBSD")
        self.assert_found(report, firewall_off="medium")


class Updates(Base):
    def test_no_updates_in_an_old_list_is_not_good_news(self):
        report = scan(State(list_age=40, automatic="off"))
        self.assert_found(report, update_list_old="medium", auto_updates_off="medium")
        report = scan(State(list_age=9))
        self.assert_found(report, auto_updates_stuck="low")
        self.assertEqual(report.overall, "incomplete")

    def test_automatic_updates_that_have_stopped(self):
        # Seen by Claude and missed by the first version of these rules: the
        # settings say on, the list is weeks old, and updates are waiting.
        report = scan(State(list_age=20, updates=[("openssl", "security")]))
        self.assert_found(report, auto_updates_stuck="medium", security_updates="high")
        self.assertEqual(state_of(report, "auto-updates"), "problem")
        report = scan(State(list_age=6.9, updates=[("openssl", "security")]))
        self.assert_found(report, security_updates="medium")

    def test_a_browser_update_counts_as_security(self):
        report = scan(State(updates=[("google-chrome-stable", "browser")]))
        self.assert_found(report, security_updates="medium")

    def test_automatic_updates_lower_the_alarm(self):
        waiting = [("openssl", "security")]
        self.assertEqual(found(scan(State(updates=waiting)))["security-updates"], "medium")
        self.assertEqual(found(scan(State(updates=waiting, automatic="off")))["security-updates"], "high")

    def test_the_master_switch_and_the_timers_both_count(self):
        for how in ("master", "timers", "off"):
            self.assert_found(scan(State(automatic=how)), auto_updates_off="medium")


class Support(Base):
    def test_ended(self):
        report = scan(State(release="focal"))
        self.assert_found(report, support_ended="high")

    def test_a_release_newer_than_the_table_is_unknown_not_fine(self):
        report = scan(State(), os_release='PRETTY_NAME="Ubuntu 28.04"\nVERSION_CODENAME=zesty2028')
        self.assertEqual(state_of(report, "support"), "unknown")
        self.assertEqual(report.overall, "incomplete")

    def test_mint_is_judged_by_the_ubuntu_it_is_built_on(self):
        report = scan(State(), os_release='PRETTY_NAME="Linux Mint 22"\nVERSION_CODENAME=wilma\n'
                                          'UBUNTU_CODENAME=noble')
        self.assertEqual(state_of(report, "support"), "ok")


class Promises(Base):
    def test_same_scan_same_report(self):
        obs = sim.observations(State(firewall="off", updates=[("vim", "normal")]))
        self.assertEqual(engine.analyse(obs).as_dict(), engine.analyse(obs).as_dict())

    def test_five_hundred_invented_machines(self):
        import random
        rng = random.Random(20261223)
        for n in range(500):
            state = sim.draw(rng)
            report = engine.analyse(sim.observations(state))
            self.assertEqual(found(report), sim.truth(state), f"machine {n}: {state}")
            self.assertEqual(report.audit["problems"], [], f"machine {n}: {state}")


if __name__ == "__main__":
    unittest.main()
