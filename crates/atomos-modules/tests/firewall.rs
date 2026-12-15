// SPDX-License-Identifier: Apache-2.0

//! Closed, on every machine, whatever the configuration says.
//!
//! The firewall is the clearest case of §12's shape: the default is not
//! "sensible", it is *nothing gets in*, and everything else is a single named
//! opening. A test that only checked the openings would be checking the half
//! that cannot go wrong quietly.

mod common;

use atomos_config::schema::Config;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_journal::said;
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_modulekit::sources::Sources;

use common::build;
use common::files::rules;
use common::sandboxes::Recording;

/// A case of a machine in a project: the project file's blocks and `gw`'s
/// file, read as [`common::on`] reads them.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Case {
    project: String,
    machine: String,
}

impl Case {
    fn new(project: &str, machine: &str) -> Self {
        Self {
            project: project.to_owned(),
            machine: machine.to_owned(),
        }
    }

    /// The case, `from` in the project's blocks written `to`.
    fn project_with(mut self, from: &str, to: &str) -> Self {
        assert!(
            self.project.contains(from),
            "{from:?} in:\n{}",
            self.project
        );
        self.project = self.project.replace(from, to);
        self
    }

    /// The case, `from` in the machine's file written `to`.
    fn machine_with(mut self, from: &str, to: &str) -> Self {
        assert!(
            self.machine.contains(from),
            "{from:?} in:\n{}",
            self.machine
        );
        self.machine = self.machine.replace(from, to);
        self
    }

    /// The machine, assembled.
    fn config(&self) -> Config {
        common::on(&self.project, &self.machine)
    }

    /// The machine, built with `sandbox`.
    fn build(&self, sandbox: &dyn atomos_modulekit::sandbox::Sandbox) -> Rootfs {
        common::build_on(&self.project, &self.machine, sandbox)
    }

    /// The ruleset the machine's build writes.
    fn rules(&self) -> String {
        rules(&self.build(&Recording::default()))
    }
}

/// A router of `private`, `192.168.10.0/24` on VLAN `vlan` -- handing out
/// addresses where `pool` -- and out by the public network `out`, its file
/// ending in `rest`.
fn serving(vlan: u16, pool: bool, out: &str, rest: &str) -> Case {
    let pool = if pool {
        "    dhcp: 192.168.10.100-192.168.10.200\n"
    } else {
        ""
    };
    Case {
        project: format!(
            "domain: home.arpa\nnetworks:\n  - name: private\n    range: 192.168.10.0/24\n    \
             vlan: {vlan}\n{pool}  - name: {out}\n    internet: exposed\n"
        ),
        machine: format!(
            "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    role: provider\n  \
             - network: {out}\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n{rest}"
        ),
    }
}

// --- always ------------------------------------------------------------

#[test]
fn a_configuration_that_never_mentions_a_firewall_still_gets_one() {
    // There is no field, no switch and no way to ask for none.
    let sandbox = Recording::default();
    let image = build("", &sandbox);
    assert!(image.exists("/etc/nftables.conf"));
}

#[test]
fn nothing_comes_in_that_was_not_asked_for() {
    let sandbox = Recording::default();
    let baseline = rules(&build("", &sandbox));

    assert!(
        baseline.contains("hook input priority filter; policy drop"),
        "{baseline}"
    );
    assert!(
        baseline.contains("hook forward priority filter; policy drop"),
        "between networks, nothing: {baseline}"
    );
    assert!(
        baseline.contains("hook output priority filter; policy accept"),
        "what this machine says is its own business: {baseline}"
    );
}

#[test]
fn a_reply_to_something_this_machine_asked_for_comes_back() {
    // nftables has to be told this. A system that does it invisibly is one
    // where nobody knows it is happening.
    let sandbox = Recording::default();
    let baseline = rules(&build("", &sandbox));

    assert_eq!(
        baseline
            .matches("ct state established,related accept")
            .count(),
        2,
        "in both chains that drop by default:\n{baseline}"
    );
    assert!(baseline.contains("ct state invalid drop"), "{baseline}");
    assert!(baseline.contains("iif lo accept"), "{baseline}");
}

#[test]
fn the_loopback_s_addresses_come_from_the_loopback_alone() {
    // CIS's anti-spoofing rule: the kernel drops such a packet only while
    // nothing has set route_localnet, and a container runtime does.
    let sandbox = Recording::default();
    let baseline = rules(&build("", &sandbox));
    // Before the connection tracker, in the early chain, and so for what
    // crosses the machine as much as for what reaches it.
    let early = baseline
        .find("hook prerouting priority raw;")
        .expect("the early chain");
    let local = early
        + baseline[early..]
            .find("iif lo accept")
            .expect("the loopback accepted");
    let spoofed = baseline
        .find("ip saddr { 127.0.0.0/8, 224.0.0.0/3 } counter drop")
        .unwrap_or_else(|| panic!("no rule for the loopback's addresses:\n{baseline}"));
    assert!(
        local < spoofed,
        "after the loopback's own, which it would otherwise drop:\n{baseline}"
    );
}

#[test]
fn the_network_does_not_come_up_without_the_firewall() {
    // A ruleset that fails to load leaves the machine on no network, rather
    // than on every network with nothing in front of it.
    let sandbox = Recording::default();
    let image = common::build_on(
        "networks:\n  - name: lan\n    internet: none\n",
        "networks:\n  - network: lan\n",
        &sandbox,
    );
    let drop_in = image.read(DROP_IN).expect("NetworkManager is told");
    let drop_in = String::from_utf8_lossy(drop_in);
    for line in [
        "[Unit]\n",
        "Requires=nftables.service\n",
        "After=nftables.service\n",
    ] {
        assert!(drop_in.contains(line), "{line:?} in:\n{drop_in}");
    }
    // A machine with no network has no NetworkManager to tell.
    let alone = build("", &Recording::default());
    assert!(
        !alone.exists(DROP_IN),
        "nothing for a unit that is not there"
    );
}

/// Where NetworkManager is told to wait for the firewall.
const DROP_IN: &str = "/etc/systemd/system/NetworkManager.service.d/20-atomos-firewall.conf";

#[test]
fn no_rule_names_an_address() {
    // A rule that named a public address would be stale the moment the address
    // moved, and there would be a window in which it was wrong.
    let sandbox = Recording::default();
    let baseline = rules(&serving(10, false, "wan", "").build(&sandbox));
    // Its own address on the network it serves only: the bogons' set names
    // the whole private block, which no machine is handed.
    assert!(!baseline.contains("192.168.10"), "{baseline}");
}

#[test]
fn icmp_from_outside_is_an_absence_rather_than_a_rule() {
    let sandbox = Recording::default();
    let baseline = rules(&build("", &sandbox));
    assert!(
        !baseline.contains("icmp type"),
        "there is no accept for it, which is how it is refused:\n{baseline}"
    );
}

// --- what it needs -----------------------------------------------------

#[test]
fn it_installs_what_it_needs_rather_than_waiting_to_be_given_it() {
    // `nftables` is in nobody's packages list, and the firewall does not work
    // without it. A configuration that never mentions a firewall still gets
    // one, which is what "always on" means.
    let sandbox = Recording::default();
    build("", &sandbox);

    let asked = sandbox.installed();
    assert!(asked.contains(&"nftables".to_owned()), "{asked:?}");
}

#[test]
fn what_reads_the_rules_at_boot_is_enabled() {
    // The unit is the package's and nothing here writes it; whether it starts
    // is this project's business, and an image is built rather than installed
    // so nothing else would decide it.
    let sandbox = Recording::default();
    let image = build("", &sandbox);

    assert_eq!(
        image
            .entry("/etc/systemd/system/multi-user.target.wants/nftables.service")
            .expect("enabled")
            .content,
        Content::Symlink("/usr/lib/systemd/system/nftables.service".to_owned()),
        "into what the package installed, which is not in the same directory to be relative about"
    );
}

#[test]
fn the_step_is_there_whatever_the_configuration_says() {
    for source in ["", "packages:\n  - vim\n"] {
        let config = common::alone(source);
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        assert_eq!(plan::steps_of(&plan, "firewall").len(), 1, "{source}");
    }
}

#[test]
fn the_step_says_what_the_ruleset_lets_in() {
    // In the build's log: nothing at all, or what is open and what crosses.
    let said = |config: &Config| {
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(config, &registry, &Auxiliary::new()).expect("a plan");
        plan::steps_of(&plan, "firewall")[0].step.summary.clone()
    };
    assert_eq!(
        said(&common::alone("")),
        "Configure firewall (nftables): deny everything"
    );
    let routed = common::on(
        "domain: home.arpa\nnetworks:\n  - name: wan\n    internet: exposed\n  - name: lan\n    \
         range: 192.168.10.0/24\n    vlan: 10\n",
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: wan\n  - network: lan\n    role: \
         provider\nfirewall:\n  routes:\n    - from: lan\n      to: wan\ndns:\n  upstream: [9.9.9.9, \
         149.112.112.112]\n",
    );
    // The network it serves has its resolver, its clock and the clock's NTS
    // keys open, and the one route crosses.
    assert_eq!(
        said(&routed),
        "Configure firewall (nftables): deny by default, 4 openings, 1 forwarding route"
    );
}

// --- what is refused ---------------------------------------------------

/// A sandbox that installs nothing and refuses only the firewall's package:
/// every other step before it goes by, and the firewall's is asked alone.
struct RefusingTheFirewall;

impl atomos_modulekit::sandbox::Sandbox for RefusingTheFirewall {
    fn packages(&self) -> Option<&dyn atomos_modulekit::packages::Packages> {
        Some(&common::sandboxes::Chooses)
    }

    fn run(
        &self,
        _: &mut atomos_modulekit::rootfs::Rootfs,
        commands: &[Vec<String>],
        _: &std::collections::BTreeMap<String, String>,
    ) -> Result<(), atomos_modulekit::sandbox::Refusal> {
        if commands
            .iter()
            .flatten()
            .any(|word| word.ends_with("/nftables_1_amd64.deb"))
        {
            return Err(atomos_modulekit::sandbox::Refusal(
                "nftables could not be installed".to_owned(),
            ));
        }
        Ok(())
    }
}

#[test]
fn a_build_that_cannot_install_the_firewall_fails_rather_than_shipping_without_one() {
    let config = common::alone("");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");

    let mut image = common::image();
    let Err(error) = run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &RefusingTheFirewall,
        &Cache::none(),
    ) else {
        panic!("an image whose firewall could not be installed is not an image");
    };
    assert!(said(&error).contains("nftables"), "{}", said(&error));
    assert!(
        !image.exists("/etc/nftables.conf"),
        "and it did not write rules nothing will read"
    );
}

#[test]
fn a_tree_that_refuses_the_rules_says_which_file() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Module as _;

    // A directory where the rules go: a module that turned one into a file
    // would have misunderstood what is there, so it is refused -- and the
    // firewall says which file rather than that something went wrong.
    let mut image = common::image();
    image
        .write("/etc/nftables.conf/something", b"in the way", 0o644)
        .expect("a directory in the way");
    let sandbox = Recording::default();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &atomos_modulekit::written::Written::default(),
    };

    let Err(error) = atomos_modules::firewall::Firewall.run(&closing(), &mut build) else {
        panic!("nothing can be written through a link");
    };
    assert!(
        error.to_string().contains("nftables.conf"),
        "{}",
        said(&error)
    );
}

/// The step a machine that opens nothing gets: every slot, each one empty.
///
/// Each one *present* and empty, which is the distinction the module now insists
/// on — an absent slot is a planner that changed, and an empty one is a machine
/// with nothing open.
fn closing() -> atomos_modulekit::step::Step {
    atomos_modulekit::step::Step::new(
        "firewall",
        "close everything",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .with("openings", "")
    .with("named_limits", "")
    .with("guards", "")
    .with("sets", "")
    .with("ceiling_sets", "")
    .with("limits", "")
    .with("ceilings", "")
    .with("forwarding", "")
    .with("translation", "")
    .with("arrival", "")
    .with("early", "")
    .with("early_output", "")
    .with("ways_out", "")
    .with("fragments", "")
    .with("screened", "")
    .with("objects", "")
    .with("reputation", "")
    .with("floor", "")
    .with("blocked", "")
    .with("connections", "fixed")
    .with("tracking", "")
    .with("handshakes", "")
}

#[test]
fn a_step_missing_a_slot_the_ruleset_needs_is_refused_by_name() {
    // The reason the baseline is a template rather than a `replace` chain
    // (decision 0014): a slot nothing fills used to leave the word `{sets}` in
    // the ruleset, and nftables would have read it as a rule. Now it stops the
    // build, and says which slot.
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Module as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let sandbox = Recording::default();
    let Err(error) = atomos_modules::firewall::Firewall.run(
        &Step::new(
            "firewall",
            "close everything",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("openings", ""),
        &mut Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &sandbox,
            written: &atomos_modulekit::written::Written::default(),
        },
    ) else {
        panic!("a step that fills one slot of eight");
    };
    assert!(
        error.to_string().contains("named_limits"),
        "{}",
        said(&error)
    );
}

#[test]
fn a_step_that_does_not_say_what_brings_the_networks_up_is_refused() {
    // Every slot filled, and nothing said about the network: not even that
    // there is none, which is what the planner says for a machine without one.
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Module as _;

    let mut image = common::image();
    let sandbox = Recording::default();
    let Err(error) = atomos_modules::firewall::Firewall.run(
        &closing(),
        &mut Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &sandbox,
            written: &atomos_modulekit::written::Written::default(),
        },
    ) else {
        panic!("a step that does not say what brings the networks up");
    };
    assert!(
        error.to_string().contains("brings the networks up"),
        "{}",
        said(&error)
    );
}

// --- what crosses ------------------------------------------------------

/// A machine that routes, with everything a route can say on it: a group, a
/// client bound to its hardware, ports, and a limit at each of the three
/// levels.
fn router() -> Case {
    Case::new(
        concat!(
            "domain: home.arpa\n",
            "networks:\n",
            "  - name: private\n",
            "    range: 192.168.10.0/24\n",
            "    vlan: 20\n",
            "    dhcp: 192.168.10.100-192.168.10.200\n",
            "  - name: external\n",
            "    internet: exposed\n",
        ),
        concat!(
            "vault:\n",
            "  unlock: passphrase\n",
            "networks:\n",
            "  - network: private\n",
            "    role: provider\n",
            "  - network: external\n",
            "dns:\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
            "firewall:\n",
            "  client_groups:\n",
            "    - name: printers\n",
            "      network: private\n",
            "      rate: 100/min\n",
            "      clients:\n",
            "        - address: 192.168.10.50\n",
            "        - address: 192.168.10.51\n",
            "          mac: \"aa:bb:cc:dd:ee:ff\"\n",
            "          rate: 10/s\n",
            "  routes:\n",
            "    - from: private\n",
            "      to: external\n",
            "      client_groups: [printers]\n",
            "      ports: [tcp/443, udp/123]\n",
            "      rate: 1000/s\n",
        ),
    )
}

/// The router, its private network joined by a `WireGuard` access (Q-132):
/// a branch office's router beside the wire, at an address of the network's.
fn joined_router() -> Case {
    router().project_with(
        "    dhcp: 192.168.10.100-192.168.10.200\n",
        "    dhcp: 192.168.10.100-192.168.10.200\n    wireguard:\n      peers:\n        - name: \
         branch-office\n          address: 192.168.10.20\n          key: \
         AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
    )
}

#[test]
fn the_peers_beside_a_wire_reach_what_its_clients_reach() {
    let baseline = joined_router().rules();
    for rule in [
        // A packet for the machine is for the network's address, whether it
        // came over the wire or the tunnel: the kernel keeps that address
        // local to one of the two alone, so the two are asked together.
        "iifname != { \"private\", \"private-wg\" } fib daddr . iif type != { local, \
         broadcast, multicast } drop",
        "iifname { \"private\", \"private-wg\" } fib daddr type local ip daddr != \
         192.168.10.1 drop",
        // What the machine serves the network, counted in the network's
        // own sets: a peer is one more client of it.
        "iifname \"private-wg\" udp dport 53 update @served.dns.private { ip saddr limit rate over \
         200/second burst 100 packets } drop",
        "iifname \"private-wg\" udp dport 53 ",
        "iifname \"private-wg\" udp dport 123 ",
        // The network's routes, narrowed to its groups by address, and
        // counted in the same named limits as the wire's.
        "iifname \"private-wg\" oifname \"external\" ip saddr @group.printers tcp dport { 443 } \
         accept",
        "iifname \"private-wg\" oifname \"external\" ip saddr @group.printers tcp dport { 443 } \
         limit name \"route.private.external.for.printers.egress\" drop",
        "iifname \"external\" oifname \"private-wg\" ct direction reply ct original ip saddr \
         @group.printers meta l4proto tcp ct original proto-dst { 443 } limit name \
         \"group.printers.ingress\" drop",
        // And the network's clients reach each other, as its setting says
        // by default (Q-199): the wire's hosts and the peers, both ways, and
        // the peers among themselves.
        "iifname \"private\" oifname \"private\" accept",
        "iifname \"private-wg\" oifname \"private-wg\" accept",
        "iifname \"private-wg\" oifname \"private\" accept",
        "iifname \"private\" oifname \"private-wg\" accept",
    ] {
        assert!(baseline.contains(rule), "{rule} is missing:\n{baseline}");
    }
    // Nothing hands a peer an address, and a client bound to its hardware is
    // on the wire alone: no rule about either is written for the tunnel.
    for line in baseline.lines().filter(|line| line.contains("private-wg")) {
        assert!(!line.contains("dport 67"), "{line}");
        assert!(!line.contains("ether saddr"), "{line}");
        assert!(!line.contains("192.168.10.51"), "{line}");
    }
    // And nothing crosses from the public network into the tunnel that the
    // configuration did not say.
    assert!(!baseline.contains("iifname \"external\" oifname \"private-wg\" ip"));
}

#[test]
fn an_isolated_network_s_clients_reach_nothing_of_each_other_here() {
    // Q-199: isolated, nothing passes this machine from one client of the
    // network to another -- not between the peers, not between a peer and
    // the wire's hosts, not back out of the wire it came in on.
    let isolated =
        joined_router().project_with("    vlan: 20\n", "    vlan: 20\n    isolation: clients\n");
    assert_ne!(isolated, joined_router(), "the setting is written");
    let baseline = isolated.rules();
    for (from, to) in [
        ("private", "private"),
        ("private-wg", "private-wg"),
        ("private-wg", "private"),
        ("private", "private-wg"),
    ] {
        let rule = format!("iifname \"{from}\" oifname \"{to}\" accept");
        assert!(!baseline.contains(&rule), "{rule} is there:\n{baseline}");
    }
    // What the network may reach elsewhere it still reaches.
    assert!(baseline.contains("iifname \"private-wg\" oifname \"external\""));
}

#[test]
fn nothing_crosses_between_networks_that_no_route_named() {
    // Two networks, no routes: the forward chain has a policy and nothing
    // else. This is the half that goes wrong quietly, so it is asserted on
    // its own rather than as the absence of something in a larger test.
    let baseline = serving(30, false, "external", "").rules();

    // What is forwarded at all is the private network's clients to each
    // other, which is the network's own and crosses to no other (Q-199).
    let forwarded: Vec<&str> = baseline
        .lines()
        .map(str::trim)
        .filter(|line| line.contains("oifname"))
        .collect();
    assert_eq!(
        forwarded,
        ["iifname \"private\" oifname \"private\" accept"],
        "{baseline}"
    );
    assert!(
        !baseline.contains("masquerade"),
        "and nothing is translated for a route nobody asked for:\n{baseline}"
    );
}

/// The router, its route narrowed to eight groups whose names are long: a
/// named limit whose name, joined, would be longer than nftables takes.
fn many_groups() -> Case {
    let mut groups = String::new();
    let mut names = Vec::new();
    for i in 0..8 {
        let name = format!("a-group-with-a-long-name-{i:03}");
        let _ = std::fmt::Write::write_fmt(
            &mut groups,
            format_args!(
                "    - name: {name}\n      network: private\n      clients:\n        - address: \
                 192.168.10.{}\n",
                60 + i
            ),
        );
        names.push(name);
    }
    router()
        .machine_with("  routes:\n", &format!("{groups}  routes:\n"))
        .machine_with(
            "client_groups: [printers]",
            &format!("client_groups: [printers, {}]", names.join(", ")),
        )
}

#[test]
fn a_limit_s_name_fits_what_nftables_takes() {
    // Longer than 255 characters, nftables refuses the whole ruleset, and the
    // machine boots with none.
    let baseline = many_groups().rules();
    let names: Vec<&str> = baseline
        .split("limit name \"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .collect();
    assert!(!names.is_empty(), "{baseline}");
    for name in &names {
        assert!(name.len() <= 255, "{} characters: {name}", name.len());
    }
    assert!(
        names
            .iter()
            .any(|name| name.starts_with("route.private.external.for.")),
        "{names:?}"
    );
}

/// The router, its way out a PPPoE session.
fn dialling_router() -> Case {
    router().machine_with(
        "  - network: external\n",
        "  - network: external\n    pppoe:\n      username: isp\n      password: vault:isp\n",
    )
}

#[test]
fn what_is_forwarded_out_over_a_session_is_told_what_fits_its_line() {
    // Q-112: the provider's line carries eight bytes of the session's own,
    // so a forwarded connection's first segment says so -- on the session's
    // device, which is the network's name, and nowhere else.
    let baseline = dialling_router().rules();
    assert!(
        baseline.contains("oifname \"external\" tcp flags syn tcp option maxseg size set rt mtu"),
        "{baseline}"
    );
    assert!(!baseline.contains("external_port"), "{baseline}");
    assert!(!router().rules().contains("maxseg"));
}

#[test]
fn a_route_permits_one_direction_between_two_named_networks() {
    let baseline = router().rules();

    assert!(
        baseline.contains("iifname \"private\" oifname \"external\""),
        "{baseline}"
    );
    // The way back is counted where a rate asks for it, and never let through
    // on its own: a reply comes back by the state check, and nothing else.
    assert!(
        baseline
            .lines()
            .filter(|line| line.contains("iifname \"external\" oifname \"private\""))
            .all(|line| line.contains("ct direction reply") && line.contains(" drop")),
        "and not the way back, which nobody asked for:\n{baseline}"
    );
    assert!(
        baseline.contains("# private to external, and only what this says."),
        "{baseline}"
    );
}

#[test]
fn a_group_is_a_named_set_rather_than_a_list_repeated_in_every_rule() {
    // What somebody reading the running ruleset sees is the group's name, not
    // a list of addresses they have to recognise.
    let baseline = router().rules();

    assert!(baseline.contains("set group.printers {"), "{baseline}");
    assert!(baseline.contains("type ipv4_addr"), "{baseline}");
    assert!(
        baseline.contains("elements = { 192.168.10.50 }"),
        "{baseline}"
    );
    assert!(baseline.contains("ip saddr @group.printers"), "{baseline}");
}

#[test]
fn a_client_bound_to_its_hardware_has_to_come_from_it() {
    // One set of addresses would permit a bound client whatever hardware it
    // came from, which is the thing the field exists to refuse. So the bound
    // clients are a set of their own, and the rule matches on both halves.
    let baseline = router().rules();

    assert!(
        baseline.contains("set group.printers.bound {"),
        "{baseline}"
    );
    assert!(
        baseline.contains("type ether_addr . ipv4_addr"),
        "{baseline}"
    );
    assert!(
        baseline.contains("elements = { aa:bb:cc:dd:ee:ff . 192.168.10.51 }"),
        "{baseline}"
    );
    assert!(
        baseline.contains("ether saddr . ip saddr @group.printers.bound"),
        "{baseline}"
    );
    assert!(
        !baseline.contains("elements = { 192.168.10.50, 192.168.10.51 }"),
        "and it is not also in the set that ignores hardware:\n{baseline}"
    );
    assert!(
        baseline.contains("# ...and the ones in printers that also have to come from"),
        "and the second set says whose it is:\n{baseline}"
    );
}

#[test]
fn a_group_nobody_bound_to_hardware_is_one_set() {
    // The other two shapes of the same group: all bound, and none. The
    // comment above the set has to read as a sentence in each of them, since
    // it is what somebody finds when they go looking on a running machine.
    let sandbox = Recording::default();
    let loose = rules(&Case::build(
        &router().machine_with("          mac: \"aa:bb:cc:dd:ee:ff\"\n", ""),
        &sandbox,
    ));
    assert!(!loose.contains(".bound"), "{loose}");
    assert!(
        loose.contains("elements = { 192.168.10.50, 192.168.10.51 }"),
        "{loose}"
    );
    assert!(
        loose.contains("# The printers group: clients on private, which a route may narrow"),
        "{loose}"
    );

    let sandbox = Recording::default();
    let bound = rules(&Case::build(
        &router().machine_with("        - address: 192.168.10.50\n", ""),
        &sandbox,
    ));
    assert!(
        !bound.contains("set group.printers {"),
        "a set nothing would be in is not declared:\n{bound}"
    );
    assert!(
        bound.contains("# The printers group: clients on private, each of which has to come from"),
        "{bound}"
    );
}

#[test]
fn a_route_that_names_ports_carries_those_and_nothing_else() {
    let baseline = router().rules();

    assert!(baseline.contains("tcp dport { 443 } accept"), "{baseline}");
    assert!(baseline.contains("udp dport { 123 } accept"), "{baseline}");
    assert!(
        !baseline.contains("meta l4proto { tcp, udp }"),
        "a route that named ports does not also permit everything:\n{baseline}"
    );
}

/// A router of one network it serves, out to a public one.
fn served_and_out() -> Case {
    serving(
        40,
        false,
        "external",
        "firewall:\n  routes:\n    - from: private\n      to: external\n",
    )
}

#[test]
fn a_route_that_names_no_port_carries_tcp_and_udp_and_an_echo_and_nothing_else() {
    // "Everything else is forbidden in principle" written down rather than
    // assumed: of ICMP an echo crosses, which asks whether the other side is
    // there (Q-255), and nothing else; there is no field for it.
    let baseline = served_and_out().rules();

    for carried in ["meta l4proto { tcp, udp }", "icmp type echo-request"] {
        assert!(
            baseline.contains(&format!(
                "iifname \"private\" oifname \"external\" {carried} accept"
            )),
            "{carried}:\n{baseline}"
        );
    }
    let forward = baseline
        .split("chain forward")
        .nth(1)
        .expect("a forward chain");
    assert!(
        forward
            .lines()
            .filter(|line| line.contains("icmp"))
            .all(|line| line.contains("icmp type echo-request ") && line.ends_with("accept")),
        "{forward}"
    );
}

#[test]
fn the_machine_answers_an_echo_on_what_it_serves_counted_per_client_and_never_publicly() {
    // Q-255: a client asks whether the machine that gave it its address is
    // there, and is answered; nobody on the internet is.
    let baseline = served_and_out().rules();
    let input = baseline
        .split("chain input")
        .nth(1)
        .and_then(|input| input.split("chain forward").next())
        .expect("an input chain");

    assert!(
        input.contains("iifname \"private\" icmp type echo-request update @echo.private.seen { ip saddr } accept"),
        "{input}"
    );
    assert!(
        input.contains(
            "iifname \"private\" icmp type echo-request update @echo.private { ip saddr limit rate \
             over 10/second burst 20 packets } drop"
        ),
        "{input}"
    );
    assert!(!input.contains("\"external\" icmp"), "{input}");
    // Counted above the state check, as every other ceiling: what ping sends
    // next is the same conversation to conntrack.
    let (above, _) = input
        .split_once("ct state established,related accept")
        .expect("the state check");
    assert!(above.contains("update @echo.private"), "{above}");
    assert!(baseline.contains("set echo.private {"), "{baseline}");
}

// --- how much crosses --------------------------------------------------

#[test]
fn the_three_levels_of_limit_are_three_rules_that_each_count_on_their_own() {
    let baseline = router().rules();

    for rule in [
        // One client: what it sends on the routes narrowed to its group, and
        // the replies to what it began there -- each way its own bucket.
        "limit client.printers.192.168.10.51.egress {\n\t\trate over 10/second\n\t}",
        "iifname \"private\" oifname \"external\" ip saddr 192.168.10.51 udp dport { 123 } \
         limit name \"client.printers.192.168.10.51.egress\" drop",
        "iifname \"external\" oifname \"private\" ct direction reply ct original ip saddr \
         192.168.10.51 meta l4proto tcp ct original proto-dst { 443 } \
         limit name \"client.printers.192.168.10.51.ingress\" drop",
        // The group together, through its sets one way and by who began the
        // conversation the other.
        "limit group.printers.ingress {\n\t\trate over 100/minute\n\t}",
        "iifname \"private\" oifname \"external\" ip saddr @group.printers tcp dport { 443 } \
         limit name \"group.printers.egress\" drop",
        "iifname \"external\" oifname \"private\" ct direction reply ct original ip saddr \
         @group.printers meta l4proto udp ct original proto-dst { 123 } \
         limit name \"group.printers.ingress\" drop",
        // The route's own, as a limit the entry's rules share (Q-095): the
        // group's loose and bound sets, TCP and UDP, through one ceiling.
        "limit route.private.external.for.printers.egress {\n\t\trate over 1000/second\n\t}",
        "iifname \"private\" oifname \"external\" ether saddr . ip saddr @group.printers.bound \
         udp dport { 123 } limit name \"route.private.external.for.printers.egress\" drop",
        "iifname \"external\" oifname \"private\" ct direction reply ct original ip saddr \
         192.168.10.51 meta l4proto udp ct original proto-dst { 123 } \
         limit name \"route.private.external.for.printers.ingress\" drop",
    ] {
        assert!(baseline.contains(rule), "{rule} is missing:\n{baseline}");
    }
}

#[test]
fn the_split_form_holds_each_way_apart_and_a_way_left_out_not_at_all() {
    // Q-124: ten megabytes a second down and one up, and a route held only on
    // the way back has nothing counted on the way out.
    let sandbox = Recording::default();
    let apart = rules(&Case::build(
        &router().machine_with("rate: 1000/s", "download: 10MiB/s\n      upload: 1MiB/s"),
        &sandbox,
    ));
    for limit in [
        "limit route.private.external.for.printers.ingress {\n\t\trate over 10 mbytes/second\n\t}",
        "limit route.private.external.for.printers.egress {\n\t\trate over 1 mbytes/second\n\t}",
    ] {
        assert!(apart.contains(limit), "{limit} is missing:\n{apart}");
    }
    let back_only = rules(&Case::build(
        &router().machine_with("rate: 1000/s", "download: 10MiB/s"),
        &sandbox,
    ));
    assert!(back_only.contains("route.private.external.for.printers.ingress"));
    assert!(
        !back_only.contains("route.private.external.for.printers.egress"),
        "{back_only}"
    );
}

#[test]
fn an_open_route_counts_its_whole_network_each_way() {
    // No group: what the network sends to the other, and every reply to a
    // conversation it began there.
    let open = serving(
        50,
        false,
        "external",
        "firewall:\n  routes:\n    - from: private\n      to: external\n      rate: 1MiB/s\n",
    )
    .rules();
    for rule in [
        "iifname \"private\" oifname \"external\" meta l4proto { tcp, udp } \
         limit name \"route.private.external.egress\" drop",
        "iifname \"external\" oifname \"private\" ct direction reply meta l4proto { tcp, udp } \
         limit name \"route.private.external.ingress\" drop",
    ] {
        assert!(open.contains(rule), "{rule} is missing:\n{open}");
    }
}

#[test]
fn the_replies_to_clients_bound_to_hardware_are_told_by_their_addresses() {
    // A reply comes from the other side, so it carries none of the client's
    // hardware: the bound clients are matched by address, in the order
    // nftables lists them -- by number, so .9 before .10.
    let sandbox = Recording::default();
    let bound = rules(&Case::build(
        &router().machine_with(
            "        - address: 192.168.10.50\n",
            "        - address: 192.168.10.10\n          mac: \"aa:bb:cc:dd:ee:01\"\n        \
             - address: 192.168.10.9\n          mac: \"aa:bb:cc:dd:ee:02\"\n",
        ),
        &sandbox,
    ));
    assert!(
        bound.contains(
            "ct direction reply ct original ip saddr { 192.168.10.9, 192.168.10.10, \
             192.168.10.51 } meta l4proto tcp ct original proto-dst { 443 } \
             limit name \"group.printers.ingress\" drop"
        ),
        "{bound}"
    );
}

#[test]
fn a_group_narrowed_in_two_routes_is_one_bucket_each_way() {
    // Q-124: the group's rate is the group's, whichever route its traffic
    // takes -- declared once, and every rule of both routes counts through
    // it. Without it, each route was a bucket of its own.
    let sandbox = Recording::default();
    let two = rules(&Case::build(
        &with_admins(router().machine_with(
            "      rate: 1000/s\n",
            "      rate: 1000/s\n    - from: private\n      to: external\n      \
             client_groups: [printers, admins]\n      ports: [tcp/22]\n",
        )),
        &sandbox,
    ));
    assert_eq!(
        two.matches("limit group.printers.egress {").count(),
        1,
        "{two}"
    );
    assert_eq!(
        two.matches("limit group.printers.ingress {").count(),
        1,
        "{two}"
    );
    // On the pair, what both routes carry together: no packet goes through
    // the group's bucket twice.
    assert!(
        two.contains(
            "iifname \"private\" oifname \"external\" ip saddr @group.printers \
             tcp dport { 443, 22 } limit name \"group.printers.egress\" drop"
        ),
        "{two}"
    );
    // And it counts what those routes carry, not everything the clients
    // send: a port none of them names is not the group's to count.
    assert!(
        !two.lines()
            .any(|line| line.contains("\"group.printers.egress\"")
                && line.contains("meta l4proto { tcp, udp }")),
        "{two}"
    );
}

#[test]
fn a_group_narrowed_on_two_pairs_is_counted_on_each_by_what_each_carries() {
    // From the same network to two others: each pair counted by what its own
    // routes carry, not one pair's ports on the other's wire.
    let sandbox = Recording::default();
    let two = rules(&Case::build(
        &router()
            .project_with(
                "  - name: external\n",
                "  - name: lab\n    range: 192.168.11.0/24\n    vlan: 21\n  - name: external\n",
            )
            .machine_with(
                "  - network: external\n",
                "  - network: lab\n    role: provider\n  - network: external\n",
            )
            .machine_with(
                "      rate: 1000/s\n",
                "      rate: 1000/s\n    - from: private\n      to: lab\n      \
                 client_groups: [printers]\n      ports: [tcp/8080]\n",
            ),
        &sandbox,
    ));
    for line in [
        "iifname \"private\" oifname \"external\" ip saddr @group.printers tcp dport { 443 } \
         limit name \"group.printers.egress\" drop",
        "iifname \"private\" oifname \"lab\" ip saddr @group.printers tcp dport { 8080 } \
         limit name \"group.printers.egress\" drop",
    ] {
        assert!(two.contains(line), "{line}\n{two}");
    }
    for line in [
        "oifname \"external\" ip saddr @group.printers tcp dport { 8080 }",
        "oifname \"external\" ip saddr @group.printers tcp dport { 443, 8080 }",
        "oifname \"lab\" ip saddr @group.printers tcp dport { 443",
    ] {
        assert!(!two.contains(line), "{line}\n{two}");
    }
}

#[test]
fn a_route_that_carries_everything_makes_the_group_count_everything_once() {
    // Two routes narrowed to the group on one pair, one of them open on every
    // port: together they carry every TCP and UDP port and an echo (Q-255),
    // which is one rule per set and kind rather than one per route.
    let sandbox = Recording::default();
    let open = rules(&Case::build(
        &with_admins(router().machine_with(
            "      rate: 1000/s\n",
            "      rate: 1000/s\n    - from: private\n      to: external\n      \
             client_groups: [printers, admins]\n",
        )),
        &sandbox,
    ));
    let counted: Vec<&str> = open
        .lines()
        .filter(|line| line.contains("limit name \"group.printers.egress\""))
        .collect();
    assert_eq!(
        counted.len(),
        4,
        "a loose set and a bound one, each for TCP and UDP and for an echo: {counted:#?}"
    );
    for carried in ["meta l4proto { tcp, udp }", "icmp type echo-request"] {
        assert_eq!(
            counted.iter().filter(|line| line.contains(carried)).count(),
            2,
            "{carried}: {counted:#?}"
        );
    }
}

#[test]
fn a_limit_counts_every_packet_rather_than_the_first_of_each_conversation() {
    // Below the state check almost every packet has already been accepted as
    // part of an established conversation, and a limit there would be a limit
    // on new conversations wearing the name of a limit on traffic.
    let baseline = router().rules();

    let forward = baseline
        .split_once("chain forward")
        .expect("there is one")
        .1;
    let limit = forward.find("limit name").expect("the limits are in it");
    let state = forward
        .find("ct state established,related accept")
        .expect("the state check is in it");
    assert!(limit < state, "{forward}");
}

#[test]
fn every_client_has_its_ceiling_and_a_group_that_says_its_own_has_that_instead() {
    // Q-156, Q-196: a sixteenth of the connection table at once, and 256 new
    // ones a second, for every client; a group's own, where it says, for its
    // clients alone -- by their addresses, the one bound to its hardware as
    // well -- and everyone's ceiling no more for them.
    let sandbox = Recording::default();
    let everyone = router().rules();
    assert!(
        everyone.contains(
            "ct state new add @atomos_concurrent { ip saddr ct count over 8192 } counter drop"
        ),
        "{everyone}"
    );
    // And whom the ruleset says the ceiling is for, to whoever reads it.
    assert!(everyone.contains("# Every client: "), "{everyone}");
    let image = Case::build(
        &router().machine_with(
            "      rate: 100/min\n",
            "      rate: 100/min\n      connections: { concurrent: 20000 }\n",
        ),
        &sandbox,
    );
    let raised = rules(&image);
    assert!(
        raised.contains("# Every client no group gives its own: "),
        "{raised}"
    );
    for line in [
        "ct state new ip saddr { 192.168.10.50, 192.168.10.51 } add @atomos_concurrent_printers { ip saddr ct count \
         over 20000 } counter drop",
        "ct state new ip saddr != { 192.168.10.50, 192.168.10.51 } add @atomos_concurrent { ip saddr ct count over \
         8192 } counter drop",
        // Only what it said: the rate of new ones stays everyone's.
        "ct state new add @atomos_new { ip saddr limit rate over 256/second burst 1024 packets } \
         counter drop",
    ] {
        assert!(raised.contains(line), "{line}\n{raised}");
    }
    // And the table it is a share of, sized by the image, with its module
    // loaded before the setting is applied.
    let text = |path: &str| String::from_utf8(image.read(path).expect("written").to_vec());
    // A router carries other machines' connections: the table is a share
    // of its memory, which atomos-init works out at every start, and the
    // image says no size of its own -- nor anything else to the tracker,
    // with no SYN proxy to answer.
    assert!(!image.exists("/etc/sysctl.d/80-atomos-connections.conf"));
    let share = text("/etc/atomos/connection-share").expect("text");
    assert!(share.ends_with("\n6\n"), "{share}");
    let loaded = text("/etc/modules-load.d/atomos-conntrack.conf").expect("text");
    assert!(loaded.ends_with("\nnf_conntrack\n"), "{loaded}");

    // Two groups that say their own, one client in both: held by each of
    // theirs, and left out of everyone's once.
    let two = rules(&Case::build(
        &router()
            .machine_with(
                "      rate: 100/min\n",
                "      rate: 100/min\n      connections: { concurrent: 20000 }\n",
            )
            .machine_with(
                "  routes:\n",
                "    - name: scanners\n      network: private\n      connections: { concurrent: \
                 100 }\n      clients:\n        - address: 192.168.10.52\n        - address: 192.168.10.51\n  \
                 routes:\n",
            )
            .machine_with("client_groups: [printers]", "client_groups: [printers, scanners]"),
        &sandbox,
    ));
    for line in [
        "ct state new ip saddr { 192.168.10.51, 192.168.10.52 } add @atomos_concurrent_scanners { ip saddr ct \
         count over 100 } counter drop",
        "ct state new ip saddr != { 192.168.10.50, 192.168.10.51, 192.168.10.52 } add @atomos_concurrent { ip \
         saddr ct count over 8192 } counter drop",
    ] {
        assert!(two.contains(line), "{line}\n{two}");
    }

    // Fewer new ones a second for the printers, four seconds' worth at once,
    // in a set of their own that forgets them; their count stays everyone's.
    let fewer = rules(&Case::build(
        &router().machine_with(
            "      rate: 100/min\n",
            "      rate: 100/min\n      connections: { new: 10/s }\n",
        ),
        &sandbox,
    ));
    for line in [
        "set atomos_new_printers {",
        "ct state new ip saddr { 192.168.10.50, 192.168.10.51 } add @atomos_new_printers { ip saddr limit rate \
         over 10/second burst 40 packets } counter drop",
        "ct state new ip saddr != { 192.168.10.50, 192.168.10.51 } add @atomos_new { ip saddr limit rate over \
         256/second burst 1024 packets } counter drop",
        "ct state new add @atomos_concurrent { ip saddr ct count over 8192 } counter drop",
    ] {
        assert!(fewer.contains(line), "{line}\n{fewer}");
    }
    assert!(!fewer.contains("atomos_concurrent_printers"), "{fewer}");
}

#[test]
fn a_tree_that_will_not_take_the_connection_table_s_size_says_so() {
    // A build that could not say how large the table is would ship the
    // kernel's, a sixteenth of which is not the ceiling the ruleset says.
    use atomos_modulekit::rootfs::Owner;

    let config = router().config();
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    let mut image = common::image();
    image
        .directory(
            "/etc/modules-load.d/atomos-conntrack.conf",
            0o755,
            Owner::ROOT,
        )
        .expect("something else is there");
    let Err(error) = run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &Recording::default(),
        &Cache::none(),
    ) else {
        panic!("a directory where the file goes is not a file");
    };
    // The step, and below it the file it could not write.
    let said: Vec<String> =
        std::iter::successors(Some(&error as &dyn std::error::Error), |cause| {
            cause.source()
        })
        .map(ToString::to_string)
        .collect();
    assert!(
        said.iter()
            .any(|line| line.contains("atomos-conntrack.conf")),
        "{said:?}"
    );
}

#[test]
fn a_route_nobody_limited_carries_no_limit_of_its_own() {
    // What crosses between networks is limited where somebody said so. What is
    // *served* is limited whether or not anybody said so (§12), so the absence
    // is asserted in the chain it belongs to rather than in the whole file.
    let baseline = serving(
        50,
        false,
        "external",
        "firewall:\n  routes:\n    - from: private\n      to: external\n",
    )
    .rules();
    let forward = baseline
        .split_once("chain forward")
        .expect("there is one")
        .1;
    // Every client's ceiling on new connections is no route's limit, and
    // nor is the rate a threat feed's drops are logged at.
    let routed: Vec<&str> = forward
        .lines()
        .filter(|line| !line.contains("add @atomos_") && !line.contains(" log prefix "))
        .collect();
    assert!(
        routed.iter().all(|line| !line.contains("limit")),
        "{forward}"
    );
}

// --- what leaves -------------------------------------------------------

#[test]
fn what_leaves_through_a_public_network_leaves_as_this_machine() {
    let baseline = router().rules();

    assert!(
        baseline.contains("type nat hook postrouting priority srcnat; policy accept;"),
        "{baseline}"
    );
    assert!(
        baseline.contains("oifname \"external\" masquerade"),
        "{baseline}"
    );
    assert!(
        !baseline.contains("oifname \"private\" masquerade"),
        "and nothing is translated on the network this machine runs:\n{baseline}"
    );
}

#[test]
fn what_leaves_behind_somebody_else_s_router_leaves_as_this_machine_too() {
    // Q-330: the router beyond a network the internet is behind knows
    // nothing of the networks behind this machine either.
    let sandbox = Recording::default();
    let baseline = rules(&Case::build(
        &router().project_with("internet: exposed", "internet: outbound"),
        &sandbox,
    ));
    assert!(
        baseline.contains("oifname \"external\" masquerade"),
        "{baseline}"
    );
}

#[test]
fn ssh_behind_somebody_else_s_router_is_accepted_from_its_subnet_alone() {
    // Q-330: from the network's own IPv4 subnet and its link's IPv6
    // neighbours -- never from any source the interface carries.
    let baseline = Case::new(
        "networks:\n  - name: home\n    internet: outbound\n    range: 192.168.1.0/24\n",
        "networks:\n  - network: home\nusers:\n  - name: nick\nssh:\n  reachable_from: [home]\n  \
         users:\n    - user: nick\n      keys:\n        - ssh-ed25519 \
         AAAAC3NzaC1lZDI1NTE5AAAAIexample nick@host\n",
    )
    .rules();
    assert!(
        baseline.contains(
            "iifname \"home\" ip saddr 192.168.1.0/24 tcp dport 22 update @ssh.home.seen { ip saddr } accept\t# ssh"
        ),
        "{baseline}"
    );
    assert!(
        baseline.contains(
            "iifname \"home\" ip6 saddr fe80::/10 tcp dport 22 update @ssh.home.6.seen { ip6 saddr } accept\t# the same"
        ),
        "{baseline}"
    );
    assert!(
        !baseline.contains("iifname \"home\" tcp dport 22 update"),
        "{baseline}"
    );
}

#[test]
fn a_route_to_a_network_that_is_not_public_translates_nothing() {
    // Two networks this machine runs itself: the addresses on both sides are
    // this operator's, and translating between them would hide which machine
    // asked from the machine that answered.
    let baseline = serving(
        60,
        false,
        "wan",
        "firewall:\n  routes:\n    - from: guests\n      to: private\n",
    )
    .project_with(
        "  - name: wan\n",
        "  - name: guests\n    range: 192.168.20.0/24\n    vlan: 70\n  - name: wan\n",
    )
    .machine_with(
        "  - network: wan\n",
        "  - network: guests\n    role: provider\n  - network: wan\n",
    )
    .rules();
    assert!(!baseline.contains("masquerade"), "{baseline}");
    assert!(!baseline.contains("chain translation"), "{baseline}");
}

#[test]
fn the_step_says_how_many_of_each_it_wrote() {
    for (config, summary) in [
        (
            common::alone(""),
            "Configure firewall (nftables): deny everything",
        ),
        (
            router().config(),
            "Configure firewall (nftables): deny by default, 5 openings, 1 forwarding route",
        ),
    ] {
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        assert_eq!(plan::steps_of(&plan, "firewall")[0].step.summary, summary);
    }
}

// --- what is opened ----------------------------------------------------

#[test]
fn a_network_this_machine_serves_can_reach_what_it_serves() {
    // Nothing in the configuration asked for these: they are what "this
    // machine serves that network" means, and a served network whose clients
    // cannot reach the server is a network that was configured and does not
    // work.
    let baseline = serving(80, true, "wan", "").rules();

    for rule in [
        "iifname \"private\" udp dport 53 ",
        "iifname \"private\" tcp dport 53 ",
        "iifname \"private\" udp dport 67 ",
        "iifname \"private\" udp dport 123 ",
    ] {
        assert!(baseline.contains(rule), "{rule} is missing:\n{baseline}");
    }
}

#[test]
fn a_network_served_without_a_pool_is_not_offered_addresses() {
    // Names and the clock follow from running the network; handing out
    // addresses needs a pool as well, and a port opened where nothing hands
    // anything out is an opening nobody asked for.
    let baseline = serving(85, false, "wan", "").rules();
    assert!(!baseline.contains("dport 67"), "{baseline}");
    assert!(!baseline.contains("served.dhcp.private"), "{baseline}");
    for rule in [
        "iifname \"private\" udp dport 53 ",
        "iifname \"private\" udp dport 123 ",
    ] {
        assert!(baseline.contains(rule), "{rule} is missing:\n{baseline}");
    }
}

#[test]
fn every_opening_says_why_it_is_there() {
    // Somebody reading a running machine's firewall finds out why a port is
    // open, not only that it is.
    let baseline = serving(90, true, "wan", "").rules();
    assert!(
        baseline.contains("# the clock this machine keeps"),
        "{baseline}"
    );
    assert!(
        baseline.contains("# the addresses this machine hands out"),
        "{baseline}"
    );
}

/// A gateway with a `WireGuard` network of its own on a port of its own.
fn tunnelled() -> Case {
    Case::new(
        concat!(
            "domain: home.arpa\n",
            "networks:\n",
            "  - name: external\n",
            "    internet: exposed\n",
            "  - name: vpn\n",
            "    range: 10.99.0.0/24\n",
            "    wireguard:\n",
            "      port: 51821\n",
            "      peers:\n",
            "        - name: sensor-hall\n",
            "          address: 10.99.0.2\n",
            "          key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
            "  - name: private\n",
            "    range: 192.168.10.0/24\n",
            "    vlan: 160\n",
        ),
        concat!(
            "networks:\n",
            "  - network: external\n",
            "  - network: vpn\n",
            "    role: provider\n",
            "  - network: private\n",
            "    role: provider\n",
            "dns:\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
            "users:\n",
            "  - name: nick\n",
            "vault:\n",
            "  unlock: passphrase\n",
        ),
    )
}

#[test]
fn several_ways_out_each_open_the_access_and_each_translate_what_leaves() {
    // Multi-WAN (Q-272): the access is reached by whichever way out the
    // internet reaches the machine by, and what the network behind sends
    // leaves as this machine by whichever is taken.
    let ordered = tunnelled()
        .project_with(
            "internet: exposed\n",
            "internet: exposed\n  - name: dsl\n    internet: exposed\n",
        )
        .machine_with(
            "  - network: external\n",
            "  - network: external\n    priority: 1\n  - network: dsl\n    priority: 2\n",
        )
        .machine_with(
            "vault:",
            "firewall:\n  routes:\n    - from: private\n      to: external\n    - from: \
             private\n      to: dsl\nvault:",
        );
    let baseline = ordered.rules();
    for rule in [
        "iifname \"external\" udp dport 51821 accept\t# WireGuard into vpn",
        "iifname \"dsl\" udp dport 51821 accept\t# WireGuard into vpn",
        "oifname \"external\" masquerade",
        "oifname \"dsl\" masquerade",
    ] {
        assert!(baseline.contains(rule), "{rule} is missing:\n{baseline}");
    }
}

#[test]
fn a_wireguard_access_is_reached_from_the_public_network_alone() {
    let baseline = tunnelled().rules();
    for rule in [
        // Kept from the tracker both ways, on a network the internet
        // reaches into: a forged datagram is no entry of its table.
        "iifname \"external\" udp dport 51821 fib daddr . iif type local notrack\t# WireGuard \
         into vpn",
        "oifname \"external\" udp sport 51821 notrack\t# WireGuard into vpn",
        "iifname \"external\" udp dport 51821 accept\t# WireGuard into vpn",
    ] {
        assert!(baseline.contains(rule), "{rule} is missing:\n{baseline}");
    }
    // Its guard is WireGuard's own: no sender set, which counts new
    // connections, and an untracked datagram never is one.
    assert!(!baseline.contains("@wireguard.vpn"), "{baseline}");
    assert!(
        baseline
            .lines()
            .filter(|line| line.contains("dport 51821 "))
            .all(|line| line.contains("iifname \"external\"")),
        "from the public network and nowhere else:\n{baseline}"
    );
    // The tunnel is a network this machine runs, served as any other is.
    assert!(
        baseline.contains("iifname \"vpn\" udp dport 53 "),
        "{baseline}"
    );
}

#[test]
fn a_machine_that_serves_nothing_and_offers_nothing_opens_nothing() {
    let sandbox = Recording::default();
    let baseline = rules(&build("", &sandbox));
    assert!(!baseline.contains("iifname"), "{baseline}");
    assert!(!baseline.contains("accept\t#"), "{baseline}");
}

#[test]
fn the_same_configuration_written_twice_opens_the_same_ports() {
    // §13, one level down: the ruleset is part of the image, so two ways of
    // writing one configuration have to produce one file.
    let one = Recording::default();
    let other = Recording::default();
    let source = |reached_from: &str| {
        Case::new(
            "domain: home.arpa\nnetworks:\n  - name: private\n    range: 192.168.10.0/24\n    \
             vlan: 110\n  - name: lab\n    range: 192.168.20.0/24\n    vlan: 120\n",
            &format!(
                "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    role: \
                 provider\n  - network: lab\n    role: provider\nusers:\n  - name: nick\nssh:\n  \
                 reachable_from: {reached_from}\n  users:\n    - user: nick\n      keys:\n        \
                 - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEx nick@x\n"
            ),
        )
    };
    // SSH from both networks, named in either order.
    assert_eq!(
        rules(&source("[private, lab]").build(&one)),
        rules(&source("[lab, private]").build(&other))
    );
}

#[test]
fn a_step_without_what_it_needs_is_refused_rather_than_guessed_at() {
    // "No openings" and "nothing said about openings" are different things,
    // and closing everything because a step arrived empty would be a firewall
    // built on a misunderstanding.
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Module as _;
    use atomos_modulekit::step::Step;

    let sandbox = Recording::default();
    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &atomos_modulekit::written::Written::default(),
    };

    let Err(error) = atomos_modules::firewall::Firewall.run(
        &Step::new(
            "firewall",
            "close everything",
            atomos_modulekit::limit::Limit::minutes(1),
        ),
        &mut build,
    ) else {
        panic!("a step that does not even say \"nothing\" should be refused");
    };
    assert!(
        error.to_string().contains("not even none"),
        "{}",
        said(&error)
    );
}

// --- what is always limited --------------------------------------------

#[test]
fn every_service_this_machine_offers_has_a_ceiling() {
    // §12: every service is rate limited and nobody has to switch it on. The
    // configuration below says nothing about rates at all.
    let baseline = serving(120, false, "wan", "").rules();

    for rule in [
        "iifname \"private\" udp dport 53 update @served.dns.private { ip saddr limit rate over 200/second burst 100 packets } drop",
        // Over TCP by new conversation, as every TCP ceiling: a question is
        // a handshake and several packets.
        "iifname \"private\" tcp dport 53 ct state new update @served.dns_tcp.private { ip saddr limit rate over 200/second burst 100 packets } drop",
        "iifname \"private\" udp dport 123 update @served.ntp.private { ip saddr limit rate over 60/minute burst 8 packets } drop",
    ] {
        assert!(baseline.contains(rule), "{rule} is missing:\n{baseline}");
    }
}

#[test]
fn postgresql_is_opened_for_its_clients_networks_and_counted_by_address() {
    // Q-264: 5432 on the network a client connects from, with a ceiling of
    // its own there, and on no other.
    let baseline = Case::new(
        "domain: office.example.com\nnetworks:\n  - name: private\n    range: 192.168.10.0/24\n    \
         vlan: 140\n  - name: guests\n    range: 192.168.20.0/24\n    vlan: 141\n",
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    role: provider\n  - \
         network: guests\n    role: provider\npostgres:\n  databases:\n    - name: notes\n  \
         clients:\n    - name: reporting\n      reachable_from: [private]\n      databases:\n        \
         - database: notes\n",
    )
    .rules();
    assert!(
        baseline.contains(
            "iifname \"private\" tcp dport 5432 ct state new update @postgres.private { ip saddr \
             limit rate over"
        ),
        "{baseline}"
    );
    assert!(
        !baseline.contains("iifname \"guests\" tcp dport 5432"),
        "{baseline}"
    );
}

#[test]
fn a_client_with_no_address_yet_is_counted_by_its_hardware() {
    // A DHCP discover comes from 0.0.0.0, so counting by address would put
    // every client in the world into one bucket -- and the first machine to
    // misbehave would take the address service away from the whole network.
    let baseline = serving(130, true, "wan", "").rules();

    assert!(
        baseline.contains(
            "udp dport 67 update @served.dhcp.private { ether saddr limit rate over 60/minute } drop"
        ),
        "{baseline}"
    );
    assert!(
        baseline.contains("set served.dhcp.private {\n\t\ttype ether_addr\n"),
        "and the set that remembers them holds hardware addresses:\n{baseline}"
    );
}

#[test]
fn a_limit_counts_per_client_rather_than_for_everybody_together() {
    let baseline = router().rules();

    // Every guard adds to a set keyed by the client, and none of them is a
    // bare `limit rate` that one machine could exhaust for the others.
    let guards: Vec<&str> = baseline
        .lines()
        .filter(|line| line.contains("dport") && line.contains("limit rate"))
        .collect();
    assert!(!guards.is_empty(), "{baseline}");
    for guard in guards {
        assert!(
            guard.contains("update @")
                && (guard.contains("ip saddr")
                    || guard.contains("ether saddr")
                    || guard.contains("ip6 saddr")),
            "a ceiling one machine can exhaust: {guard}"
        );
    }
    // And every limit by address over IPv4 has its twin over IPv6: from the
    // internet counted by the /64 a sender has at the least, an address
    // alone letting one sender be as many as the addresses it takes; on any
    // other network by the address, its clients sharing one /64.
    let port_guards = |key: &str| {
        baseline
            .lines()
            .filter(|line| line.contains("dport") && line.contains(&format!("{{ {key} limit rate")))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    // And an opening is accepted only from a sender its ceiling's set holds:
    // a full set takes no new sender, and its ceiling then matches nothing,
    // so an accept of its own would let every new sender past uncounted --
    // except from the internet, where forged senders would fill the set
    // and a refusing one would take every public service away.
    let input = baseline
        .split("chain forward")
        .next()
        .expect("an input chain");
    for accept in input
        .lines()
        .filter(|line| line.contains("dport") && line.contains(" accept"))
    {
        let from_the_internet = accept.contains("iifname \"wan\"");
        assert_eq!(
            accept.contains(" @"),
            !from_the_internet,
            "a full set refuses on a network of one's own and never from the internet: {accept}"
        );
    }
    let (by_address, by_ipv6_address, by_prefix) = (
        port_guards("ip saddr"),
        port_guards("ip6 saddr"),
        port_guards("ip6 saddr and ffff:ffff:ffff:ffff::"),
    );
    assert!(!by_address.is_empty(), "{baseline}");
    assert_eq!(
        by_address.len(),
        by_ipv6_address.len() + by_prefix.len(),
        "{baseline}"
    );
    assert!(
        by_prefix
            .iter()
            .all(|line| line.contains("iifname \"wan\""))
            && by_ipv6_address
                .iter()
                .all(|line| !line.contains("iifname \"wan\"")),
        "{baseline}"
    );
}

#[test]
fn a_ceiling_is_counted_before_the_state_check_like_the_others() {
    // Below it, conntrack calls the second query of a client that reused its
    // source port "established", and the limit would count the first packet of
    // each conversation while calling itself a limit on requests.
    let baseline = router().rules();

    let input = baseline
        .split_once("chain input")
        .expect("there is one")
        .1
        .split_once("chain forward")
        .expect("and then the next")
        .0;
    let guard = input.find("limit rate").expect("the guards are in it");
    let state = input
        .find("ct state established,related accept")
        .expect("the state check is in it");
    assert!(guard < state, "{input}");
}

#[test]
fn a_connection_is_counted_when_it_starts_and_a_packet_whenever_it_arrives() {
    let baseline = serving(
        140,
        false,
        "wan",
        "users:\n  - name: nick\nssh:\n  reachable_from: [private]\n  users:\n    - user: nick\n      \
         keys:\n        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEx nick@x\n",
    )
    .rules();

    // TCP: what a flood looks like is connections, and counting packets would
    // put a ceiling on a transfer somebody wanted.
    assert!(
        baseline.contains("tcp dport 22 ct state new update @ssh.private"),
        "{baseline}"
    );
    // UDP: a packet is a request, and there is no connection to count.
    assert!(
        baseline.contains("udp dport 123 update @served.ntp.private"),
        "{baseline}"
    );
    assert!(
        !baseline.contains("udp dport 123 ct state new"),
        "{baseline}"
    );
}

#[test]
fn a_rate_in_bytes_is_written_as_the_target_writes_it() {
    // One word in the configuration, a unit in the ruleset: this is what
    // somebody means by "slow this guest network down". Written the way
    // nftables lists it once loaded -- in the largest unit that divides it,
    // 1024 to the next -- so that the file and the running ruleset agree.
    let sandbox = Recording::default();
    let baseline = rules(&Case::build(
        &router()
            .machine_with("rate: 100/min", "rate: 10MiB/s")
            .machine_with("rate: 10/s", "rate: 500KiB/min")
            .machine_with("rate: 1000/s", "rate: 4096B/s"),
        &sandbox,
    ));

    for rule in [
        "\t\trate over 10 mbytes/second\n",
        "\t\trate over 500 kbytes/minute\n",
        "\t\trate over 4 kbytes/second\n",
    ] {
        assert!(baseline.contains(rule), "{rule} is missing:\n{baseline}");
    }
}

// --- what nftables itself says ------------------------------------------

/// Ask the tool that reads the file whether the file is a ruleset.
///
/// Every other test here asserts that this module rendered the text it meant
/// to render, which tests our intention against itself. This one asks
/// nftables, which is the only party whose opinion decides whether the machine
/// comes up with a firewall ([§7](../../../CONTRIBUTING.md)).
///
/// `#[ignore]`d because it needs a tool installed: an oracle that failed where
/// the tool is absent would make it a dependency of the suite, which is what §3
/// moved it out of. The `mechanism` stage runs it and reports a named skip.
///
/// `nft --check` still talks to the kernel, so it wants `CAP_NET_ADMIN`;
/// `unshare --map-root-user --net` gives it a network namespace of its own and
/// nothing else, which is the unprivileged way to let it look.
#[test]
#[ignore = "an oracle: needs nftables, and the mechanism stage runs it"]
fn nftables_accepts_every_ruleset_this_module_writes() {
    nftables_accepts(
        "a machine that serves nothing and opens nothing",
        &rules(&build("", &Recording::default())),
    );
    for (what, case) in [
        (
            "a machine that serves a network",
            serving(150, false, "wan", ""),
        ),
        (
            "a machine reached over SSH from the network it serves",
            serving(
                150,
                false,
                "wan",
                "users:\n  - name: nick\nssh:\n  reachable_from: [private]\n  users:\n    \
                 - user: nick\n      keys:\n        - ssh-ed25519 \
                 AAAAC3NzaC1lZDI1NTE5AAAAIEx nick@x\n",
            ),
        ),
        ("a gateway with a WireGuard network of its own", tunnelled()),
        (
            "a router whose private network WireGuard peers join",
            joined_router(),
        ),
        ("a router, with groups, limits and translation", router()),
        ("a router whose way out is a PPPoE session", dialling_router()),
        ("a route narrowed to eight long-named groups", many_groups()),
        (
            "a router whose limits are in bytes",
            router()
                .machine_with("rate: 100/min", "rate: 10MiB/s")
                .machine_with("rate: 10/s", "rate: 500KiB/min"),
        ),
        (
            "a group nobody bound to hardware",
            router().machine_with("          mac: \"aa:bb:cc:dd:ee:ff\"\n", ""),
        ),
        (
            "a group whose clients may have more connections, and start more",
            router().machine_with(
                "      rate: 100/min\n",
                "      rate: 100/min\n      connections: { concurrent: 20000, new: 1000/s }\n",
            ),
        ),
        (
            "a group whose clients may start fewer, and have as many as everyone",
            router().machine_with(
                "      rate: 100/min\n",
                "      rate: 100/min\n      connections: { new: 10/s }\n",
            ),
        ),
        (
            "rates held each way apart, one way left out",
            router()
                .machine_with(
                    "rate: 1000/s",
                    "download: 10MiB/s\n      upload: 1MiB/s",
                )
                .machine_with("rate: 100/min", "upload: 100/min"),
        ),
        (
            // Names that, joined with `_`, were the names of other sets: the
            // DHCP limit on private, and the bound half of printers.
            "groups named like the ruleset's own sets",
            router()
                .machine_with(
                    "  routes:\n",
                    "    - name: dhcp-private\n      network: private\n      clients:\n        \
                     - address: 192.168.10.60\n    - name: printers-bound\n      network: private\n      \
                     clients:\n        - address: 192.168.10.61\n  routes:\n",
                )
                .machine_with("client_groups: [printers]", "client_groups: [printers, dhcp-private, printers-bound]"),
        ),
    ] {
        nftables_accepts(what, &case.rules());
    }
    nftables_accepts(
        "an end of a link between sites",
        &rules(&common::built_assembled(common::linked_router()).image),
    );
}

#[test]
fn a_link_s_networks_cross_it_both_ways_and_its_other_end_asks_whether_it_carries() {
    // Q-274: Berlin's router, an end of the link `ber-ham`, whose other end
    // runs 192.168.20.0/24 at 192.168.20.1.
    let written = rules(&common::built_assembled(common::linked_router()).image);
    for line in [
        // Its port, from its public network, counted as an access's is.
        "iifname \"uplink-ber\" udp dport 51820 accept\t# WireGuard link ber-ham to \
         gw-hamburg",
        // Its network and the other site's, both ways, by address.
        "iifname \"lan-ber\" oifname \"ber-ham\" ip daddr { 192.168.20.0/24 } accept",
        "iifname \"ber-ham\" oifname \"lan-ber\" ip saddr { 192.168.20.0/24 } accept",
        // The other end's echo, from its address there to this end's alone.
        "iifname \"ber-ham\" ip saddr 192.168.20.1 ip daddr 192.168.10.1 icmp type echo-request \
         accept",
        // The tunnel has this end's address on lan-ber: asked together.
        "iifname != { \"lan-ber\", \"ber-ham\" } fib daddr . iif type != { local, broadcast, \
         multicast } drop",
        "iifname { \"lan-ber\", \"ber-ham\" } fib daddr type local ip daddr != 192.168.10.1 drop",
    ] {
        assert!(written.contains(line), "{line:?} in:\n{written}");
    }
    // Nothing of the link is masqueraded: the other site sees this one's
    // addresses as they are.
    assert!(
        !written.contains("oifname \"ber-ham\" masquerade"),
        "{written}"
    );
}

/// That nftables, asked to check `written`, takes it.
fn nftables_accepts(what: &str, written: &str) {
    // A file of its own, so that two runs at once do not check each
    // other's ruleset; gone again once it has been checked.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-nftables-oracle-")
        .suffix(".conf")
        .tempfile_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a file of the test's own");
    let path = temporary.path();
    std::fs::write(path, written).expect("a writable temporary directory");

    let asked = std::process::Command::new("unshare")
        // By its full path: nft lives in /usr/sbin, which a user's PATH
        // need not carry.
        .args([
            "--map-root-user",
            "--net",
            "/usr/sbin/nft",
            "--check",
            "--file",
        ])
        .arg(path)
        .output()
        .expect("unshare and nft are installed; the mechanism stage checks for them");

    assert!(
        asked.status.success(),
        "nftables refused the ruleset for {what}:\n{}\n--- the ruleset ---\n{written}",
        String::from_utf8_lossy(&asked.stderr)
    );
}

/// Whether nftables accepts a ruleset says nothing of what a packet meets
/// in it: an accept that names a set nothing can match loads cleanly and
/// refuses everything. This one sends a client's question to the resolver
/// and an echo through the router's ruleset, between two network
/// namespaces of a user namespace of the test's own, and asks for the
/// answers.
#[test]
#[ignore = "an oracle: needs nftables, ip, python3 and ping, and the mechanism stage runs it"]
fn a_client_of_a_served_network_is_answered_through_the_ruleset() {
    let written = router().rules();
    let asked = |ruleset: &str, mode: &str| {
        let temporary = tempfile::Builder::new()
            .suffix(".conf")
            .tempfile_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a file of the test's own");
        std::fs::write(temporary.path(), ruleset).expect("a writable temporary directory");
        let script = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/firewall/behaviour.sh"
        );
        let asked = std::process::Command::new("timeout")
            .args(["60", "unshare", "--map-root-user", "--net", "sh", script])
            .arg(temporary.path())
            .arg(mode)
            .output()
            .expect("timeout, unshare and sh are installed");
        format!(
            "{}{}",
            String::from_utf8_lossy(&asked.stdout),
            String::from_utf8_lossy(&asked.stderr)
        )
    };
    let said = asked(&written, "");
    assert!(
        said.contains("first udp/53: b'answer'") && said.contains("echo: answered"),
        "{said}\n--- the ruleset ---\n{written}"
    );

    // Full of somebody else, the set of senders accepted refuses -- for as
    // long as its entry lasts, and no longer: here two seconds of the ten
    // minutes, and a question after them is answered.
    let declared = "set served.dns.private.seen {\n\t\ttype ipv4_addr\n\t\tsize 65535\n\t\t\
                    flags dynamic,timeout\n\t\ttimeout 10m\n\t}";
    assert!(written.contains(declared), "{written}");
    let full = written.replace(
        declared,
        "set served.dns.private.seen {\n\t\ttype ipv4_addr\n\t\tsize 1\n\t\t\
         flags dynamic,timeout\n\t\ttimeout 2s\n\t\telements = { 10.9.9.9 }\n\t}",
    );
    let said = asked(&full, "expiring");
    assert!(
        said.contains("full udp/53: no answer") && said.contains("expired udp/53: b'answer'"),
        "{said}"
    );
}

#[test]
fn a_group_nobody_limited_gets_no_limit_invented_for_it() {
    // The three levels are three separate statements: a group with a rate and
    // a group without one differ in one rule, and nothing here fills the gap
    // in with a number somebody would then have to discover.
    let sandbox = Recording::default();
    let baseline = rules(&Case::build(
        &router().machine_with("      rate: 100/min\n", ""),
        &sandbox,
    ));

    assert!(!baseline.contains("printers together"), "{baseline}");
    assert!(
        baseline.contains("one client in printers"),
        "and the client's own limit is untouched:\n{baseline}"
    );
}

#[test]
fn an_hour_is_a_window_like_the_other_two() {
    // For something that should happen a handful of times a day at most.
    let sandbox = Recording::default();
    let baseline = rules(&Case::build(
        &router().machine_with("rate: 1000/s", "rate: 500/h"),
        &sandbox,
    ));
    assert!(baseline.contains("\t\trate over 500/hour\n"), "{baseline}");
}

/// What nftables answers, once it has loaded a ruleset, to each of the
/// commands a claim would run on the machine — in the form the claims are
/// answered against, which is not the form the file is written in: nftables
/// drops the comments, sorts, and keeps what it understood.
///
/// One namespace for all of them, because within one batch nftables lists
/// what it had before the batch was committed.
/// What each command said, and the status it ended with, run where the
/// ruleset is loaded.
fn answered(written: &str, name: &str, commands: &[&[String]]) -> Vec<(String, i32)> {
    let temporary = tempfile::Builder::new()
        .prefix(&format!("atomos-nft-{name}-"))
        .suffix(".conf")
        .tempfile_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a file of the test's own");
    let path = temporary.path();
    std::fs::write(path, written).expect("a writable temporary directory");

    // Each argument in single quotes, so that a set's braces reach nft as
    // one argument, the way the daemon in the image passes it.
    let quoted = |argument: &str| format!("'{}'", argument.replace('\'', r"'\''"));
    // nft by name, as the claims on the machine call it, from /usr/sbin.
    let mut script = String::from("PATH=/usr/sbin:/usr/bin:/bin\nnft --file \"$1\" || exit 1\n");
    for argv in commands {
        let (program, arguments) = argv.split_first().expect("a command has a program");
        assert!(
            program == "nft" || program == "sh",
            "only nftables, or a script around it, is asked here"
        );
        script.push_str("echo '@@@'\n");
        script.push_str(program);
        for argument in arguments {
            script.push(' ');
            script.push_str(&quoted(argument));
        }
        script.push_str(" 2>&1\necho \"~~~$?\"\n");
    }

    let asked = std::process::Command::new("unshare")
        .args(["--map-root-user", "--net", "/bin/sh", "-c", &script, "sh"])
        .arg(path)
        .output()
        .expect("unshare and nft are installed; the mechanism stage checks for them");
    assert!(
        asked.status.success(),
        "nftables refused the ruleset:\n{}",
        String::from_utf8_lossy(&asked.stderr)
    );
    String::from_utf8_lossy(&asked.stdout)
        .split("@@@\n")
        .skip(1)
        .map(|answer| {
            let (said, status) = answer
                .rsplit_once("~~~")
                .expect("every answer has a status");
            (
                said.to_owned(),
                status.trim().parse().expect("a status is a number"),
            )
        })
        .collect()
}

/// A case with a second group, `admins`, on `private`.
fn with_admins(case: Case) -> Case {
    case.machine_with(
        "  routes:\n",
        "    - name: admins\n      network: private\n      clients:\n        \
         - address: 192.168.10.60\n  routes:\n",
    )
}

/// The narrowing claim, answered from what `nft -j list ruleset` says -- a
/// second reading of it, independent of the daemon's, so that the two are held
/// to one specification rather than to each other (Q-095).
fn narrowing_holds(answer: &str, check: &atomos_config::expectations::Check) -> Result<(), String> {
    use atomos_config::schema::firewall::Port;
    use serde_json::Value;

    let atomos_config::expectations::Check::NarrowedTo {
        from,
        to,
        port,
        exempt,
        sets,
    } = check
    else {
        return Err(format!("not a narrowing: {check:?}"));
    };
    let answer: Value = serde_json::from_str(answer).map_err(|error| said(&error))?;
    let protocol_of = |port: Port| port.written().split('/').next().map(str::to_owned);
    let mut granted = false;
    for rule in answer["nftables"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.get("rule"))
        .filter(|rule| rule["table"] == "atomos" && rule["chain"] == "forward")
    {
        let terms = rule["expr"].as_array().cloned().unwrap_or_default();
        let matches: Vec<&Value> = terms.iter().filter_map(|term| term.get("match")).collect();
        let named = |key: &str| {
            matches
                .iter()
                .find(|m| m["left"]["meta"]["key"] == key)
                .and_then(|m| m["right"].as_str())
        };
        if !terms.iter().any(|term| term.get("accept").is_some())
            || named("iifname") != Some(from.as_str())
            || named("oifname") != Some(to.as_str())
        {
            continue;
        }
        let set = matches.iter().find_map(|m| {
            m["right"]
                .as_str()
                .and_then(|right| right.strip_prefix('@'))
        });
        let (mut ports, mut protocols, mut restricted) = (Vec::new(), Vec::new(), false);
        for m in &matches {
            if m["left"]["payload"]["field"] == "dport" {
                restricted = true;
                let protocol = m["left"]["payload"]["protocol"]
                    .as_str()
                    .unwrap_or_default();
                let numbers: Vec<u64> = match &m["right"] {
                    Value::Number(number) => number.as_u64().into_iter().collect(),
                    other => other["set"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_u64)
                        .collect(),
                };
                ports.extend(numbers.into_iter().filter_map(|number| {
                    atomos_config::schema::firewall::parse_port(&format!("{protocol}/{number}"))
                }));
            } else if m["left"]["meta"]["key"] == "l4proto" {
                restricted = true;
                protocols.extend(
                    m["right"]["set"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .chain(m["right"].as_str().map(|_| &m["right"]))
                        .filter_map(|name| name.as_str().map(str::to_owned)),
                );
            }
        }
        let carries = |asked: Port| {
            !restricted
                || ports.contains(&asked)
                || protocol_of(asked).is_some_and(|name| protocols.contains(&name))
        };
        let relevant = match port {
            Some(asked) => carries(*asked),
            None => {
                !restricted || !protocols.is_empty() || ports.iter().any(|p| !exempt.contains(p))
            }
        };
        if !relevant {
            continue;
        }
        if set.is_some_and(|set| sets.iter().any(|named| named == set)) {
            granted = true;
        } else {
            return Err(format!(
                "rule {} lets it through as {set:?}",
                rule["handle"]
            ));
        }
    }
    if granted {
        Ok(())
    } else {
        Err("nothing lets it through for those sets".to_owned())
    }
}

#[test]
#[ignore = "an oracle: needs nftables, and the mechanism stage runs it"]
fn the_narrowing_claim_fails_where_the_port_crosses_without_its_groups() {
    // The claim the ruleset passes has to be one it can fail: asked of the
    // ruleset of the same route left open, or with the port opened to the
    // whole network beside it, it says no.
    use atomos_config::expectations;

    let config = router().config();
    let claimed = expectations::derive(&config)
        .into_iter()
        .find(|claim| claim.id == "firewall:narrowed/private->external/tcp/443")
        .expect("a narrowed port is claimed narrowed");

    let listing = ["nft", "-j", "list", "ruleset"].map(str::to_owned);
    let narrowed = router().rules();
    let answers = answered(&narrowed, "narrowed", &[listing.as_slice()]);
    narrowing_holds(&answers[0].0, &claimed.check).unwrap_or_else(|why| panic!("{why}"));

    for (n, written) in [
        // The route left open, and with it the group's rates, which would
        // limit nothing and are refused without a route narrowed to them.
        router()
            .machine_with("      client_groups: [printers]\n", "")
            .machine_with("      rate: 100/min\n", "")
            .machine_with("          rate: 10/s\n", "")
            .rules(),
        narrowed.replace(
            "\t\tiifname \"private\" oifname \"external\" ip saddr @group.printers tcp dport { 443 } accept",
            "\t\tiifname \"private\" oifname \"external\" tcp dport { 443 } accept",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let answers = answered(&written, &format!("unnarrowed{n}"), &[listing.as_slice()]);
        assert!(
            narrowing_holds(&answers[0].0, &claimed.check).is_err(),
            "the narrowing held for an open port:\n{written}"
        );
    }
}

/// The transaction `atomos-feeds load` writes for `config`, each feed's
/// set holding its canary alone and each set of countries one network.
fn loaded(config: &atomos_config::schema::Config) -> String {
    use atomos_feeds::networks::Network;
    use atomos_feeds::sets::{self, Filled};

    let mut filled: Vec<Filled> = atomos_config::threats::blocking(config)
        .into_iter()
        .map(|feed| Filled {
            set: sets::blocked(feed),
            networks: vec![Network::single(sets::canary(feed))],
        })
        .collect();
    filled.extend(
        atomos_config::threats::narrowings(config)
            .iter()
            .map(|countries| Filled {
                set: atomos_config::threats::country_set(countries),
                networks: vec![Network::single(std::net::Ipv4Addr::new(5, 1, 0, 1))],
            }),
    );
    sets::transaction(&[], &filled)
}

#[test]
#[ignore = "an oracle: needs nftables, and the mechanism stage runs it"]
fn every_claim_about_the_ruleset_is_answered_by_nftables_itself() {
    // A claim about the firewall runs nft on the machine and looks for a needle
    // in what it says. Matched against the file instead, a needle can pass for
    // the wrong reason or fail on nftables' spelling; this asks nftables, and
    // each claim has to come out the way it would on a machine that did what
    // the configuration says.
    use atomos_config::expectations::{self, Check};

    let fixtures = [
        router(),
        router()
            .machine_with("rate: 100/min", "rate: 10MiB/s")
            .machine_with("rate: 10/s", "rate: 2048KiB/min")
            .machine_with("rate: 1000/s", "rate: 5MiB/min"),
        // Each way apart, and one way left out (Q-124).
        router()
            .machine_with(
                "rate: 1000/s",
                "download: 10MiB/s\n      upload: 1MiB/s",
            )
            .machine_with("rate: 10/s", "download: 20/s"),
        // Every client bound to its hardware, so the group is one set.
        router().machine_with(
            "        - address: 192.168.10.50\n",
            "        - address: 192.168.10.50\n          mac: \"aa:bb:cc:dd:ee:01\"\n",
        ),
        // A route that names no port, so its narrowing is over any protocol.
        router().machine_with("      ports: [tcp/443, udp/123]\n", ""),
        // The web for everyone, SSH for the administrators, and everything
        // else for the printers, each entry with a ceiling of its own (Q-095).
        with_admins(router().machine_with(
            "      client_groups: [printers]\n      ports: [tcp/443, udp/123]\n      rate: 1000/s\n",
            "      ports: [tcp/80]\n      rate: 50/s\n    - from: private\n      to: external\n      \
             client_groups: [admins]\n      ports: [tcp/22]\n    - from: private\n      to: external\n      \
             client_groups: [printers]\n      rate: 1000/s\n",
        )),
        // Two entries for the pair, one for each set of groups, each with a
        // ceiling of its own.
        with_admins(router().machine_with(
            "      rate: 1000/s\n",
            "      rate: 1000/s\n    - from: private\n      to: external\n      client_groups: [admins, \
             printers]\n      ports: [tcp/22, tcp/443]\n      rate: 500/s\n",
        )),
    ];
    let listing = ["nft", "-j", "list", "ruleset"].map(str::to_owned).to_vec();
    for (n, case) in fixtures.iter().enumerate() {
        let config = case.config();
        // And the sets as the loader fills them on such a machine (decision
        // 0092): each feed's holding its canary, each set of countries a
        // network that is not the whole internet.
        let written = format!("{}{}", case.rules(), loaded(&config));

        // A needle and whether it is there, or `None` for a claim that is
        // the command's yes or no.
        let claims: Vec<_> = expectations::derive(&config)
            .into_iter()
            .filter_map(|claim| {
                let (argv, needle) = match &claim.check {
                    Check::CommandOutputContains { argv, needle } => (argv, Some((needle, true))),
                    Check::CommandOutputExcludes { argv, needle } => (argv, Some((needle, false))),
                    Check::CommandSucceeds { argv } => (argv, None),
                    // Asked of nftables' own answer, read the second way.
                    Check::NarrowedTo { .. } => (&listing, None),
                    _ => return None,
                };
                let asks_nft = argv.first().map(String::as_str) == Some("nft")
                    || (argv.first().map(String::as_str) == Some("sh")
                        && argv.last().is_some_and(|script| script.contains("nft ")));
                asks_nft.then(|| {
                    (
                        claim.id.clone(),
                        argv.clone(),
                        needle.map(|(needle, present)| (needle.clone(), present)),
                        claim.check.clone(),
                    )
                })
            })
            .collect();
        assert!(
            claims.len() >= 8,
            "fixture {n}: too few claims to mean anything"
        );

        let commands: Vec<&[String]> = claims.iter().map(|(_, argv, ..)| argv.as_slice()).collect();
        let answers = answered(&written, &format!("claims{n}"), &commands);
        for ((id, argv, asked, check), (said, status)) in claims.iter().zip(&answers) {
            let holds = match asked {
                Some((needle, true)) => said.contains(needle.as_str()),
                // What a failed command did not print is not an answer.
                Some((needle, false)) => *status == 0 && !said.contains(needle.as_str()),
                None if matches!(check, Check::NarrowedTo { .. }) => {
                    *status == 0 && narrowing_holds(said, check).is_ok()
                }
                None => *status == 0,
            };
            assert!(
                holds,
                "fixture {n}: {id} does not hold for what `{}` says ({status}):\n{said}\n\
                 --- the ruleset ---\n{written}",
                argv.join(" ")
            );
        }
    }
}
