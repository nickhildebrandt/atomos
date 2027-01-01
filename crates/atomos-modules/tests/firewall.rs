// SPDX-License-Identifier: Apache-2.0

//! Closed, on every machine, whatever the configuration says.
//!
//! The firewall is the clearest case of §12's shape: the default is not
//! "sensible", it is *nothing gets in*, and everything else is a single named
//! opening. A test that only checked the openings would be checking the half
//! that cannot go wrong quietly.

mod common;

use std::fmt::Write as _;

use atomos_config::expectations::Breaker;
use atomos_config::schema::Config;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_error::said;
use atomos_modulekit::rootfs::{Content, Entry, Rootfs};
use atomos_modulekit::sources::Sources;
use atomos_statistics::{BudgetSequence, Level, Sample};
use atomos_test_world::answer::Outcome;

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
    // Read as systemd reads it over the package's own unit, which the
    // stand-in sandbox does not lay: what the build's audit asks of every
    // image -- and without it, the refusal measurement 0043's boot calls
    // for.
    let mut packaged = image;
    common::unpacked(
        &mut packaged,
        vec![
            (
                "/usr/lib/systemd/system/NetworkManager.service",
                Entry::file(
                    "[Unit]\nAfter=network-pre.target dbus.service\nBefore=network.target\n\
                     [Service]\nExecStart=/usr/sbin/NetworkManager --no-daemon\n",
                    0o644,
                ),
            ),
            // Started as the image's presets start it.
            (
                "/etc/systemd/system/multi-user.target.wants/NetworkManager.service",
                Entry::symlink("/usr/lib/systemd/system/NetworkManager.service"),
            ),
            // And the firewall's, a oneshot that fails where its ruleset
            // does, as Debian's `nftables` ships it.
            (
                "/usr/lib/systemd/system/nftables.service",
                Entry::file(
                    "[Unit]\nDescription=nftables\nDefaultDependencies=no\n[Service]\n\
                     Type=oneshot\nRemainAfterExit=yes\nExecStart=/usr/sbin/nft -f \
                     /etc/nftables.conf\n[Install]\nWantedBy=sysinit.target\n",
                    0o644,
                ),
            ),
        ],
    );
    let audited = atomos_engine::audit::every_card_waits_for_the_firewall(&packaged);
    assert!(audited.is_ok(), "{audited:?}");
    // Taken away by the one who placed it, the unit builder.
    packaged
        .remove_unit(DROP_IN, common::granted())
        .expect("the drop-in taken away");
    assert!(matches!(
        atomos_engine::audit::every_card_waits_for_the_firewall(&packaged),
        Err(atomos_engine::audit::Carries::Unguarded { .. })
    ));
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
    // so nothing else would decide it: the image's preset enables it, for the
    // target its own [Install] section names.
    let sandbox = Recording::default();
    let image = build("", &sandbox);

    assert_eq!(
        image
            .entry("/etc/systemd/system/sysinit.target.wants/nftables.service")
            .expect("enabled")
            .content,
        Content::Symlink("/usr/lib/systemd/system/nftables.service".to_owned()),
        "into what the package installed, which is not in the same directory to be relative about"
    );
}

/// Verifies: REQ-FIREWALL-196, REQ-FIREWALL-197. Technique: scenario, the
/// image of a configuration of nothing. Oracle: specification (decision
/// 0086 as amended 2026-12-24).
#[test]
fn what_reads_the_rules_at_boot_is_kept_on_while_the_machine_runs() {
    // Nobody switches the firewall off on a running machine: its unit
    // refuses a stop asked for by hand and stays through an isolation, by a
    // drop-in of its own -- the package's unit as it was shipped -- whose
    // header says where a protection is changed, and which is the unit's
    // documentation, which `systemctl status` says.
    let sandbox = Recording::default();
    let image = build("", &sandbox);
    let kept = image
        .read("/etc/systemd/system/nftables.service.d/10-atomos-kept-on.conf")
        .expect("kept on");
    assert_eq!(
        String::from_utf8_lossy(kept),
        "# Written by atomos: nftables.service holds a protection of the running machine, kept \
         on while it runs (decision 0086): a stop by hand is refused and an isolation leaves it \
         running -- a protection is changed in the project, tested, then rolled out as a new \
         version; the atomos Manual says why under \"A protection stays on while the machine \
         runs\".\n\
         # Changes here are replaced on the next build; change the configuration instead.\n\
         [Unit]\n\
         Documentation=file:///etc/systemd/system/%n.d/10-atomos-kept-on.conf\n\
         RefuseManualStop=yes\nIgnoreOnIsolate=yes\n"
    );
    // The unit it keeps on is the one the configuration's derivation names
    // for every machine, a configuration of nothing among them.
    assert!(
        atomos_config::protection::held(&common::alone(""))
            .iter()
            .any(|held| held.unit == "nftables.service"
                && held.taken == atomos_config::protection::Taken::Ruleset)
    );
}

#[test]
fn the_step_is_there_whatever_the_configuration_says() {
    for source in ["", "packages:\n  - vim\n"] {
        let config = common::alone(source);
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        assert_eq!(
            plan::steps_of(&plan, atomos_modules::firewall::ID).len(),
            1,
            "{source}"
        );
    }
}

#[test]
fn the_step_says_what_the_ruleset_lets_in() {
    // In the build's log: nothing at all, or what is open and what crosses.
    let said = |config: &Config| {
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(config, &registry, &Auxiliary::new()).expect("a plan");
        plan::steps_of(&plan, atomos_modules::firewall::ID)[0]
            .step
            .summary
            .clone()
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
    // The network it serves has its resolver, on 53 and over TLS, its clock
    // and the clock's NTS keys open, and the one route crosses.
    assert_eq!(
        said(&routed),
        "Configure firewall (nftables): deny by default, 5 openings, 1 forwarding route"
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
        grant: &atomos_modulekit::sandbox::Grant,
    ) -> Result<(), atomos_modulekit::sandbox::Refusal> {
        let commands = grant.commands();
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
    use atomos_modulekit::module::Legacy as _;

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
    // As the planner carries it: what a check of the boot's that fails for
    // good does.
    atomos_modules::systemd::Failed::Said
        .carry(atomos_modulekit::step::Step::new(
            atomos_modules::firewall::ID,
            "close everything",
            atomos_modulekit::limit::Limit::minutes(1),
        ))
        .with("carried", "")
        .with("carried_sent", "")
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
        .with("neighbours", "")
        .with("early", "")
        .with("early_output", "")
        .with("ways_out", "")
        .with("fragments", "")
        .with("boundary", "")
        .with("screened", "")
        .with("objects", "")
        .with("reputation", "")
        .with("floor", "")
        .with("pods", "")
        .with("blocked", "")
        .with("connections", "fixed")
        .with("tracking", "")
        .with("handshakes", "")
        .with("browse_sets", "")
        .with("browse_asked", "")
        .with("browse_answers", "")
        .with("walled", "")
        .with("walled_counted", "")
        .with("reserved", "")
        .with("answered", "")
}

#[test]
fn a_step_missing_a_slot_the_ruleset_needs_is_refused_by_name() {
    // The reason the baseline is a template rather than a `replace` chain
    // (decision 0014): a slot nothing fills used to leave the word `{sets}` in
    // the ruleset, and nftables would have read it as a rule. Now it stops the
    // build, and says which slot.
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let sandbox = Recording::default();
    let Err(error) = atomos_modules::firewall::Firewall.run(
        &Step::new(
            atomos_modules::firewall::ID,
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
    use atomos_modulekit::module::Legacy as _;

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

/// A machine that routes, with everything a route can say on it: ports, and a
/// limit.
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
            "  routes:\n",
            "    - from: private\n",
            "      to: external\n",
            "      ports: [tcp/443, udp/123]\n",
            "      rate: 1000/s\n",
        ),
    )
}

/// `case`, a router, its networks named at the bounds of the name rule
/// (archreview-r39 R39-8): `private` as fifteen characters with hyphens
/// and digits, which nftables reads unquoted inside its identifiers --
/// the named limits and sets of a network -- and `external` with a digit.
fn longest_names(case: Case) -> Case {
    case.project_with("- name: private\n", "- name: lan-2nd-floor42\n")
        .project_with("- name: external\n", "- name: wan-1\n")
        .machine_with("network: private\n", "network: lan-2nd-floor42\n")
        .machine_with("network: external\n", "network: wan-1\n")
        .machine_with("from: private\n", "from: lan-2nd-floor42\n")
        .machine_with("to: external\n", "to: wan-1\n")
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

/// Verifies: REQ-NET-847 -- beside a wire whose tunnel carries its peers'
/// addresses, an administrator's way in on the wire is proven over the
/// wire's clients alone: the answer to a peer leaves by the tunnel, never
/// by the wire, so the proof of the way in (V2) does not ask it of the
/// wire, and the ruleset that drops it there is built. Technique: scenario
/// (an access beside a wire, `ssh` reachable from its network). Oracle: the
/// build's proof, which refuses a ruleset it refutes.
#[test]
fn an_administrator_s_way_in_beside_a_tunnel_is_proven_without_its_peers() {
    let ruleset = joined_router()
        .machine_with(
            "dns:\n",
            "users:\n  - name: nick\n    service: false\nssh:\n  reachable_from: [private]\n  \
             users:\n    - user: nick\n      keys:\n        - ssh-ed25519 \
             AAAAC3NzaC1lZDI1NTE5AAAAIEx nick@x\ndns:\n",
        )
        .rules();
    assert!(
        ruleset.contains(
            "ip daddr { 192.168.10.20/32 } oifname != { \"lo\", \"private-wg\" } counter drop"
        ),
        "{ruleset}"
    );
    // The one rule of `output` that names the tunnel, which
    // `wireguard:sealed`'s breaker takes out by the name.
    let output = &ruleset[ruleset
        .find("type filter hook output priority filter;")
        .expect("the output chain")..];
    let output = &output[..output.find("\n\t}").expect("its end")];
    assert_eq!(
        output
            .lines()
            .filter(|line| line.contains("\"private-wg\"") && !line.trim_start().starts_with('#'))
            .count(),
        1,
        "{output}"
    );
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
        // The network's routes, counted in the same named limits as the
        // wire's.
        "iifname \"private-wg\" oifname \"external\" tcp dport { 443 } accept",
        "iifname \"private-wg\" oifname \"external\" tcp dport { 443 } limit name \
         \"route.private.external.egress\" drop",
        "iifname \"external\" oifname \"private-wg\" ct direction reply meta l4proto tcp ct \
         original proto-dst { 443 } limit name \"route.private.external.ingress\" drop",
        // And the network's clients kept apart, the peers among them
        // (Q-492): what one of them sends another, on the wire or through
        // the tunnel, dropped and its sender counted.
        "iifname { \"private\", \"private-wg\" } oifname { \"private\", \"private-wg\" } update \
         @network.private.peer_attempts { ip saddr counter } drop",
    ] {
        assert!(baseline.contains(rule), "{rule} is missing:\n{baseline}");
    }
    // Nothing hands a peer an address, and what is counted by hardware is
    // counted on the wire alone: no rule about either is written for the
    // tunnel.
    for line in baseline.lines().filter(|line| line.contains("private-wg")) {
        assert!(!line.contains("dport 67"), "{line}");
        assert!(!line.contains("ether saddr"), "{line}");
    }
    // And nothing crosses from the public network into the tunnel that the
    // configuration did not say.
    assert!(!baseline.contains("iifname \"external\" oifname \"private-wg\" ip"));
}

#[test]
fn a_network_s_clients_are_kept_apart_here_unless_it_says_none() {
    // Q-492, both partitions of `isolation`. Kept apart, the standard:
    // nothing passes this machine from one client of the network to another
    // -- not between the peers, not between a peer and the wire's hosts, not
    // back out of the wire it came in on -- and the sender is counted.
    let apart = joined_router().rules();
    let pairs = [
        ("private", "private"),
        ("private-wg", "private-wg"),
        ("private-wg", "private"),
        ("private", "private-wg"),
    ];
    for (from, to) in pairs {
        let rule = format!("iifname \"{from}\" oifname \"{to}\" accept");
        assert!(!apart.contains(&rule), "{rule} is there:\n{apart}");
    }
    let declared = "set network.private.peer_attempts {\n\t\ttype ipv4_addr\n\t\tsize 65535\n\t\t\
                    flags dynamic,timeout\n\t\ttimeout 10m\n\t\tgc-interval 1m\n\t}";
    assert!(apart.contains(declared), "{apart}");
    // What the network may reach elsewhere it still reaches.
    assert!(apart.contains("iifname \"private-wg\" oifname \"external\""));

    // `none`: the wire's hosts and the peers reach each other, both ways,
    // and the peers among themselves -- and nothing is counted or dropped.
    let together = joined_router()
        .project_with("    vlan: 20\n", "    vlan: 20\n    isolation: none\n")
        .rules();
    for (from, to) in pairs {
        let rule = format!("iifname \"{from}\" oifname \"{to}\" accept");
        assert!(together.contains(&rule), "{rule} is missing:\n{together}");
    }
    assert!(!together.contains("peer_attempts"), "{together}");
}

/// The office of [`hairpinned`]: `gw` provides `private`, on which the
/// file server `nas` answers SMB to the network, and routes `private` to
/// `external` on HTTPS.
const OFFICE: &str = "name: office\ndomain: home.arpa\nsites:\n  - name: here\n    timezone: \
                      UTC\nnetworks:\n  - name: private\n    range: 192.168.10.0/24\n    \
                      vlan: 20\n    dhcp: 192.168.10.100-192.168.10.200\n  - name: external\n    \
                      internet: exposed\nmachines:\n  - name: gw\n    instances: one\n  - name: \
                      nas\n    instances: one\n";

/// The router's file in [`OFFICE`], its clients routed out to the web.
const GW: &str = "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    role: \
                  provider\n  - network: external\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
                  firewall:\n  routes:\n    - from: private\n      to: external\n      ports: \
                  [tcp/443]\n";

/// The file server's file in [`OFFICE`].
const NAS: &str = "networks:\n  - network: private\n    address: 192.168.10.20\nservices:\n  - \
                   name: files\n    package: samba\n    command: [/usr/sbin/smbd, --foreground]\n    \
                   speaks: [smb]\n    reachable_from: [private]\n";

/// The router of [`OFFICE`], assembled with its file server.
fn hairpinned() -> atomos_config::schema::Config {
    atomos_config::recommended::assembled(
        atomos_config::project::FILE,
        OFFICE,
        &[
            ("gw", "gw.atomos.yaml", GW),
            ("nas", "nas.atomos.yaml", NAS),
        ],
    )
    .unwrap_or_else(|error| panic!("the office assembles: {}", atomos_error::said(&error)))
    .remove(0)
}

#[test]
fn a_client_kept_apart_reaches_a_machine_of_the_project_on_what_it_opens() {
    // Q-492, research network-isolation section 2.1: the one expression of
    // reachability is an opening's `reachable_from`, read project-wide --
    // the router lets one client of `private` through to the file server at
    // its address, on SMB, and on nothing else; the drop of the rest comes
    // after it, so the allowance is reached first.
    let config = hairpinned();
    let written = rules(&common::build_config(&config, &Recording::default()));
    let allowance = "iifname \"private\" oifname \"private\" ip daddr 192.168.10.20 tcp dport 445 \
                     accept";
    let drop = "iifname \"private\" oifname \"private\" update @network.private.peer_attempts { \
                ip saddr counter } drop";
    let (Some(allowed_at), Some(dropped_at)) = (written.find(allowance), written.find(drop)) else {
        panic!("the allowance and the drop:\n{written}");
    };
    assert!(allowed_at < dropped_at, "{written}");
    // Exactly the file server's openings on the network, nothing of the
    // router's own (its input chain answers those) and nothing else.
    let between: Vec<&str> = written
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("iifname \"private\" oifname \"private\" ip "))
        .collect();
    assert_eq!(between, [allowance], "{written}");
}

#[test]
fn nothing_crosses_between_networks_that_no_route_named() {
    // Two networks, no routes: the forward chain has a policy and nothing
    // else. This is the half that goes wrong quietly, so it is asserted on
    // its own rather than as the absence of something in a larger test.
    let baseline = serving(30, false, "external", "").rules();

    // What is written of forwarding at all is the private network's clients
    // to each other, which is the network's own and crosses to no other:
    // dropped, as they are kept apart (Q-492).
    // The resolver's wall names its way out too, on what the machine sends
    // itself, which crosses between no networks, as the loopback does.
    let forwarded: Vec<&str> = baseline
        .lines()
        .map(str::trim)
        .filter(|line| line.contains("oifname"))
        .filter(|line| !line.starts_with("meta skuid ") && !line.starts_with("oifname \"lo\" "))
        .collect();
    assert_eq!(
        forwarded,
        [
            "iifname \"private\" oifname \"private\" update @network.private.peer_attempts { ip \
             saddr counter } drop"
        ],
        "{baseline}"
    );
    assert!(
        !baseline.contains("masquerade"),
        "and nothing is translated for a route nobody asked for:\n{baseline}"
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
fn a_route_is_from_a_network_to_a_network_and_tells_nothing_inside_them_apart() {
    // The owner's decision of 2026-12-16: segmentation is network to
    // network. No rule of the forward chain matches a source or a hardware
    // address inside a network -- every client of it takes the route alike.
    let baseline = router().rules();
    let forward = baseline
        .split_once("chain forward")
        .expect("there is one")
        .1;
    for line in forward
        .lines()
        .filter(|line| line.contains("iifname \"private\" oifname \"external\""))
    {
        assert!(!line.contains(" saddr "), "{line}");
    }
    assert!(!baseline.contains("ether_addr . ipv4_addr"), "{baseline}");
}

#[test]
fn a_route_that_names_ports_carries_those_and_nothing_else() {
    let baseline = router().rules();

    assert!(baseline.contains("tcp dport { 443 } accept"), "{baseline}");
    assert!(baseline.contains("udp dport { 123 } accept"), "{baseline}");
    // The resolver's wall holds both protocols to port 53 of what the
    // machine sends itself, which is no route's.
    assert!(
        !baseline
            .lines()
            .any(|line| line.contains("meta l4proto { tcp, udp }") && !line.contains("meta skuid ")),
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
        .and_then(|forward| forward.split("chain output").next())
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
fn a_route_s_rate_is_one_named_limit_each_way_that_its_rules_share() {
    let baseline = router().rules();

    for rule in [
        // The route's own, as a limit the entry's rules share (Q-095): TCP
        // and UDP through one ceiling, what the network sends one way and the
        // replies to what it began the other (Q-124).
        "limit route.private.external.egress {\n\t\trate over 1000/second\n\t}",
        "limit route.private.external.ingress {\n\t\trate over 1000/second\n\t}",
        "iifname \"private\" oifname \"external\" tcp dport { 443 } \
         limit name \"route.private.external.egress\" drop",
        "iifname \"private\" oifname \"external\" udp dport { 123 } \
         limit name \"route.private.external.egress\" drop",
        "iifname \"external\" oifname \"private\" ct direction reply meta l4proto udp ct \
         original proto-dst { 123 } limit name \"route.private.external.ingress\" drop",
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
        "limit route.private.external.ingress {\n\t\trate over 10 mbytes/second\n\t}",
        "limit route.private.external.egress {\n\t\trate over 1 mbytes/second\n\t}",
    ] {
        assert!(apart.contains(limit), "{limit} is missing:\n{apart}");
    }
    let back_only = rules(&Case::build(
        &router().machine_with("rate: 1000/s", "download: 10MiB/s"),
        &sandbox,
    ));
    assert!(back_only.contains("route.private.external.ingress"));
    assert!(
        !back_only.contains("route.private.external.egress"),
        "{back_only}"
    );
}

#[test]
fn an_open_route_counts_its_whole_network_each_way() {
    // What the network sends to the other, and every reply to a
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
fn the_image_and_the_start_say_the_least_table_in_one_form() {
    // Two writers say the connection table's size: the build, the image's
    // least size, by the kernel parameters' one rendering; and
    // atomos-connection-table, at every start under /run, for the table it
    // sizes. For the least table both give the same two lines, in the same
    // order -- the order of their keys -- whichever systemd-sysctl applies
    // last.
    let image = Case::build(&router(), &Recording::default());
    let parameters = |text: &str| -> Vec<String> {
        text.lines()
            .filter(|line| line.starts_with("net.netfilter."))
            .map(str::to_owned)
            .collect()
    };
    let least = String::from_utf8(
        image
            .read("/etc/sysctl.d/80-atomos-connections.conf")
            .expect("written")
            .to_vec(),
    )
    .expect("text");
    let started = atomos_connection_table::Table {
        share: 6,
        memory: 0,
        entries: atomos_connection_table::LEAST,
    }
    .settings();
    assert_eq!(
        parameters(&started),
        [
            "net.netfilter.nf_conntrack_buckets = 131072",
            "net.netfilter.nf_conntrack_max = 131072"
        ],
        "{started}"
    );
    assert_eq!(parameters(&least), parameters(&started), "{least}");
}

#[test]
fn every_client_has_the_same_ceilings_in_a_table_the_image_sizes() {
    // Q-156, Q-196: a sixteenth of the connection table at once, and 256 new
    // ones a second, for every client alike -- none is told apart from
    // another by anything the firewall can hold.
    let image = Case::build(&router(), &Recording::default());
    let everyone = rules(&image);
    for line in [
        "# Every client: ",
        "ct state new add @atomos_concurrent { ip saddr ct count over 8192 } counter drop",
        "ct state new add @atomos_new { ip saddr limit rate over 256/second burst 1024 packets } \
         counter drop",
    ] {
        assert!(everyone.contains(line), "{line}\n{everyone}");
    }
    assert_eq!(everyone.matches("add @atomos_").count(), 2, "{everyone}");
    // And the table it is a share of, sized by the image, with its module
    // loaded before the setting is applied.
    let text = |path: &str| String::from_utf8(image.read(path).expect("written").to_vec());
    // A router carries other machines' connections: the table is a share
    // of its memory, which atomos-connection-table works out at every
    // start under /run, and the image says the least size alone, which
    // the start's follows -- nothing else to the tracker, with no SYN proxy
    // to answer.
    let least = text("/etc/sysctl.d/80-atomos-connections.conf").expect("text");
    assert!(
        least.ends_with(
            "instead.\nnet.netfilter.nf_conntrack_buckets = 131072\n\
             net.netfilter.nf_conntrack_max = 131072\n"
        ),
        "{least}"
    );
    let share = text("/etc/atomos/connection-share").expect("text");
    assert!(share.ends_with("\n6\n"), "{share}");
    let loaded = text("/etc/modules-load.d/atomos-conntrack.conf").expect("text");
    assert!(loaded.ends_with("\nnf_conntrack\n"), "{loaded}");
}

/// The router, its private network saying `lines` of its own in the
/// project file: a rate, its ceilings (roadmap M5.64).
fn router_whose_private_says(lines: &str) -> Case {
    router().project_with("    vlan: 20\n", &format!("    vlan: 20\n{lines}"))
}

#[test]
fn a_network_s_rate_is_one_bucket_each_way_over_every_route_from_it() {
    // What the network's clients start, whichever route it takes, counted
    // in one named limit each way -- through each of the route's own
    // clauses, so that a port no route carries is not the network's to
    // count; beside the route's own limit, each on its own.
    let written = router_whose_private_says("    upload: 2MiB/s\n    download: 20MiB/s\n").rules();
    for rule in [
        "limit network.private.egress {\n\t\trate over 2 mbytes/second\n\t}",
        "limit network.private.ingress {\n\t\trate over 20 mbytes/second\n\t}",
        "iifname \"private\" oifname \"external\" tcp dport { 443 } \
         limit name \"network.private.egress\" drop\t# what private starts, together, egress",
        "iifname \"private\" oifname \"external\" udp dport { 123 } \
         limit name \"network.private.egress\" drop",
        "iifname \"external\" oifname \"private\" ct direction reply meta l4proto tcp ct \
         original proto-dst { 443 } limit name \"network.private.ingress\" drop",
        // The route's own stays, a level of its own.
        "iifname \"private\" oifname \"external\" tcp dport { 443 } \
         limit name \"route.private.external.egress\" drop",
    ] {
        assert!(written.contains(rule), "{rule} is missing:\n{written}");
    }
    // Above the state check, as every limit is.
    let forward = written.split_once("chain forward").expect("there is one").1;
    let network = forward.find("limit name \"network.").expect("counted");
    let state = forward
        .find("ct state established,related accept")
        .expect("the state check");
    assert!(network < state, "{forward}");

    // Beside a wire, its WireGuard peers are its clients: what they start
    // goes through the same bucket.
    let joined = joined_router()
        .project_with("    vlan: 20\n", "    vlan: 20\n    rate: 5MiB/s\n")
        .rules();
    for rule in [
        "iifname \"private-wg\" oifname \"external\" tcp dport { 443 } \
         limit name \"network.private.egress\" drop",
        "iifname \"external\" oifname \"private-wg\" ct direction reply meta l4proto tcp ct \
         original proto-dst { 443 } limit name \"network.private.ingress\" drop",
    ] {
        assert!(joined.contains(rule), "{rule} is missing:\n{joined}");
    }
    assert_eq!(
        joined.matches("limit network.private.").count(),
        2,
        "{joined}"
    );

    // A way left out is not held: nothing counts through a limit of it.
    let back_only = router_whose_private_says("    download: 20MiB/s\n").rules();
    assert!(
        back_only.contains("limit name \"network.private.ingress\" drop"),
        "{back_only}"
    );
    assert!(!back_only.contains("network.private.egress"), "{back_only}");
}

#[test]
fn a_network_s_ceilings_hold_its_clients_and_everyone_s_holds_the_rest() {
    // Q-156's successor: the network says another share for all of its
    // clients, counted in sets of its own, told apart by the interface
    // they arrive on; everyone's ceilings leave them out.
    let written =
        router_whose_private_says("    connections:\n      concurrent: 512\n      new: 32/s\n")
            .rules();
    for line in [
        "\tset network.private.concurrent {\n\t\ttype ipv4_addr\n\t\tsize 65535\n\t\tflags \
         dynamic\n\t}",
        // Collected every tenth of its timeout, not every second.
        "\tset network.private.new {\n\t\ttype ipv4_addr\n\t\tsize 65535\n\t\tflags \
         dynamic,timeout\n\t\ttimeout 1m\n\t\tgc-interval 6s\n\t}",
        "# Each client of private: 512 forwarded connections at once.",
        "ct state new iifname \"private\" add @network.private.concurrent { ip saddr ct count \
         over 512 } counter drop",
        // Four seconds' worth at once, as everyone's is.
        "ct state new iifname \"private\" add @network.private.new { ip saddr limit rate over \
         32/second burst 128 packets } counter drop",
        "# Every client no network gives its own: 8192",
        "ct state new iifname != \"private\" add @atomos_concurrent { ip saddr ct count over \
         8192 } counter drop",
        "ct state new iifname != \"private\" add @atomos_new { ip saddr limit rate over \
         256/second burst 1024 packets } counter drop",
    ] {
        assert!(written.contains(line), "{line}\n{written}");
    }

    // One of the two said: the other stays everyone's for its clients too.
    let new_only = router_whose_private_says("    connections:\n      new: 32/s\n").rules();
    assert!(
        new_only.contains(
            "ct state new add @atomos_concurrent { ip saddr ct count over 8192 } counter drop"
        ),
        "{new_only}"
    );
    assert!(
        !new_only.contains("network.private.concurrent"),
        "{new_only}"
    );

    // Beside a wire, the tunnel's peers are the network's clients.
    let joined = joined_router()
        .project_with(
            "    vlan: 20\n",
            "    vlan: 20\n    connections:\n      concurrent: 512\n",
        )
        .rules();
    for line in [
        "ct state new iifname { \"private\", \"private-wg\" } add @network.private.concurrent { \
         ip saddr ct count over 512 } counter drop",
        "ct state new iifname != { \"private\", \"private-wg\" } add @atomos_concurrent { ip \
         saddr ct count over 8192 } counter drop",
    ] {
        assert!(joined.contains(line), "{line}\n{joined}");
    }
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
        "networks:\n  - network: home\nusers:\n  - name: nick\n    service: false\nssh:\n  reachable_from: [home]\n  \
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
            "Configure firewall (nftables): deny by default, 6 openings, 1 forwarding route",
        ),
    ] {
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        assert_eq!(
            plan::steps_of(&plan, atomos_modules::firewall::ID)[0]
                .step
                .summary,
            summary
        );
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
            "    service: false\n",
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
    // Its guard counts what a datagram carries, a handshake's initiation
    // (message type 1, three reserved zeros): an untracked datagram is no
    // new connection, and the tunnel's data is never counted. From an
    // address WireGuard has not answered; one it has is counted on the
    // answers (attack-r9-1).
    assert!(
        baseline.contains(
            "iifname \"external\" udp dport 51821 @th,64,32 0x1000000 ip saddr != \
             @wireguard.vpn.answered update @wireguard.vpn { ip saddr limit rate over 60/second \
             burst 256 packets } drop"
        ),
        "{baseline}"
    );
    assert!(!baseline.contains("dport 51821 ct state new"), "{baseline}");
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
fn a_wireguard_port_counts_an_answered_sender_on_what_it_answers() {
    // Verifies: REQ-FIREWALL-210, STD-SEC-53
    // attack-r9-1: a sender WireGuard has answered is counted on the
    // answers, never on what anybody sends in its name; one never answered
    // on what it sends. Technique: equivalence classes of the access's
    // rules, by family and by what WireGuard sends. Oracle: the protocol's
    // message types (whitepaper section 5.4: 1 an initiation, 2 a
    // response), and the access's one peer.
    let baseline = tunnelled().rules();
    for rule in [
        // The answers, counted per address they go to and dropped over
        // the port's own ceiling; then the address recorded as answered,
        // as it is by an initiation of WireGuard's own.
        "\t\tudp sport 51821 @th,64,32 0x2000000 update @wireguard.vpn.answers { ip daddr limit \
         rate over 60/second burst 256 packets } drop\t# handshakes with one address, answered\n",
        "\t\tudp sport 51821 @th,64,32 0x2000000 update @wireguard.vpn.answered { ip daddr }\n",
        "\t\tudp sport 51821 @th,64,32 0x1000000 update @wireguard.vpn.answered { ip daddr }\n",
        // Sized for its one peer at 64 addresses, kept a week.
        "\tset wireguard.vpn.answered {\n\t\ttype ipv4_addr\n\t\tsize 64\n\t\tflags \
         dynamic,timeout\n\t\ttimeout 7d\n",
    ] {
        assert!(baseline.contains(rule), "{rule:?} is missing:\n{baseline}");
    }
    // IPv6 is on no network of this access's (A-6): nothing of it counted
    // or recorded, no set of it.
    assert!(!baseline.contains("wireguard.vpn.6"), "{baseline}");
    // In the output chain, which what WireGuard sends passes.
    let output = baseline
        .find("type filter hook output priority filter;")
        .expect("the output chain");
    let answers = baseline
        .find("update @wireguard.vpn.answers")
        .expect("the answers counted");
    assert!(output < answers, "{baseline}");
}

#[test]
fn a_machine_that_serves_nothing_and_offers_nothing_opens_nothing() {
    let sandbox = Recording::default();
    let baseline = rules(&build("", &sandbox));
    // No interface named in a rule; IPv6's boundary asks the set of links,
    // which is empty.
    assert!(!baseline.contains("iifname \""), "{baseline}");
    assert!(
        baseline.contains("\tset ipv6.links {\n\t\ttype ifname\n\t\tflags constant\n\t}\n"),
        "{baseline}"
    );
    // No port accepted, and nothing with a reason: no link may take IPv6
    // here, and so nothing of IPv6's is written past the boundary, not its
    // essentials of a host either (REQ-FIREWALL-159).
    assert!(
        !baseline.lines().any(|line| line.contains("accept\t#")),
        "{baseline}"
    );
    assert!(!baseline.contains("icmpv6"), "{baseline}");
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
                 provider\n  - network: lab\n    role: provider\nusers:\n  - name: nick\n    service: false\nssh:\n  \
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
    use atomos_modulekit::module::Legacy as _;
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
            atomos_modules::firewall::ID,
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
        // Over TCP by connection, once its handshake completed, as every TCP
        // ceiling: a question is a handshake and several packets.
        "iifname \"private\" tcp dport 53 meta nfproto ipv4 ct state established ct direction original ct expiration > 1m ct mark & 0x40000000 == 0x00000000 ct mark set ct mark | 0x40000000 update @served.dns_tcp.private { ip saddr limit rate over 200/second burst 100 packets } ct mark set ct mark | 0x80000000 reject with tcp reset",
        "iifname \"private\" udp dport 123 update @served.ntp.private { ip saddr limit rate over 60/minute burst 8 packets } drop",
    ] {
        assert!(baseline.contains(rule), "{rule} is missing:\n{baseline}");
    }
}

#[test]
fn a_client_with_no_address_yet_is_counted_by_its_hardware() {
    // A DHCP discover comes from 0.0.0.0, so counting by address would put
    // every client in the world into one bucket -- and the first machine to
    // misbehave would take the address service away from the whole network.
    let baseline = serving(130, true, "wan", "").rules();

    assert!(
        baseline.contains(
            "udp dport 67 update @served.dhcp.private { ether saddr limit rate over 60/minute burst 5 packets } drop"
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
    // A limit on what is logged -- the resolver's wall says ten a second
    // at most -- keeps nobody out, and is no guard.
    let guards: Vec<&str> = baseline
        .lines()
        .filter(|line| {
            line.contains("dport") && line.contains("limit rate") && !line.contains(" log prefix ")
        })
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
}

#[test]
fn the_receiver_s_ipv6_senders_are_counted_by_their_64_where_ipv6_is_on() {
    // Decision 0098, the review of 2026-12-16 (M2): the receiver's socket
    // takes four connections from one address, and one host may take any
    // number of addresses of its /64 -- each of them would be another
    // share. Where IPv6 is on, on a network the machine joins (A-6), its
    // IPv6 senders are counted by the /64, where every other opening counts
    // an address; over IPv4 by the address, as everywhere.
    let (project, machine) = common::RELEASE_PAGE;
    let mut config = common::on(project, machine);
    // A vault that opens at boot, which the receiver's key is kept in: the
    // router's, as the file of a machine that publishes would write it.
    config.vault = router().config().vault;
    config.published = Some(atomos_config::schema::update::Published {
        project: "home".to_owned(),
        at: atomos_config::error::Location { line: 1, column: 1 },
        administrators: Vec::new(),
        brake: atomos_brake::limits::Limits::default(),
        entries: atomos_brake::kept::Kept::default(),
        standing: None,
    });
    // The network versions are pushed from, as the machine's file writes it.
    config.updates = atomos_config::project::image(
        "laptop.atomos.yaml",
        "updates: { reachable_from: [home] }\n",
    )
    .expect("it reads")
    .updates;
    assert_eq!(config.pushed_from(), ["home"]);
    assert_eq!(atomos_config::ipv6::networks(&config), ["home"]);
    let baseline = rules(&common::build_config(&config, &Recording::default()));
    for guard in [
        "iifname \"home\" tcp dport 7443 meta nfproto ipv4 ct state established ct direction \
         original ct expiration > 1m ct mark & 0x40000000 == 0x00000000 ct mark set ct mark | \
         0x40000000 update @receive.home { ip saddr limit rate over 30/minute burst 5 packets } \
         ct mark set ct mark | 0x80000000 reject with tcp reset",
        "iifname \"home\" tcp dport 7443 meta nfproto ipv6 ct state established ct direction \
         original ct expiration > 1m ct mark & 0x40000000 == 0x00000000 ct mark set ct mark | \
         0x40000000 update @receive.home.6 { ip6 saddr and ffff:ffff:ffff:ffff:: limit rate \
         over 30/minute burst 5 packets } ct mark set ct mark | 0x80000000 reject with tcp \
         reset\t# the same over IPv6, per /64, as one host may take any number of addresses of it",
        "update @receive.home.6.seen { ip6 saddr and ffff:ffff:ffff:ffff:: }",
        // And the page's, on the same network, by the address.
        "update @service.releases.tcp80.home.6 { ip6 saddr limit rate over",
    ] {
        assert!(baseline.contains(guard), "{guard}:\n{baseline}");
    }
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
    // Verifies: REQ-FIREWALL-223, STD-SEC-53
    let baseline = serving(
        140,
        false,
        "wan",
        "users:\n  - name: nick\n    service: false\nssh:\n  reachable_from: [private]\n  users:\n    - user: nick\n      \
         keys:\n        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEx nick@x\n",
    )
    .rules();

    // TCP: what a flood looks like is connections, and counting packets would
    // put a ceiling on a transfer somebody wanted.
    assert!(
        baseline.contains(
            "tcp dport 22 meta nfproto ipv4 ct state established ct direction original ct \
             expiration > 1m ct mark & 0x40000000 == 0x00000000 ct mark set ct mark | 0x40000000 \
             update @ssh.private"
        ),
        "{baseline}"
    );
    // Over the ceiling refused whole (review 1 of attack-r9-1, decision
    // 2): the packet answered with a reset, which closes the tracker's
    // entry, and every later packet of the connection dropped first --
    // never only dropped, which would leave the entry an established
    // connection's days.
    let refused = "iifname \"private\" tcp dport 22 ct mark & 0x80000000 == 0x80000000 drop";
    let counted = "iifname \"private\" tcp dport 22 meta nfproto ipv4 ct state established";
    assert!(
        baseline
            .find(refused)
            .zip(baseline.find(counted))
            .is_some_and(|(refused, counted)| refused < counted)
            && baseline.contains(
                "update @ssh.private { ip saddr limit rate over 30/minute burst 5 packets } ct mark \
                 set ct mark | 0x80000000 reject with tcp reset\t#"
            ),
        "{baseline}"
    );
    // And beside the connections, the handshakes each address begins, a
    // guard of the connection table that no client meets (attack-r9-1):
    // counted at the SYN, before the connection, in sets of their own; a
    // SYN past it marked, said with its address and counted, then dropped.
    let begun = "iifname \"private\" tcp dport 22 ct state new update @ssh.private.begun { ip \
                 saddr limit rate over 68/second burst 1024 packets } ct mark set ct mark | \
                 0x20000000\t#";
    let said = "iifname \"private\" tcp dport 22 ct mark & 0x20000000 == 0x20000000 limit rate \
                10/second burst 20 packets log prefix \"atomos-forged private tcp/22: \" level warn";
    let dropped = "iifname \"private\" tcp dport 22 ct mark & 0x20000000 == 0x20000000 counter \
                   name \"forged.ssh.private\" drop";
    let positions: Vec<usize> = [begun, said, dropped, refused]
        .iter()
        .map(|rule| baseline.find(rule).unwrap_or(usize::MAX))
        .collect();
    assert!(
        positions.windows(2).all(|pair| pair[0] < pair[1]) && positions[3] != usize::MAX,
        "{positions:?}\n{baseline}"
    );
    // Over IPv4 alone: IPv6 is on no network of this machine's (A-6).
    assert!(
        baseline.contains("\tset ssh.private.begun {\n\t\ttype ipv4_addr\n")
            && !baseline.contains("ssh.private.6.begun")
            && baseline.contains("\tcounter forged.ssh.private {\n\t}\n"),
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
    let apart = rules(&Case::build(
        &router().machine_with(
            "rate: 1000/s",
            "download: 10MiB/s\n      upload: 500KiB/min",
        ),
        &sandbox,
    ));
    let alike = rules(&Case::build(
        &router().machine_with("rate: 1000/s", "rate: 4096B/s"),
        &sandbox,
    ));

    for (baseline, rule) in [
        (&apart, "\t\trate over 10 mbytes/second\n"),
        (&apart, "\t\trate over 500 kbytes/minute\n"),
        (&alike, "\t\trate over 4 kbytes/second\n"),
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
/// comes up with a firewall ([§7](../../../CONTRIBUTING.md)) -- Debian's, as
/// the image installs it, pinned and laid over the machine's own (decision
/// 0077).
///
/// `#[ignore]`d because it needs the pinned environment laid out: an oracle
/// that failed where it is absent would make it a dependency of the suite,
/// which is what §3 moved it out of. The `mechanism` stage lays it out and
/// runs it.
///
/// `nft --check` still talks to the kernel, so it wants `CAP_NET_ADMIN`;
/// `unshare --map-root-user --net --mount` gives it a network namespace of its
/// own and the environment's `/usr` and `/etc` over the machine's, and
/// nothing else, which is the unprivileged way to let it look.
#[test]
#[ignore = "an oracle: needs the pinned nft, and unshare, and the mechanism stage runs it"]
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
                "users:\n  - name: nick\n    service: false\nssh:\n  reachable_from: [private]\n  users:\n    \
                 - user: nick\n      keys:\n        - ssh-ed25519 \
                 AAAAC3NzaC1lZDI1NTE5AAAAIEx nick@x\n",
            ),
        ),
        ("a gateway with a WireGuard network of its own", tunnelled()),
        (
            "a router whose private network WireGuard peers join",
            joined_router(),
        ),
        ("a router, with ports, a limit and translation", router()),
        (
            "a router whose way out is a PPPoE session",
            dialling_router(),
        ),
        (
            "a router whose limits are in bytes, each way apart",
            router().machine_with(
                "rate: 1000/s",
                "download: 10MiB/s\n      upload: 500KiB/min",
            ),
        ),
        (
            "a rate held one way, the other left out",
            router().machine_with("rate: 1000/s", "upload: 100/min"),
        ),
        (
            "a route that names no port",
            router().machine_with("      ports: [tcp/443, udp/123]\n", ""),
        ),
        (
            "a network with a rate each way and ceilings of its own",
            router_whose_private_says(
                "    upload: 2MiB/s\n    download: 20MiB/s\n    connections:\n      \
                 concurrent: 512\n      new: 32/s\n",
            ),
        ),
        (
            "a network joined by WireGuard peers, with a rate and ceilings of its own",
            joined_router().project_with(
                "    vlan: 20\n",
                "    vlan: 20\n    rate: 1000/s\n    connections:\n      concurrent: 64\n",
            ),
        ),
        (
            "network names of a hyphen, a digit and fifteen characters",
            longest_names(router()),
        ),
        (
            "a WireGuard interface beside a wire of such a name, its own cut to fifteen",
            longest_names(joined_router()),
        ),
    ] {
        nftables_accepts(what, &case.rules());
    }
    nftables_accepts(
        "an end of a link between sites",
        &rules(&common::built_assembled(common::linked_router()).image),
    );
    nftables_accepts(
        "a desktop machine",
        &rules(&build(DESKTOP, &Recording::default())),
    );
}

/// A desktop session for Ada.
const DESKTOP: &str = "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
                       users: [ada]\n";

/// Requirement: the scan service's browse is answered through the ruleset
/// where the machine runs the service (`atomos_config::schema::desktop::scans`)
/// and nowhere else -- so not on a desktop machine while the Desktop root
/// does not take it, until its reach is held to the scanners a browse found
/// -- and a machine without a desktop lets in no answer of multicast DNS
/// (decision 0224, roadmap M22.96 and M22.130). What the browse's sets and
/// rules are, and what they let in, is the module's own tests'. Technique:
/// equivalence partitioning, a desktop machine and one without a desktop.
/// Oracle: the table of programs.
#[test]
fn the_scan_service_s_browse_is_in_the_ruleset_where_the_machine_runs_it() {
    let runs = atomos_config::schema::desktop::scans(&common::alone(DESKTOP));
    assert!(!runs, "not carried until its reach is held (M22.130)");
    let written = rules(&build(DESKTOP, &Recording::default()));
    assert_eq!(written.contains("@scans.asked"), runs, "{written}");
    let bare = rules(&build("", &Recording::default()));
    assert!(!bare.contains("5353"), "{bare}");
}

#[test]
fn a_link_s_networks_cross_it_both_ways_and_its_other_end_asks_whether_it_carries() {
    // Q-274: Berlin's router, an end of the link `ber-ham`, whose other end
    // runs 192.168.20.0/24 at 192.168.20.1.
    let written = rules(&common::built_assembled(common::linked_router()).image);
    for line in [
        // Its port, the one `ber-ham` leads to, from its public network,
        // counted as an access's is.
        "iifname \"uplink-ber\" udp dport 64505 accept\t# WireGuard link ber-ham to \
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

/// Verifies: REQ-CLUSTER-322. The sites' agreement group's client and
/// peer ports, on a router that holds its site's seat laid, opened to the
/// other seat alone -- from its address, which reaches this router over the
/// link -- and to nobody else, beside etcd, its units and, on the
/// member's seat, its promotion's; a project
/// without a plane has no group and opens neither. And today, the one
/// switch off (`atomos_config::project::sitesgroup::LAID`), the same seat
/// lays nothing: no etcd, no unit, no port -- an image carries nothing
/// that cannot start until the members' certificates are issued.
/// Technique: decision table (a plane laid, a plane as assembled, none).
/// Oracle: decision 0081 as amended 2026-12-31 (the brief's item 3) and
/// the coordinator's ruling of 2026-12-31.
#[test]
fn the_sites_group_s_ports_are_opened_to_the_other_seats_alone_once_its_seat_is_laid() {
    let planed = common::linked_router_planed("plane: gw-hamburg\n");
    let seat = planed
        .sites_group
        .as_ref()
        .expect("a seat where the project has a plane");
    assert!(!seat.laid, "laid by the one switch alone");
    let today = common::built_assembled(planed.clone());
    assert!(!rules(&today.image).contains("2385, 2386"));
    for path in [
        atomos_modules::sitesgroup::PATH,
        "/etc/systemd/system/atomos-sites-member.service",
        "/etc/systemd/system/atomos-sites-anchor.service",
        "/etc/systemd/system/atomos-sites-start.service",
        "/etc/systemd/system/atomos-sites-promote.service",
        atomos_node::sites::SETTINGS,
    ] {
        assert!(today.image.entry(path).is_none(), "{path} laid");
    }
    // The switch on, as the block that issues the certificates turns it.
    let mut laid = planed;
    if let Some(seat) = laid.sites_group.as_mut() {
        seat.laid = true;
    }
    let built = common::built_assembled(laid);
    let written = rules(&built.image);
    let rule = "ip saddr { 192.168.20.1 } tcp dport { 2385, 2386 } accept";
    assert!(written.contains(rule), "{rule:?} in:\n{written}");
    assert_eq!(
        written.matches("dport { 2385, 2386 }").count(),
        1,
        "{written}"
    );
    assert!(
        built
            .image
            .entry(atomos_modules::sitesgroup::PATH)
            .is_some()
    );
    // etcd started by its own unit, from what its start laid, which runs
    // before every start of it.
    let member = built.text("/etc/systemd/system/atomos-sites-member.service");
    for line in [
        "ExecStart=/usr/bin/etcd --name=gw-berlin",
        "EnvironmentFile=/run/atomos-sites-member/start.env",
        "Requires=basic.target atomos-sites-start.service",
    ] {
        assert!(member.contains(line), "{line} in:\n{member}");
    }
    assert!(
        built
            .text("/etc/systemd/system/atomos-sites-start.service")
            .contains("ExecStart=/usr/lib/atomos/atomos-node sites-member start\n")
    );
    // The member's seat promoted once etcd is ready, at each of its
    // starts, and started again while the group holds it.
    assert!(
        member
            .lines()
            .any(|line| line.starts_with("Wants=") && line.contains("atomos-sites-promote.service")),
        "{member}"
    );
    let promote = built.text("/etc/systemd/system/atomos-sites-promote.service");
    for line in [
        "ExecStart=/usr/lib/atomos/atomos-node sites-member promote\n",
        "RestartForceExitStatus=75\n",
    ] {
        assert!(promote.contains(line), "{line} in:\n{promote}");
    }
    assert!(
        promote
            .lines()
            .any(|line| line.starts_with("After=") && line.contains("atomos-sites-member.service")),
        "{promote}"
    );
    let unplaned = rules(&common::built_assembled(common::linked_router()).image);
    assert!(!unplaned.contains("2385, 2386"), "{unplaned}");
}

/// Verifies: REQ-NET-847 (attack-r7-1 item 5, form (b)) -- what a link carries leaves by
/// it alone: the firewall drops a packet to the other site's networks on
/// every other link, sent by this machine and forwarded from a client, the
/// same rule first in the `output` and the `forward` chain, before a
/// conversation's packets are let through. A tunnel not up -- its key not
/// yet answered, its profile down -- leaks nothing by a DHCP lease's route
/// or a way out's default. Technique: equivalence partitioning (sent,
/// forwarded; by the tunnel, by the way out; inside the carried prefix and
/// outside it). Oracle: `atomos_ruleset`'s evaluation of the ruleset as
/// written.
#[test]
fn what_a_link_carries_leaves_by_it_alone_sent_or_forwarded() {
    use atomos_ruleset::evaluation::Fate;

    let written = rules(&common::built_assembled(common::linked_router()).image);
    let rule = "\t\t# What the tunnel ber-ham carries leaves by it alone.\n\t\tip daddr { \
                192.168.20.0/24 } oifname != \"ber-ham\" counter drop\n";
    // Sent, the machine's own addresses are reached by the loopback.
    let sent = "\t\t# What the tunnel ber-ham carries leaves by it alone.\n\t\tip daddr { \
                192.168.20.0/24 } oifname != { \"lo\", \"ber-ham\" } counter drop\n";
    for (hook, rule) in [
        (
            "\t\ttype filter hook forward priority filter; policy drop;\n",
            rule,
        ),
        (
            "\t\ttype filter hook output priority filter; policy accept;\n",
            sent,
        ),
    ] {
        assert!(
            written.contains(&format!("{hook}{rule}")),
            "first after {hook:?}:\n{written}"
        );
    }
    // The one rule of `output` that names the link, which `links:sealed`'s
    // breaker takes out by the name.
    let output = &written[written
        .find("type filter hook output priority filter;")
        .expect("the output chain")..];
    let output = &output[..output.find("\n\t}").expect("its end")];
    assert_eq!(
        output
            .lines()
            .filter(|line| line.contains("\"ber-ham\"") && !line.trim_start().starts_with('#'))
            .count(),
        1,
        "{output}"
    );
    let forward = written.find("hook forward").expect("the forward chain");
    let established = forward
        + written[forward..]
            .find("ct state established,related accept")
            .expect("a conversation's packets");
    assert!(
        forward + written[forward..].find(rule).expect("the rule") < established,
        "{written}"
    );
    let dropped = |fates: &[Fate]| {
        !fates.is_empty() && fates.iter().all(|fate| matches!(fate, Fate::Dropped(_)))
    };
    // Sent by the machine: by the way out, dropped; by the tunnel, through;
    // the internet by the way out, through.
    assert!(dropped(&fates(
        &written,
        None,
        ("uplink-ber", "192.168.20.5")
    )));
    assert!(
        fates(&written, None, ("ber-ham", "192.168.20.5"))
            .iter()
            .all(|fate| *fate == Fate::Accepted)
    );
    assert!(
        fates(&written, None, ("uplink-ber", "9.9.9.9"))
            .iter()
            .all(|fate| *fate == Fate::Accepted)
    );
    // Forwarded from a client of lan-ber: by the way out, dropped, whatever
    // state its conversation is in; by the tunnel, let through.
    let client = Some(("lan-ber", "192.168.10.50"));
    assert!(dropped(&fates(
        &written,
        client,
        ("uplink-ber", "192.168.20.5")
    )));
    assert!(fates(&written, client, ("ber-ham", "192.168.20.5")).contains(&Fate::Accepted));
    // A network of its own carries the machine's own address on it: what
    // the machine sends there reaches itself by the loopback, and a peer
    // by the tunnel alone.
    let own = tunnelled().rules();
    let looped = fates(&own, None, ("lo", "10.99.0.1"));
    assert!(
        looped.iter().all(|fate| *fate == Fate::Accepted),
        "{looped:?}\n{own}"
    );
    assert!(
        fates(&own, None, ("vpn", "10.99.0.2"))
            .iter()
            .all(|fate| *fate == Fate::Accepted)
    );
    assert!(dropped(&fates(&own, None, ("external", "10.99.0.2"))));
}

/// What becomes of a packet to `address` leaving by `leaving` under
/// `ruleset`, as `atomos_ruleset`'s evaluation says it: sent by the machine
/// where `from` is none, else forwarded from `from`'s interface and source;
/// every fate it may meet in any state of its conversation, below every
/// limit, sent from port 50000, which the loopback reserves to no account.
fn fates(
    ruleset: &str,
    from: Option<(&str, &str)>,
    (leaving, address): (&str, &str),
) -> Vec<atomos_ruleset::evaluation::Fate> {
    use atomos_ruleset::evaluation::{Evaluation, Included, Load};
    use atomos_ruleset::rules::{self, Interval, families, protocols};
    use atomos_ruleset::space::{Boundaries, Dimension, NO_INTERFACE, destination, reverse_path};

    let at = |text: &str| -> Interval {
        Interval::of(u32::from(text.parse::<std::net::Ipv4Addr>().expect("an address")).into())
    };
    let (arriving, source) = from.unwrap_or(("", "192.168.10.1"));
    let mut names = vec![leaving.to_owned()];
    names.extend(from.map(|(interface, _)| interface.to_owned()));
    let read = rules::read(ruleset).expect("the ruleset reads");
    let evaluation = Evaluation::new(
        &read,
        &[] as &[(&str, Included<'_>)],
        &[],
        &Boundaries {
            accounts: Vec::new(),
            names,
            intervals: vec![
                (Dimension::Ipv4Source, at(source)),
                (Dimension::Ipv4Destination, at(address)),
                (Dimension::Protocol, Interval::of(protocols::UDP)),
                (Dimension::SourcePort, Interval::of(50000)),
                (Dimension::DestinationPort, Interval::of(443)),
                (Dimension::OriginalDestinationPort, Interval::of(443)),
            ],
        },
    )
    .expect("the evaluation models the ruleset");
    let space = evaluation.space();
    let point = |dimension, value: u128| space.covering(dimension, &[Interval::of(value)]);
    let arrived = if from.is_some() {
        space.matching(arriving)
    } else {
        space.only(Dimension::InputInterface, NO_INTERFACE)
    };
    let class = space
        .everything()
        .narrowed(Dimension::InputInterface, &arrived)
        .expect("of one space")
        .narrowed(Dimension::OutputInterface, &space.matching(leaving))
        .expect("of one space")
        .narrowed(
            Dimension::Destination,
            &point(Dimension::Destination, destination::REMOTE),
        )
        .expect("of one space")
        .narrowed(Dimension::Family, &point(Dimension::Family, families::IPV4))
        .expect("of one space")
        .narrowed(Dimension::Flags, &point(Dimension::Flags, 0))
        .expect("of one space")
        .narrowed(Dimension::Direction, &point(Dimension::Direction, 0))
        .expect("of one space")
        .narrowed(
            Dimension::ReversePath,
            &point(Dimension::ReversePath, reverse_path::STRICT),
        )
        .expect("of one space")
        .narrowed(Dimension::Source, &point(Dimension::Source, 1))
        .expect("of one space")
        .narrowed(Dimension::Fragment, &point(Dimension::Fragment, 0))
        .expect("of one space")
        .narrowed(
            Dimension::Protocol,
            &point(Dimension::Protocol, protocols::UDP),
        )
        .expect("of one space")
        .narrowed(Dimension::SourcePort, &point(Dimension::SourcePort, 50000))
        .expect("of one space")
        .narrowed(
            Dimension::DestinationPort,
            &point(Dimension::DestinationPort, 443),
        )
        .expect("of one space")
        .narrowed(
            Dimension::OriginalDestinationPort,
            &point(Dimension::OriginalDestinationPort, 443),
        )
        .expect("of one space")
        .narrowed(
            Dimension::Ipv4Source,
            &space.covering(Dimension::Ipv4Source, &[at(source)]),
        )
        .expect("of one space")
        .narrowed(
            Dimension::Ipv4Destination,
            &space.covering(Dimension::Ipv4Destination, &[at(address)]),
        )
        .expect("of one space");
    assert!(!class.is_empty(), "a packet to evaluate");
    let outcomes = if from.is_some() {
        evaluation.arriving(&class, Load::Within)
    } else {
        evaluation.sending(&class, Load::Within)
    }
    .expect("a class of the evaluation's space");
    outcomes.into_iter().map(|outcome| outcome.fate).collect()
}

/// That nftables, Debian's pinned (decision 0077), asked to check `written`,
/// takes it.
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

    let asked = atomos_testkit::run::command("unshare")
        .args(["--map-root-user", "--net", "--mount", "sh", "-c"])
        // By its full path: nft lives in /usr/sbin, which a user's PATH
        // need not carry -- the environment's, laid over the machine's.
        .arg(format!(
            "{}; exec /usr/sbin/nft --check --file \"$1\"",
            atomos_testkit::oracle::laid_over()
        ))
        .arg("sh")
        .arg(path)
        .output()
        .expect("unshare runs");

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
/// answers: the ruleset loaded, the wires made and the echo sent by Debian's
/// `nft`, `ip` and `ping`, pinned and laid over the machine's (decision
/// 0077).
#[test]
#[ignore = "an oracle: needs the pinned nft, ip, ping and python3, and nsenter and unshare, and the mechanism stage runs it"]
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
        // The pipes its steps say they are ready through, in a directory
        // the test removes however the script ends.
        let pipes = tempfile::Builder::new()
            .prefix("firewall-behaviour-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        let asked = atomos_testkit::run::command("timeout")
            .args([
                "60",
                "unshare",
                "--map-root-user",
                "--net",
                "--mount",
                "sh",
                "-c",
            ])
            .arg(common::oracle::laid_over_then_script())
            .arg(script)
            .arg(temporary.path())
            .arg(mode)
            .arg(pipes.path())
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
    // long as its entry lasts, and no longer: here four seconds of the ten
    // minutes -- room for two programs to start on a loaded machine before
    // the first question -- and a question after them is answered.
    let declared = "set served.dns.private.seen {\n\t\ttype ipv4_addr\n\t\tsize 65535\n\t\t\
                    flags dynamic,timeout\n\t\ttimeout 10m\n\t\tgc-interval 1m\n\t}";
    assert!(written.contains(declared), "{written}");
    let full = written.replace(
        declared,
        "set served.dns.private.seen {\n\t\ttype ipv4_addr\n\t\tsize 1\n\t\t\
         flags dynamic,timeout\n\t\ttimeout 4s\n\t\telements = { 10.9.9.9 }\n\t}",
    );
    let said = asked(&full, "expiring");
    assert!(
        said.contains("full udp/53: no answer") && said.contains("expired udp/53: b'answer'"),
        "{said}"
    );
}

/// Whether clients kept apart are apart, where what one sends another
/// reaches the router, is a question of what a packet meets, which no
/// ruleset's text answers (Q-492): two clients and the file server of
/// [`hairpinned`], each on a port of a switch that keeps its ports apart, the
/// router's interface on the one port that is not and answering for every
/// address there, which brings a client's traffic to a peer to it (the
/// scaffold's, standing for a peer beside a wire, and for a wire once its
/// wiring is known, M5.74) -- the network namespaces of a user namespace of
/// the test's own -- and the router's ruleset loaded. The oracle is the
/// specification: a client reaches the server's opening and nothing else of
/// it, never the other client, and is counted for trying; with the
/// isolation claim's own breaker run on the loaded ruleset -- the accept of
/// the network's clients together, put ahead of the drop -- it reaches the
/// other client through the router.
#[test]
#[ignore = "an oracle: needs the pinned nft, ip and python3, and nsenter and unshare, and the mechanism stage runs it"]
fn a_client_kept_apart_reaches_through_the_router_only_what_a_machine_opens() {
    let written = rules(&common::build_config(&hairpinned(), &Recording::default()));
    let asked = |ruleset: &str, breaker: &str| {
        let temporary = tempfile::Builder::new()
            .suffix(".conf")
            .tempfile_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a file of the test's own");
        std::fs::write(temporary.path(), ruleset).expect("a writable temporary directory");
        let script = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/firewall/isolation.sh"
        );
        let pipes = tempfile::Builder::new()
            .prefix("firewall-isolation-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        // A mount namespace of its own too, where the image's programs and
        // accounts -- the resolver's, which the ruleset names -- are laid
        // over the machine's (decision 0077).
        let asked = atomos_testkit::run::command("timeout")
            .args([
                "90",
                "unshare",
                "--map-root-user",
                "--net",
                "--mount",
                "sh",
                "-c",
            ])
            .arg(format!("{}\n. \"$0\"", atomos_testkit::oracle::laid_over()))
            .arg(script)
            .arg(temporary.path())
            .arg(pipes.path())
            .arg(breaker)
            .output()
            .expect("timeout, unshare and sh are installed");
        format!(
            "{}{}",
            String::from_utf8_lossy(&asked.stdout),
            String::from_utf8_lossy(&asked.stderr)
        )
    };
    let said = asked(&written, "");
    for (told, why) in [
        ("to the server's opening: connected b'445'", "the allowance"),
        (
            "to the server's other port: no answer",
            "the server's other port",
        ),
        ("to the other client: no answer", "the other client"),
    ] {
        assert!(
            said.contains(told),
            "{why}: {said}\n--- the ruleset ---\n{written}"
        );
    }
    let counted = said
        .lines()
        .find_map(|line| line.strip_prefix("counted: "))
        .unwrap_or_default();
    assert!(counted.contains("192.168.10.7"), "{said}");

    // The isolation claim's breaker, its nft command as the claim writes it
    // (after the ruleset is saved, which here nothing restores).
    let claims = atomos_config::expectations::derive(&hairpinned());
    let Some(Breaker::Commands {
        breaks, outcome, ..
    }) = claims
        .iter()
        .find(|claim| claim.id == "networks:isolation/private")
        .map(|claim| &claim.breaker)
    else {
        panic!("no isolation claim with commands: {claims:#?}");
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    let planted = breaks
        .rsplit(" && nft ")
        .next()
        .expect("the breaker runs nft");
    let together = asked(&written, planted);
    assert!(
        together.contains("to the other client: connected b'80'"),
        "{together}"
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

/// What nftables -- Debian's, pinned (decision 0077) -- answers, once it has
/// loaded a ruleset, to each of the commands a claim would run on the
/// machine — in the form the claims are answered against, which is not the
/// form the file is written in: nftables drops the comments, sorts, and
/// keeps what it understood.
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
    // nft by name, as the claims on the machine call it, from /usr/sbin --
    // the environment's, laid over the machine's first (decision 0077).
    let mut script = format!(
        "PATH=/usr/sbin:/usr/bin:/bin\n{}\nnft --file \"$1\" || exit 1\n",
        atomos_testkit::oracle::laid_over()
    );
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

    let asked = atomos_testkit::run::command("unshare")
        .args([
            "--map-root-user",
            "--net",
            "--mount",
            "/bin/sh",
            "-c",
            &script,
            "sh",
        ])
        .arg(path)
        .output()
        .expect("unshare runs");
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
#[ignore = "an oracle: needs the pinned nft, and unshare, and the mechanism stage runs it"]
fn every_claim_about_the_ruleset_is_answered_by_nftables_itself() {
    // A claim about the firewall runs nft on the machine and looks for a needle
    // in what it says. Matched against the file instead, a needle can pass for
    // the wrong reason or fail on nftables' spelling; this asks nftables, and
    // each claim has to come out the way it would on a machine that did what
    // the configuration says.
    use atomos_config::expectations::{self, Check};

    let fixtures = [
        router(),
        router().machine_with("rate: 1000/s", "rate: 5MiB/min"),
        // Each way apart (Q-124).
        router().machine_with("rate: 1000/s", "download: 10MiB/s\n      upload: 1MiB/s"),
        // One way left out.
        router().machine_with("rate: 1000/s", "download: 20/s"),
        // A route that names no port, which carries every TCP and UDP port
        // and an echo through its limit.
        router().machine_with("      ports: [tcp/443, udp/123]\n", ""),
        // A network's own rate, each way apart, and its own ceilings
        // (roadmap M5.64).
        router_whose_private_says(
            "    upload: 2MiB/s\n    download: 20MiB/s\n    connections:\n      concurrent: \
             512\n      new: 32/s\n",
        ),
        // And beside a wire, one way of each.
        joined_router().project_with(
            "    vlan: 20\n",
            "    vlan: 20\n    download: 300/min\n    connections:\n      new: 8/s\n",
        ),
        // Its clients reaching each other, `isolation: none` (Q-492).
        router().project_with("    vlan: 20\n", "    vlan: 20\n    isolation: none\n"),
    ];
    // And a router whose network a machine of its project is on, reached
    // by the network's clients through it (Q-492).
    let office = rules(&common::build_config(&hairpinned(), &Recording::default()));
    let fixtures: Vec<(atomos_config::schema::Config, String)> = fixtures
        .iter()
        .map(|case| (case.config(), case.rules()))
        .chain(std::iter::once((hairpinned(), office)))
        .collect();
    for (n, (config, rules)) in fixtures.iter().enumerate() {
        // And the sets as the loader fills them on such a machine (decision
        // 0092): each feed's holding its canary, each set of countries a
        // network that is not the whole internet.
        let written = format!("{rules}{}", loaded(config));

        // A needle and whether it is there, or `None` for a claim that is
        // the command's yes or no.
        let claims: Vec<_> = expectations::derive(config)
            .into_iter()
            .filter_map(|claim| {
                let (argv, needle) = match &claim.check {
                    Check::CommandOutputContains { argv, needle } => (argv, Some((needle, true))),
                    Check::CommandOutputExcludes { argv, needle } => (argv, Some((needle, false))),
                    Check::CommandSucceeds { argv } => (argv, None),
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
                    )
                })
            })
            .collect();
        // Every fixture's: the two ceilings, the network's isolation, the
        // translation's timeout, and its rate one way at least -- each as a
        // limit and as its rules' counting through it.
        assert!(
            claims.len() >= 6,
            "fixture {n}: too few claims to mean anything"
        );

        let commands: Vec<&[String]> = claims.iter().map(|(_, argv, ..)| argv.as_slice()).collect();
        let answers = answered(&written, &format!("claims{n}"), &commands);
        for ((id, argv, asked), (said, status)) in claims.iter().zip(&answers) {
            let holds = match asked {
                Some((needle, true)) => said.contains(needle.as_str()),
                // What a failed command did not print is not an answer.
                Some((needle, false)) => *status == 0 && !said.contains(needle.as_str()),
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

/// What the input chain of `written` accepts on the device `device`: each
/// rule's port, and whether it accepts one address alone.
fn accepted_on(written: &str, device: &str) -> Vec<(atomos_config::schema::firewall::Port, bool)> {
    let input = written
        .split("chain input {")
        .nth(1)
        .and_then(|rest| rest.split("\n\t}").next())
        .expect("an input chain");
    let mut out: Vec<_> = input
        .lines()
        .filter_map(|line| line.trim_start().split('\t').next())
        .filter(|rule| {
            rule.starts_with(&format!("iifname \"{device}\" ")) && rule.ends_with(" accept")
        })
        .filter_map(|rule| {
            let words: Vec<&str> = rule.split(' ').collect();
            let at = words.iter().position(|word| *word == "dport")?;
            let port = atomos_config::schema::firewall::parse_port(&format!(
                "{}/{}",
                words[at - 1],
                words[at + 1]
            ))
            .unwrap_or_else(|| panic!("{rule}: no port"));
            Some((port, rule.contains(" ip saddr ")))
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

#[test]
fn what_the_internet_reaches_is_what_the_ruleset_accepts_and_the_scan_expects_no_more() {
    // Verifies: STD-SEC-52
    // Class: P.
    // Exactly the listed exposure: on a network the internet reaches into,
    // the ruleset the image loads accepts what the build's summary lists
    // as reachable (`openings::internet_reachable`) and nothing else, and
    // the scan from outside (`firewall:answers/<network>`) expects open no
    // port the ruleset does not accept from any address. Technique:
    // property over machines exposed by a service, by SSH and by a
    // `WireGuard` access (oracle: the input chain's accepts on the exposed
    // device, as nft reads them).
    let (release, machine) = common::RELEASE_PAGE;
    let public = release.replace(
        "internet: outbound\n    range: 192.168.1.0/24",
        "internet: exposed",
    );
    let tunnelled = "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n  - \
                     name: vpn\n    range: 10.99.0.0/24\n    wireguard:\n      peers:\n        - \
                     name: branch-office\n          address: 10.99.0.2\n          key: \
                     AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n";
    let gateway = "networks:\n  - network: uplink\n  - network: vpn\n    role: provider\ndns:\n  \
                   upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n";
    let mut held = 0;
    let builds: [&dyn Fn() -> common::Built; 3] = [
        &|| common::built_example("office/gw01.atomos.yaml"),
        &|| common::built_on(&public, machine),
        &|| common::built_on(tunnelled, gateway),
    ];
    for build in builds {
        let built = build();
        let written = rules(&built.image);
        let claims = atomos_config::expectations::derive(&built.config);
        for network in &built.config.networks {
            let network = network.name.value.as_str();
            if !built.config.is_exposed(network) {
                continue;
            }
            let accepted = accepted_on(&written, network);
            let mut listed: Vec<_> = atomos_config::openings::internet_reachable(&built.config)
                .iter()
                .filter(|opening| opening.network() == network)
                .map(|opening| atomos_config::schema::firewall::Port {
                    protocol: opening.protocol(),
                    number: opening.port(),
                })
                .collect();
            listed.sort();
            listed.dedup();
            let mut ports: Vec<_> = accepted.iter().map(|(port, _)| *port).collect();
            ports.dedup();
            assert_eq!(ports, listed, "{network}:\n{written}");
            let id = format!("firewall:answers/{network}");
            let Some(atomos_config::expectations::Check::Exposed {
                ports: scanned,
                answered: true,
                ..
            }) = claims
                .iter()
                .find(|claim| claim.id == id)
                .map(|claim| &claim.check)
            else {
                panic!("{id} is no scan for what answers");
            };
            for port in scanned {
                assert!(
                    accepted.contains(&(*port, false)),
                    "{id} expects {port:?} open, which the ruleset accepts from no address:\n{written}"
                );
            }
            held += 1;
        }
    }
    assert!(held >= 3, "{held} networks the internet reaches into");
}

/// The router of measurement 0222: the internet reaching in, five networks
/// of its own, one keeping its clients apart, each out to the internet, two
/// crossing to each other on some ports, SSH from two.
fn six_networks() -> Config {
    let mut project =
        "domain: home.arpa\nnetworks:\n  - name: external\n    internet: exposed\n".to_owned();
    let mut machine = "vault:\n  unlock: passphrase\nnetworks:\n  - network: external\n".to_owned();
    let mut routes = String::new();
    for (index, name) in ["office", "lab", "voice", "cameras", "guests"]
        .iter()
        .enumerate()
    {
        // Kept apart is the standard (Q-492); the others' clients reach
        // each other.
        let isolated = if *name == "guests" {
            ""
        } else {
            "    isolation: none\n"
        };
        let _ = write!(
            project,
            "  - name: {name}\n    range: 10.{index}.0.0/24\n    vlan: {}\n{isolated}",
            100 + index
        );
        let _ = writeln!(machine, "  - network: {name}\n    role: provider");
        let _ = writeln!(routes, "    - from: {name}\n      to: external");
    }
    routes.push_str(
        "    - from: office\n      to: lab\n      ports: [tcp/22, tcp/443]\n    - from: office\n      \
         to: cameras\n      ports: [tcp/554, udp/554]\n",
    );
    let _ = writeln!(
        machine,
        "dns:\n  upstream: [9.9.9.9, 149.112.112.112]\nfirewall:\n  routes:\n{routes}users:\n  - \
         name: admin\n    service: false\nssh:\n  reachable_from: [office, lab]\n  users:\n    - \
         user: admin\n      keys:\n        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse \
         admin"
    );
    common::on(&project, &machine)
}

/// Verifies: REQ-FIREWALL-6. Technique: measurement, each of 30 runs timed
/// alone after one to warm the caches. Oracle: the budget of one second.
///
/// Measurement 0222: what the firewall's step costs validation and a build
/// on [`six_networks`] -- the ruleset rendered, read and proved (roadmap
/// M21.24).
#[test]
#[ignore = "a measurement: run it with --ignored when measurement 0222 is taken again, alone, in a release build"]
fn the_proof_s_run_time_on_a_router_of_six_networks() {
    use atomos_modulekit::material::Generated;
    use atomos_modulekit::module::Legacy;
    let config = six_networks();
    let firewall = atomos_modules::firewall::Firewall;
    let steps = |config: &Config| {
        firewall
            .steps(config, &Generated::default())
            .unwrap_or_else(|error| panic!("{}", said(&error)))
    };
    let rules = steps(&config)[0]
        .inputs
        .values()
        .map(|input| input.lines().count())
        .sum::<usize>();
    let mut runs: Vec<std::time::Duration> = (0..30)
        .map(|_| {
            let started = std::time::Instant::now();
            steps(&config);
            started.elapsed()
        })
        .collect();
    // In the order taken, as the median's confidence sequence would have
    // seen them; whether it decided the median against the budget is said
    // (decision 0343 as amended 2026-12-28).
    let nanoseconds: Vec<i64> = runs
        .iter()
        .map(|run| i64::try_from(run.as_nanos()).expect("nanoseconds within i64"))
        .collect();
    runs.sort();
    let budget = std::time::Duration::from_secs(1);
    let how = BudgetSequence::of_integer_set(
        Level::MEDIAN,
        i64::try_from(budget.as_nanos()).expect("a budget within i64"),
        &nanoseconds,
    )
    .said();
    let median = Sample::of_integers(&nanoseconds)
        .expect("runs")
        .median_rounded();
    let median =
        std::time::Duration::from_nanos(u64::try_from(median).expect("a time no less than nought"));
    println!(
        "lines in the step's inputs: {rules}; runs: {runs:?}; least {:?}, median {median:?} \
         ({how}), most {:?}",
        runs[0], runs[29]
    );
    assert!(
        median <= budget,
        "the median run {median:?} is over REQ-FIREWALL-6's budget, {how}"
    );
}
