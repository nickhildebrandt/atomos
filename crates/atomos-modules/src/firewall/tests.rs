// SPDX-License-Identifier: Apache-2.0

//! What an integration test cannot reach: the module's steps and the value
//! they carry, a set's expiry, and the parts no root takes yet.

#![cfg(test)]

use std::collections::BTreeSet;
use std::num::NonZeroU32;

use atomos_config::openings::{BACKUP, CLOCK_KEYS, Limit, RECEIVER, SSH};
use atomos_config::schema::Config;
use atomos_config::schema::firewall::Protocol;
use atomos_firewall_interface::file::PLACE;
use atomos_modulekit::effects::{Place, Places};
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::Legacy as _;
use atomos_ruleset::rules::{Key, Set};

use super::senders::{IN_FLIGHT, Proven, in_flight, proven_ports, refused_for, wider};
use super::{
    Expiry, Firewall, Flood, HOLDER, IDLE, NEW_KEPT, OWN_KEPT, Opening, PART, RULES_PART, TOOLS,
    carried, ipv4, ipv6_interval, named_rate, once, ruleset, ruleset_step,
};

/// A machine of one network of its own, which the internet does not
/// reach: the least a configuration says.
fn bare() -> Config {
    atomos_config::recommended::on(
        "domain: home.arpa\nnetworks:\n  - name: private\n    range: 192.168.10.0/24\n    \
         vlan: 10\n    internet: none\n",
        "target: vm\nnetworks:\n  - network: private\n    role: provider\nvault:\n  unlock: \
         hypervisor\n",
    )
    .expect("the configuration reads")
}

#[test]
fn a_set_s_expired_elements_are_collected_every_tenth_of_its_timeout() {
    let expiring = |expiry: Expiry| {
        let set = expiry.on(Set::new("s", Key::Ipv4));
        (set.dynamic, set.timeout, set.sweep)
    };
    assert_eq!(expiring(IDLE), (true, Some(600_000), Some(60_000)));
    assert_eq!(expiring(NEW_KEPT), (true, Some(60_000), Some(6_000)));
    assert_eq!(
        expiring(OWN_KEPT),
        (true, Some(432_000_000), Some(43_200_000))
    );
    // A tenth of a timeout under ten seconds is less than a second:
    // collected every second, the kernel's own interval, never at none.
    assert_eq!(expiring(Expiry(5)), (true, Some(5_000), Some(1_000)));
}

/// Verifies: REQ-FIREWALL-206. Technique: error guessing -- a word of no
/// address of each family. Oracle: specification (refused, said, never
/// left out of the rule).
#[test]
fn a_word_of_no_address_of_either_family_is_refused_naming_it() {
    assert!(ipv4("192.168.10.0/24").is_ok());
    assert!(ipv6_interval("fd00::/8").is_ok());
    let said = |error: atomos_modulekit::module::Error| atomos_error::said(&error);
    assert!(
        said(ipv4("fd00::/8").expect_err("no IPv4 address"))
            .contains("fd00::/8 is no IPv4 address, prefix or range the ruleset can hold")
    );
    assert!(
        said(ipv6_interval("192.168.10.0/24").expect_err("no IPv6 address"))
            .contains("192.168.10.0/24 is no IPv6 address, prefix or range the ruleset can hold")
    );
}

/// Verifies: REQ-FIREWALL-206. Technique: exhaustive over the units of
/// time, packets and bytes. Oracle: the configuration's own rate -- the
/// named limit counts what goes over it, of the same unit and time.
#[test]
fn a_named_limit_counts_over_the_configuration_s_rate_per_each_unit_of_time() {
    use atomos_ruleset::rules::{Per, Rate};
    for (written, per) in [
        ("100/s", Per::Second),
        ("100/min", Per::Minute),
        ("100/h", Per::Hour),
        ("100/d", Per::Day),
    ] {
        let rate = written.parse().expect("a rate");
        assert_eq!(named_rate(&rate), Rate::over(100, per), "{written}");
    }
    let rate = "10MiB/d".parse().expect("a rate");
    assert_eq!(
        named_rate(&rate),
        Rate::bytes_over(10 * 1024 * 1024, Per::Day)
    );
}

#[test]
fn a_name_or_a_port_is_listed_once_in_the_order_it_was_first_named() {
    let mut ports: Vec<u16> = Vec::new();
    for port in [443, 80, 443, 22, 80] {
        once(&mut ports, port);
    }
    assert_eq!(ports, [443, 80, 22]);
    let mut names: Vec<String> = Vec::new();
    for name in ["lan", "lan-wg", "lan"] {
        once(&mut names, name.to_owned());
    }
    assert_eq!(names, ["lan", "lan-wg"]);
}

/// Verifies: the ruleset's step writes one file and installs nothing
/// (decision 0022: a file step falls after every step that runs a
/// program), and what it carries is the ruleset the configuration makes.
/// Technique: scenario, a machine of one network. Oracle: specification
/// (simpler-r50: the ruleset's step installs nothing, the package's in a
/// step of its own).
#[test]
fn the_ruleset_s_step_writes_its_declaration_alone_and_carries_the_configuration_s_ruleset() {
    let config = bare();
    let steps = Firewall
        .steps(&config, &Generated::default())
        .expect("its steps");
    let parts: Vec<&str> = steps
        .iter()
        .map(|step| step.inputs.get(PART).map_or("none", String::as_str))
        .collect();
    assert_eq!(parts, [TOOLS, HOLDER, RULES_PART]);
    let step = ruleset_step(steps);
    assert_eq!(
        step.write_set(),
        &Places::nothing().and(Place::path(PLACE)),
        "{step:?}"
    );
    assert_eq!(step.read_set(), &Places::nothing(), "{step:?}");
    assert!(step.installs.is_empty(), "{:?}", step.installs);
    assert_eq!(
        carried(&step).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        ruleset(&config).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    );
}

#[test]
fn the_ruleset_declares_one_table_the_one_the_base_is_judged_by() {
    // `layers:lower_layers_serve` reads the base's own table of the
    // ruleset by `atomos_feeds::sets::TABLE`, and a table of any other name
    // is the workload's (the cluster's QEMU run of 2026-12-25: k3s deletes
    // and makes its own at each start). The ruleset declares that one
    // table, shown at the start of a line as nftables' grammar has it, and
    // no other -- and flushes nothing: what it loads replaces its own
    // table alone.
    let mut value =
        ruleset(&bare()).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let names: Vec<&str> = value
        .tables
        .iter()
        .map(|table| table.name.as_str())
        .collect();
    assert_eq!(names, [super::TABLE]);
    value.lay_out();
    let shown = value.to_string();
    let declared: Vec<&str> = shown
        .lines()
        .filter(|line| line.starts_with("table "))
        .collect();
    assert_eq!(
        declared,
        [format!("table inet {} {{", super::TABLE)],
        "{shown}"
    );
    assert!(!shown.contains("flush"), "{shown}");
}

/// The scan service's browse in a whole ruleset, as the plan carries it
/// where the machine runs the service: what no integration test can
/// reach while the Desktop root does not take the service (roadmap
/// M22.130), for the module writes it only there.
mod browsing {
    use atomos_ruleset::rules::{Ruleset, make};

    use super::super::browse::{Browse, browse};
    use super::super::ruleset;

    /// A desktop session for Ada, which runs the scan service once the
    /// Desktop root takes it.
    const DESKTOP: &str = "target: vm\nusers:\n  - name: ada\n    service: false\n    \
                           shell: /bin/bash\ndesktop:\n  users: [ada]\n";

    /// A desktop machine's ruleset with the scan service's browse in it,
    /// each part where the assembly puts it: the sets among the table's,
    /// the questions in the output chain, the answers in the input chain.
    /// Not held to the proof before the version: its evaluation takes no
    /// lookup of a set a rule of its table writes, which roadmap M22.130
    /// teaches it before the service is carried; nftables takes it, by
    /// `the_scan_service_s_browse_is_answered_through_the_ruleset`.
    fn written() -> Ruleset {
        let config = atomos_config::recommended::on("domain: home.arpa\n", DESKTOP)
            .expect("the configuration reads");
        let mut value =
            ruleset(&config).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let browse = browse(true).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let table = &mut value.tables[0];
        table.sets.extend(browse.sets);
        for chain in &mut table.chains {
            match chain.name.as_str() {
                "output" => chain.rules.extend(browse.asked.clone()),
                "input" => chain.rules.extend(browse.answers.clone()),
                _ => {}
            }
        }
        value
    }

    /// [`written`] as a person is shown it.
    fn value_text(mut value: Ruleset) -> String {
        value.lay_out();
        value.to_string()
    }

    /// Requirement: the answers to the scan service's browse reach it,
    /// and nothing else of multicast DNS does (decision 0224): the
    /// address and port a question of the service's account went to a
    /// group from, kept for the browse's window, and only what comes to
    /// them from port 5353 of the local networks; where the machine does
    /// not run the service, nothing of it. Technique: equivalence
    /// partitioning -- a machine that runs the service and one that does
    /// not. Oracle: RFC 6762 section 6.7 (a legacy unicast query is
    /// answered by unicast to its source address and port, from port
    /// 5353), the service's own lists of the local networks and the
    /// groups, and the service's account by its name; that nftables
    /// takes the rules is `the_scan_service_s_browse_is_answered_through_the_ruleset`'s.
    #[test]
    fn the_scan_service_s_browse_is_answered_and_nothing_else_of_multicast_dns() {
        assert_eq!(browse(false).ok(), Some(Browse::default()));
        let written = value_text(written());
        for line in [
            "\tset scans.asked {\n\t\ttype ipv4_addr . inet_service\n\t\tflags dynamic, \
             timeout\n\t\tsize 240\n\t\ttimeout 1500ms\n\t\tgc-interval 10s\n\t}\n",
            "\tset scans.asked.6 {\n\t\ttype ipv6_addr . inet_service\n\t\tflags dynamic, \
             timeout\n\t\tsize 240\n\t\ttimeout 1500ms\n\t\tgc-interval 10s\n\t}\n",
            "\t\tmeta skuid \"atomos-scand\" ip daddr 224.0.0.251 udp dport 5353 update \
             @scans.asked { ip saddr . udp sport }\n",
            "\t\tmeta skuid \"atomos-scand\" ip6 daddr ff02::fb udp dport 5353 update \
             @scans.asked.6 { ip6 saddr . udp sport }\n",
            "\t\tudp sport 5353 ip saddr { 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, \
             172.16.0.0/12, 192.168.0.0/16 } ip daddr . udp dport @scans.asked accept\n",
            "\t\tudp sport 5353 ip6 saddr { fc00::/7, fe80::/10 } ip6 daddr . udp dport \
             @scans.asked.6 accept\n",
        ] {
            assert!(written.contains(line), "{line:?} in:\n{written}");
        }
        // Asked in the output chain, answered in the input chain: each
        // after its chain's hook, the answers after the tracker's own.
        let output = written.find("hook output priority filter").expect("output");
        let input = written.find("hook input priority filter").expect("input");
        let asked = written.find("update @scans.asked {").expect("asked");
        let answered = written.find("@scans.asked accept").expect("answered");
        let tracked = written.find("ct state invalid drop").expect("tracked");
        assert!(output < asked, "{written}");
        assert!(
            input < tracked && tracked < answered && answered < output,
            "{written}"
        );
    }

    /// Requirement: a set of the browse never refuses a browse for want
    /// of room. Technique: boundary value -- every address and port a
    /// process's browses can ask from, at their most, before the kernel
    /// collects what expired, twice over -- for both sets, IPv4's and
    /// IPv6's. Oracle: `atomos_mdns::browse::QUERIES_A_SECOND`, the
    /// bound on a process's datagrams of queries a second, each asking
    /// from one address and port at most, and the set's own timeout and
    /// collection's interval as the value holds them, in milliseconds.
    #[test]
    fn a_set_of_the_browse_holds_twice_every_port_asked_from_until_it_is_collected() {
        let written = written();
        for name in ["scans.asked", "scans.asked.6"] {
            let set = written.tables[0]
                .sets
                .iter()
                .find(|set| set.name == name)
                .unwrap_or_else(|| panic!("{name} is declared"));
            let held = u64::from(set.size.expect("a size"));
            let kept = u64::from(set.timeout.expect("a timeout"))
                + u64::from(set.sweep.expect("a collection's interval"));
            let asked = u64::try_from(atomos_mdns::browse::QUERIES_A_SECOND).expect("a count")
                * kept.div_ceil(1000);
            assert!(
                held >= 2 * asked,
                "{name}: {held} elements for twice {asked}"
            );
        }
    }

    /// Requirement: a responder's unicast answer to the scan service's
    /// browse reaches the port the browse asked from, and nothing else
    /// from port 5353 does (decision 0224, RFC 6762 section 6.7), over
    /// IPv4 and over IPv6. Technique: partition -- each family, and the
    /// scan service's account the uid that asks or another, the control
    /// -- as a packet test through the ruleset as it is shown where
    /// the machine runs the service, loaded between two network
    /// namespaces of a user namespace of the test's own: over IPv4 from
    /// a private address to `224.0.0.251`, over IPv6 from a link-local
    /// one to `ff02::fb`, each answered from port 5353 of the
    /// responder's address of the same kind (`@scans.asked`,
    /// `@scans.asked.6`). Oracle: observation -- what the browse's and a
    /// stranger's sockets receive, read from the kernel; where the
    /// account asks, the answer and not the stranger, and where another
    /// does, neither -- so the opening is what lets the answer in.
    #[test]
    #[ignore = "an oracle: needs nftables, ip, nsenter, python3, mount and IPv6, and the mechanism stage runs it"]
    fn the_scan_service_s_browse_is_answered_through_the_ruleset() {
        // The link the browse asks on is one the desktop joined at run time,
        // which the firewall's owner adds to the links IPv6 is taken on
        // (roadmap M21.19, M21.31): without it, IPv6 is dropped there
        // before anything else asks (A-6, Q-570).
        let mut value = written();
        let links = value.tables[0]
            .sets
            .iter_mut()
            .find(|set| set.name == atomos_config::ipv6::LINKS)
            .expect("the links IPv6 is taken on are declared");
        assert!(links.elements.is_none(), "{links:?}");
        links.elements = Some(make::named(&["lan"]));
        let written = value_text(value);
        let asked = |uid: u32| {
            let directory = tempfile::Builder::new()
                .prefix("firewall-browse-")
                .tempdir()
                .expect("a directory of the test's own");
            let ruleset = directory.path().join("ruleset.conf");
            std::fs::write(&ruleset, &written).expect("a writable temporary directory");
            let accounts = directory.path().join("passwd");
            std::fs::write(
                &accounts,
                format!("atomos-scand:x:{uid}:{uid}::/nonexistent:/usr/sbin/nologin\n"),
            )
            .expect("a writable temporary directory");
            let pipes = directory.path().join("pipes");
            std::fs::create_dir(&pipes).expect("a directory of the test's own");
            let script = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/firewall/browse.sh"
            );
            let asked = atomos_testkit::run::command("timeout")
                .args([
                    "60",
                    "unshare",
                    "--map-root-user",
                    "--net",
                    "--mount",
                    "sh",
                    script,
                ])
                .arg(&ruleset)
                .arg(&accounts)
                .arg(&pipes)
                .output()
                .expect("timeout, unshare and sh are installed");
            format!(
                "{}{}",
                String::from_utf8_lossy(&asked.stdout),
                String::from_utf8_lossy(&asked.stderr)
            )
        };
        // The browse asks as the namespace's root.
        let said = asked(0);
        for family in ["IPv4", "IPv6"] {
            assert!(
                said.contains(&format!("answer over {family}: answer\n"))
                    && said.contains(&format!("stranger over {family}: nothing\n")),
                "{family}: {said}\n--- the ruleset ---\n{written}"
            );
        }
        // Another account's question opens nothing.
        let said = asked(1);
        for family in ["IPv4", "IPv6"] {
            assert!(
                said.contains(&format!("answer over {family}: nothing\n"))
                    && said.contains(&format!("stranger over {family}: nothing\n")),
                "{family}: {said}"
            );
        }
    }
}

mod walled {
    use atomos_config::filtering;
    use atomos_config::schema::Config;
    use atomos_modulekit::material::Generated;
    use atomos_modulekit::module::Legacy as _;
    use atomos_ruleset::evaluation::{Evaluation, Fate, Load, Outcome};
    use atomos_ruleset::rules::{self, Counter, Interval, Rule, Ruleset, families, protocols};
    use atomos_ruleset::space::{Boundaries, Dimension};

    use super::super::resolver::{Walled, walled};
    use super::super::{Firewall, carried, ruleset_step};

    /// A router's project: a way out the internet reaches into, and a
    /// network of its own.
    const PROJECT: &str = "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: \
                           exposed\n  - name: private\n    range: 192.168.10.0/24\n    vlan: 10\n";

    /// The router of [`PROJECT`], its `dns` block `dns`.
    fn router(dns: &str) -> Config {
        atomos_config::recommended::on(
            PROJECT,
            &format!(
                "target: vm\nnetworks:\n  - network: uplink\n  - network: private\n    role: \
                 provider\n{dns}vault:\n  unlock: hypervisor\n"
            ),
        )
        .expect("the configuration reads")
    }

    /// `config`'s wall, as the module derives it.
    fn wall(config: &Config) -> Walled {
        walled(config).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// The wall's rules on the router, before the addresses it lets
    /// through.
    const ASKER: &str = "meta skuid \"unbound\" oifname \"uplink\" ";

    /// The wall's last two rules: said, then counted and dropped.
    fn dropped() -> [String; 2] {
        [
            format!(
                "{ASKER}meta l4proto {{ tcp, udp }} th dport 53 limit rate 10/second burst 20 \
                 packets log prefix \"atomos-in-the-clear unbound.service: \" level warn"
            ),
            format!(
                "{ASKER}meta l4proto {{ tcp, udp }} th dport 53 counter name \"clear.unbound\" drop"
            ),
        ]
    }

    /// The text of each of `rules`.
    fn texts(rules: &[Rule]) -> Vec<String> {
        rules.iter().map(Rule::text).collect()
    }

    /// Verifies: REQ-FIREWALL-217. Technique: equivalence partitioning,
    /// each kind of machine. Oracle: the configuration's own resolvers and
    /// nft(8)'s grammar of a rule.
    ///
    /// A machine that runs its own resolver and has a way out holds the
    /// resolver's questions to port 53 there to the servers its
    /// configuration names for it in the clear -- none over TLS, the
    /// operator's with `tls_name: none` -- and says, counts and drops the
    /// rest; one with no way out, or no resolver of its own, has no wall.
    #[test]
    fn the_resolver_s_way_out_in_the_clear_reaches_the_servers_named_for_it_alone() {
        let head = "The resolver's questions to port 53 beyond the house: to the servers\n\
                    its configuration names for it in the clear, and to nobody else --\n\
                    anything else said, ten a second at most, counted and dropped.";
        let counted = vec![Counter {
            name: "clear.unbound".to_owned(),
            line: 0,
            comment: Some(
                "What the resolver would have asked in the clear of a server its\n\
                 configuration does not name."
                    .to_owned(),
            ),
        }];
        let over_tls = wall(&router("dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"));
        assert_eq!(texts(&over_tls.rules), dropped());
        assert_eq!(over_tls.rules[0].heading.as_deref(), Some(head));
        assert_eq!(over_tls.counted, counted);
        let clear = wall(&router(
            "dns:\n  upstream: [149.112.112.112, 9.9.9.9]\n  tls_name: none\n",
        ));
        let mut expected = vec![format!(
            "{ASKER}ip daddr {{ 149.112.112.112, 9.9.9.9 }} meta l4proto {{ tcp, udp }} th dport \
             53 accept"
        )];
        expected.extend(dropped());
        assert_eq!(texts(&clear.rules), expected);
        assert_eq!(clear.rules[0].heading.as_deref(), Some(head));
        // No way out: nobody is asked beyond the house, and nothing is
        // held.
        let alone = atomos_config::recommended::on(
            "domain: home.arpa\nnetworks:\n  - name: private\n    range: 192.168.10.0/24\n    \
             vlan: 10\n    internet: none\n",
            "target: vm\nnetworks:\n  - network: private\n    role: provider\nvault:\n  unlock: \
             hypervisor\n",
        )
        .expect("the configuration reads");
        assert_eq!(wall(&alone), Walled::default());
        // A machine that asks the resolver its network names runs none.
        let joined = atomos_config::recommended::on(
            "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n",
            "target: vm\nnetworks:\n  - network: uplink\n    address: dhcp\n",
        )
        .expect("the configuration reads");
        assert_eq!(wall(&joined), Walled::default());
        assert!(filtering::walled(&joined).is_none());
    }

    /// The router's ruleset, as its step carries it, shown, and its
    /// evaluation.
    pub(super) fn evaluated(config: &Config) -> (String, Evaluation) {
        let step = ruleset_step(
            Firewall
                .steps(config, &Generated::default())
                .expect("its steps, the proof before the version among them"),
        );
        let mut ruleset: Ruleset =
            carried(&step).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        ruleset.lay_out();
        let evaluation = of_the_value(&ruleset);
        (ruleset.to_string(), evaluation)
    }

    /// `text`, a router's whole ruleset shown -- or a mutant of it --, read
    /// back and evaluated as [`evaluated`] does.
    pub(super) fn of_the_text(text: &str) -> Evaluation {
        of_the_value(
            &rules::read(text)
                .unwrap_or_else(|error| panic!("{}\n{text}", atomos_error::said(&error))),
        )
    }

    /// `ruleset`, a router's whole ruleset, evaluated in a space cut at its
    /// networks, the resolvers it names and root's account.
    fn of_the_value(ruleset: &Ruleset) -> Evaluation {
        Evaluation::new(
            ruleset,
            &[],
            &Boundaries {
                names: vec!["uplink".to_owned(), "private".to_owned()],
                intervals: [0x0909_0909, 0x9570_7070]
                    .map(|address| (Dimension::Ipv4Destination, Interval::of(address)))
                    .into(),
                accounts: vec!["root".to_owned()],
            },
        )
        .unwrap_or_else(|error| panic!("modelled: {}", atomos_error::said(&error)))
    }

    /// The fates of what the machine sends, by `owner`'s socket, out by
    /// `on`, over `protocol` to `address` on `port` -- IPv4's, which an
    /// address of IPv4 is -- in every state of the sets and below the
    /// limits.
    fn fates(
        evaluation: &Evaluation,
        (owner, on, protocol, address, port): (&str, &str, u128, u128, u128),
    ) -> Vec<Outcome> {
        let space = evaluation.space();
        let point = |dimension, value| space.covering(dimension, &[Interval::of(value)]);
        let class = space
            .everything()
            .narrowed(
                Dimension::SocketUser,
                &space.only(Dimension::SocketUser, space.account(owner)),
            )
            .expect("of one space")
            .narrowed(Dimension::OutputInterface, &space.matching(on))
            .expect("of one space")
            .narrowed(Dimension::Family, &point(Dimension::Family, families::IPV4))
            .expect("of one space")
            .narrowed(Dimension::Protocol, &point(Dimension::Protocol, protocol))
            .expect("of one space")
            .narrowed(
                Dimension::Ipv4Destination,
                &point(Dimension::Ipv4Destination, address),
            )
            .expect("of one space")
            .narrowed(
                Dimension::DestinationPort,
                &point(Dimension::DestinationPort, port),
            )
            .expect("of one space");
        evaluation
            .sending(&class, Load::Within)
            .expect("of its space")
    }

    /// Verifies: REQ-FIREWALL-217, REQ-FIREWALL-2. Technique: equivalence
    /// partitioning by each of the wall's tests, over UDP and TCP. Oracle:
    /// the configuration's own resolvers.
    ///
    /// As the kernel decides it, what the resolver's account
    /// sends to port 53 out by the way out to a server its configuration
    /// does not name is dropped at the wall, and nothing else is: the
    /// servers it names, another account's questions, the house, and the
    /// resolvers' port over TLS -- through the router's whole ruleset by
    /// the proof's evaluation, the output hook followed (decision 0309,
    /// amended 2026-12-26).
    #[test]
    fn the_wall_drops_the_resolver_s_question_to_a_server_it_was_not_told_and_nothing_else() {
        let quad9 = 0x0909_0909;
        let root_server = 0xc629_0004; // a.root-servers.net, 198.41.0.4
        let (text, over_tls) = evaluated(&router("dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"));
        let (_, in_the_clear) = evaluated(&router(
            "dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n  tls_name: none\n",
        ));
        let at_the_wall = |evaluation: &Evaluation, outcomes: &[Outcome]| {
            !outcomes.is_empty()
                && outcomes.iter().all(|outcome| match &outcome.fate {
                    Fate::Dropped(place) => evaluation.rule(place).is_some_and(|rule| {
                        rule.text().ends_with("counter name \"clear.unbound\" drop")
                    }),
                    Fate::Accepted | Fate::Proxied(_) | Fate::Reset(_) => false,
                })
        };
        let left = |outcomes: &[Outcome]| {
            !outcomes.is_empty()
                && outcomes
                    .iter()
                    .all(|outcome| outcome.fate == Fate::Accepted)
        };
        for protocol in [protocols::UDP, protocols::TCP] {
            for evaluation in [&over_tls, &in_the_clear] {
                // A server nobody named: dropped at the wall.
                let asked = fates(evaluation, ("unbound", "uplink", protocol, root_server, 53));
                assert!(at_the_wall(evaluation, &asked), "{asked:?}\n{text}");
                // Another account, the house, and TLS's port: let through.
                for sent in [
                    ("root", "uplink", protocol, root_server, 53),
                    ("unbound", "private", protocol, root_server, 53),
                    ("unbound", "uplink", protocol, quad9, 853),
                ] {
                    assert!(left(&fates(evaluation, sent)), "{sent:?}\n{text}");
                }
            }
            // The resolvers named in the clear: let through where they are
            // asked so, dropped where they are asked over TLS.
            let named = ("unbound", "uplink", protocol, quad9, 53);
            assert!(left(&fates(&in_the_clear, named)));
            assert!(at_the_wall(&over_tls, &fates(&over_tls, named)));
        }
    }
}

/// Unbound's port of the resolver's front, which the front's account alone
/// reaches (Q-634; the coordinator's ruling of 2026-12-28).
mod reserved {
    use atomos_modulekit::material::Generated;
    use atomos_modulekit::module::Legacy as _;
    use atomos_ruleset::evaluation::{Fate, Load, Outcome};
    use atomos_ruleset::rules::{Interval, Rule, families, protocols, states};
    use atomos_ruleset::space::Dimension;

    use super::super::reserved::reserved;
    use super::super::{Firewall, carried, ruleset_step, step_text};

    /// A router of `lan` whose vault opens at boot: it serves DNS over TLS.
    const ROUTER: &str =
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n";

    /// Its project's networks.
    const NETWORKS: &str = "domain: home.arpa\nnetworks:\n  - name: lan\n    vlan: 10\n    \
                            range: 192.168.10.0/24\n    internet: none\n";

    /// Each wall of the port: the needle of its line or lines in the
    /// output chain, how each ends, and how many there are -- another
    /// account's connection reset, another account's datagram dropped,
    /// and what leaves the port but Unbound's dropped.
    const WALLS: [(&str, &str, usize); 3] = [
        ("tcp dport 8853", "reject with tcp reset", 1),
        ("udp dport 8853", "ct direction original drop", 1),
        ("sport 8853", "meta skuid != \"unbound\" drop", 2),
    ];

    /// The ruleset step the firewall module makes for `source`.
    fn step_of(source: &str) -> atomos_modulekit::step::Step {
        let config =
            atomos_config::recommended::on(NETWORKS, source).expect("the configuration reads");
        ruleset_step(
            Firewall
                .steps(&config, &Generated::default())
                .expect("its steps"),
        )
    }

    /// The ruleset the firewall module writes for `source`, as a person is
    /// shown it.
    fn written(source: &str) -> String {
        step_text(&step_of(source))
    }

    /// Requirement: where the machine serves DNS over TLS, every account's
    /// connection to Unbound's port of the front is reset and its datagram
    /// dropped but the front's account's, and what leaves the port is
    /// Unbound's account's alone, each by its name, over IPv4 and IPv6
    /// (the family `inet`), in the output chain -- and each wall's needle
    /// finds exactly its protocol's rule; where it serves none, nothing of
    /// the port is written. Technique: equivalence partitioning -- a
    /// router, a machine of its network that serves it nothing; TCP and
    /// UDP. Oracle: the one declaration both are written from,
    /// `crate::unbound::FRONT_ONLY`, and the walls' own needles.
    #[test]
    fn the_front_s_account_alone_reaches_unbound_s_port_of_it() {
        assert_eq!(reserved(None), Vec::<Rule>::new());
        let walls: Vec<String> = reserved(Some(crate::unbound::FRONT_ONLY))
            .iter()
            .map(Rule::text)
            .collect();
        let expected = [
            "oifname \"lo\" tcp sport 8853 meta skuid != \"unbound\" drop",
            "oifname \"lo\" udp sport 8853 meta skuid != \"unbound\" drop",
            "oifname \"lo\" meta l4proto { tcp, udp } th dport 8853 meta skuid \
             \"atomos-resolver-tls\" accept",
            "oifname \"lo\" tcp dport 8853 tcp flags & (syn|ack) == syn reject with tcp reset",
            "oifname \"lo\" udp dport 8853 meta skuid != \"atomos-resolver-tls\" ct direction \
             original drop",
        ];
        assert_eq!(walls, expected);
        // In the output chain, one after the other.
        let step = step_of(ROUTER);
        let value = carried(&step).expect("the step carries its ruleset");
        let output: Vec<String> = value
            .tables
            .iter()
            .flat_map(|table| &table.chains)
            .filter(|chain| chain.name == "output")
            .flat_map(|chain| chain.rules.iter().map(Rule::text))
            .collect();
        assert!(
            output.windows(walls.len()).any(|found| found == walls),
            "{output:#?}"
        );
        let ruleset = step_text(&step);
        // Each wall's needle finds its protocol's one line and no other --
        // the answers' its two protocols' lines: what
        // `each_wall_taken_away_lets_another_account_through` takes away.
        for (needle, line, lines) in WALLS {
            let found: Vec<&str> = ruleset
                .lines()
                .filter(|found| found.contains(needle))
                .collect();
            assert!(
                found.len() == lines && found.iter().all(|found| found.ends_with(line)),
                "{needle}: {found:?}"
            );
        }
        let alone = written("networks:\n  - network: lan\n    address: 192.168.10.5\n");
        assert!(!alone.contains("8853"), "{alone}");
    }

    /// Requirement: each wall of Unbound's port of the front stands by its
    /// own rule -- with it, another account, `nobody`, is refused what the
    /// wall keeps from it; with its line or lines taken out of the router's
    /// ruleset, as a breaker takes them away on the machine, `nobody` is let
    /// through: its connection's first packet, its datagram, or its answer
    /// from the port -- while the front's account and Unbound's keep what
    /// is theirs either way. The proof without QEMU of the walls whose
    /// claims on the running machine come back typed by roadmap M5.298
    /// (the coordinator's ruling of 2027-01-01 09:3x). Technique: mutation
    /// of the shown ruleset, a wall at a time; equivalence partitioning
    /// by account. Oracle: atomos-ruleset's evaluation of the whole
    /// ruleset, account by account.
    #[test]
    fn each_wall_taken_away_lets_another_account_through() {
        let config =
            atomos_config::recommended::on(NETWORKS, ROUTER).expect("the configuration reads");
        let step = ruleset_step(
            Firewall
                .steps(&config, &Generated::default())
                .expect("its steps"),
        );
        let text = step_text(&step);
        let (syn, syn_ack) = (2, 18);
        let (original, reply) = (0, 1);
        // What each wall keeps from another account, and from whom it
        // keeps nothing: the connection's first packet and the datagram to
        // the port (the front's account's let through), the answer from it
        // (Unbound's let through).
        let asked = [
            (
                protocols::TCP,
                (40_000, 8853),
                (states::NEW, original),
                Some(syn),
                "atomos-resolver-tls",
            ),
            (
                protocols::UDP,
                (40_000, 8853),
                (states::NEW, original),
                None,
                "atomos-resolver-tls",
            ),
            (
                protocols::TCP,
                (8853, 40_000),
                (states::ESTABLISHED, reply),
                Some(syn_ack),
                "unbound",
            ),
        ];
        for ((needle, _, _), (protocol, ports, state, flags, own)) in WALLS.into_iter().zip(asked) {
            let mut broken = text
                .lines()
                .filter(|line| !line.contains(needle))
                .collect::<Vec<_>>()
                .join("\n");
            broken.push('\n');
            for (ruleset, stands) in [(text.as_str(), true), (broken.as_str(), false)] {
                let evaluation = super::walled::of_the_text(ruleset);
                let refused = |owner: &str| {
                    let outcomes = sent(&evaluation, owner, protocol, ports, state, flags);
                    assert!(!outcomes.is_empty(), "{needle} {owner}");
                    outcomes
                        .iter()
                        .all(|outcome| matches!(outcome.fate, Fate::Dropped(_) | Fate::Reset(_)))
                };
                assert_eq!(
                    refused("nobody"),
                    stands,
                    "{needle}: nobody, the wall standing {stands}"
                );
                assert!(!refused(own), "{needle}: {own}, the wall standing {stands}");
            }
        }
    }

    /// The fates of what `owner`'s socket sends out by the loopback over
    /// IPv4 -- of `protocol`, from and to `ports`, in `state` and its
    /// direction, with `flags` where given -- under `evaluation`.
    fn sent(
        evaluation: &atomos_ruleset::evaluation::Evaluation,
        owner: &str,
        protocol: u128,
        (from, to): (u128, u128),
        (state, direction): (u128, u128),
        flags: Option<u128>,
    ) -> Vec<Outcome> {
        let space = evaluation.space();
        let point = |dimension, value| space.covering(dimension, &[Interval::of(value)]);
        let mut class = space
            .everything()
            .narrowed(
                Dimension::SocketUser,
                &space.only(Dimension::SocketUser, space.account(owner)),
            )
            .expect("of one space")
            .narrowed(Dimension::OutputInterface, &space.matching("lo"))
            .expect("of one space");
        for (dimension, value) in [
            (Dimension::Family, families::IPV4),
            (Dimension::Protocol, protocol),
            (Dimension::SourcePort, from),
            (Dimension::DestinationPort, to),
            (Dimension::State, state),
            (Dimension::Direction, direction),
        ]
        .into_iter()
        .chain(flags.map(|flags| (Dimension::Flags, flags)))
        {
            class = class
                .narrowed(dimension, &point(dimension, value))
                .expect("of one space");
        }
        evaluation
            .sending(&class, Load::Within)
            .expect("of its space")
    }

    /// Requirement: what the machine sends to the port on a connection it
    /// did not open passes -- an administrator whose own port is 8853 has
    /// sshd's answers leave, established, which the proof follows out by
    /// the loopback (decision 0309, V2: the case that refused a reset of
    /// every packet to the port, `proof.rs`'s mutant) -- and another
    /// account's first packet of a connection and its datagram do not; the
    /// front's account's datagram passes, and so does another account's
    /// answer -- root's, established, the reply's way -- to a client of the
    /// machine's own whose port is 8853. Technique: equivalence
    /// partitioning by account, protocol, state, direction and flags.
    /// Oracle: the rules' own tests, through the router's whole ruleset by
    /// the proof's evaluation.
    #[test]
    fn an_administrator_whose_port_is_unbound_s_has_its_answers_and_another_account_nothing() {
        let config =
            atomos_config::recommended::on(NETWORKS, ROUTER).expect("the configuration reads");
        let (text, evaluation) = super::walled::evaluated(&config);
        let space = evaluation.space();
        let point = |dimension, value| space.covering(dimension, &[Interval::of(value)]);
        let (original, reply) = (0, 1);
        let fates = |owner: &str, protocol, (state, direction), flags: Option<u128>| {
            let class = space
                .everything()
                .narrowed(
                    Dimension::SocketUser,
                    &space.only(Dimension::SocketUser, space.account(owner)),
                )
                .expect("of one space")
                .narrowed(Dimension::OutputInterface, &space.matching("lo"))
                .expect("of one space")
                .narrowed(Dimension::Family, &point(Dimension::Family, families::IPV4))
                .expect("of one space")
                .narrowed(Dimension::Protocol, &point(Dimension::Protocol, protocol))
                .expect("of one space")
                .narrowed(Dimension::SourcePort, &point(Dimension::SourcePort, 22))
                .expect("of one space")
                .narrowed(
                    Dimension::DestinationPort,
                    &point(Dimension::DestinationPort, 8853),
                )
                .expect("of one space")
                .narrowed(Dimension::State, &point(Dimension::State, state))
                .expect("of one space")
                .narrowed(
                    Dimension::Direction,
                    &point(Dimension::Direction, direction),
                )
                .expect("of one space");
            let class = match flags {
                Some(flags) => class
                    .narrowed(Dimension::Flags, &point(Dimension::Flags, flags))
                    .expect("of one space"),
                None => class,
            };
            evaluation
                .sending(&class, Load::Within)
                .expect("of its space")
        };
        let each_dropped_is = |outcomes: &[Outcome], dropped: bool| {
            !outcomes.is_empty()
                && outcomes.iter().all(|outcome| {
                    matches!(outcome.fate, Fate::Dropped(_) | Fate::Reset(_)) == dropped
                })
        };
        let (syn, ack, syn_ack) = (2, 16, 18);
        // An administrator's answers: sshd's, root's socket, established.
        for flags in [syn_ack, ack] {
            let left = fates(
                "root",
                protocols::TCP,
                (states::ESTABLISHED, reply),
                Some(flags),
            );
            assert!(each_dropped_is(&left, false), "{flags}: {left:?}\n{text}");
        }
        // Another account's first packet of a connection: reset; the
        // front's: let through.
        let reset = fates("root", protocols::TCP, (states::NEW, original), Some(syn));
        assert!(
            !reset.is_empty()
                && reset
                    .iter()
                    .all(|outcome| matches!(outcome.fate, Fate::Reset(_))),
            "{reset:?}\n{text}"
        );
        let front = fates(
            "atomos-resolver-tls",
            protocols::TCP,
            (states::NEW, original),
            Some(syn),
        );
        assert!(each_dropped_is(&front, false), "{front:?}\n{text}");
        // Datagrams: another account's dropped; the front's account's let
        // through.
        for (owner, dropped) in [
            ("root", true),
            ("nobody", true),
            ("atomos-resolver-tls", false),
        ] {
            let sent = fates(owner, protocols::UDP, (states::NEW, original), None);
            assert!(each_dropped_is(&sent, dropped), "{owner}: {sent:?}\n{text}");
        }
        // Another account's answer to a client of the machine's own whose
        // port is 8853: root's, established, the reply's way.
        let answer = fates("root", protocols::UDP, (states::ESTABLISHED, reply), None);
        assert!(each_dropped_is(&answer, false), "{answer:?}\n{text}");
    }

    /// Requirement: what leaves Unbound's port of the front is Unbound's
    /// alone (the coordinator's ruling of 2026-12-29) -- Unbound's answers,
    /// a handshake's and the rest, over TCP and UDP, pass; another
    /// account's, root's and the front's among them, are dropped; and what
    /// no account's socket sends there -- the kernel's reset for the port
    /// closed, a SYN cookie's SYN-ACK -- passes, so that a client of the
    /// port closed is refused at once (measured on Linux 6.12, 2026-12-29:
    /// the kernel gives a SYN-ACK the listening socket's account and a
    /// reset none). Technique: equivalence partitioning by account,
    /// protocol and flags. Oracle: the rules' own tests, through the
    /// router's whole ruleset by the proof's evaluation.
    #[test]
    fn what_leaves_unbound_s_port_of_the_front_is_unbound_s_alone() {
        let config =
            atomos_config::recommended::on(NETWORKS, ROUTER).expect("the configuration reads");
        let (text, evaluation) = super::walled::evaluated(&config);
        let space = evaluation.space();
        let point = |dimension, value| space.covering(dimension, &[Interval::of(value)]);
        let reply = 1;
        let fates = |owner: usize, protocol, flags: Option<u128>| {
            let class = space
                .everything()
                .narrowed(
                    Dimension::SocketUser,
                    &space.only(Dimension::SocketUser, owner),
                )
                .expect("of one space")
                .narrowed(Dimension::OutputInterface, &space.matching("lo"))
                .expect("of one space")
                .narrowed(Dimension::Family, &point(Dimension::Family, families::IPV4))
                .expect("of one space")
                .narrowed(Dimension::Protocol, &point(Dimension::Protocol, protocol))
                .expect("of one space")
                .narrowed(Dimension::SourcePort, &point(Dimension::SourcePort, 8853))
                .expect("of one space")
                .narrowed(
                    Dimension::DestinationPort,
                    &point(Dimension::DestinationPort, 40_000),
                )
                .expect("of one space")
                .narrowed(
                    Dimension::State,
                    &point(Dimension::State, states::ESTABLISHED),
                )
                .expect("of one space")
                .narrowed(Dimension::Direction, &point(Dimension::Direction, reply))
                .expect("of one space");
            let class = match flags {
                Some(flags) => class
                    .narrowed(Dimension::Flags, &point(Dimension::Flags, flags))
                    .expect("of one space"),
                None => class,
            };
            evaluation
                .sending(&class, Load::Within)
                .expect("of its space")
        };
        let each_dropped_is = |outcomes: &[Outcome], dropped: bool| {
            !outcomes.is_empty()
                && outcomes
                    .iter()
                    .all(|outcome| matches!(outcome.fate, Fate::Dropped(_)) == dropped)
        };
        let (ack, rst, syn_ack) = (16, 4, 18);
        for (owner, dropped) in [
            ("unbound", false),
            ("nobody", true),
            ("root", true),
            ("atomos-resolver-tls", true),
        ] {
            for flags in [syn_ack, ack] {
                let left = fates(space.account(owner), protocols::TCP, Some(flags));
                assert!(
                    each_dropped_is(&left, dropped),
                    "{owner} {flags}: {left:?}\n{text}"
                );
            }
            let left = fates(space.account(owner), protocols::UDP, None);
            assert!(each_dropped_is(&left, dropped), "{owner}: {left:?}\n{text}");
        }
        for flags in [rst, syn_ack] {
            let left = fates(
                atomos_ruleset::space::NO_SOCKET,
                protocols::TCP,
                Some(flags),
            );
            assert!(each_dropped_is(&left, false), "{flags}: {left:?}\n{text}");
        }
    }
}

/// An opening of `port` on `from`, at `limit`, answered by the SYN proxy
/// or not.
fn opening(from: &str, port: u16, limit: Limit, proxied: bool) -> Opening {
    Opening {
        from: from.to_owned(),
        protocol: Protocol::Tcp,
        port,
        because: "a test".to_owned(),
        flood: Flood {
            set: format!("{from}.tcp{port}"),
            limit,
            by_prefix: false,
            answered: None,
            begun_at_once: atomos_config::openings::HANDSHAKES_BEGUN_AT_ONCE,
        },
        proxied,
        peer: None,
        countries: None,
    }
}

#[test]
fn a_proxied_port_is_guarded_once_whatever_ways_it_is_opened_on() {
    // Open-reds 96957b3ea8: one rule per way met every SYN on the loopback,
    // and each drew a token. One port, one ceiling; the port no proxy
    // answers has none here.
    let openings = [
        opening("fibre", 22, SSH, true),
        opening("lte", 22, SSH, true),
        opening("lan", 22, SSH, false),
        opening("lan", 8080, BACKUP, false),
        opening("fibre", 443, RECEIVER, true),
    ];
    let ports = proven_ports(&openings, &BTreeSet::new());
    let remembered = |limit| Proven {
        limit,
        remembered: true,
    };
    assert_eq!(
        ports.into_iter().collect::<Vec<_>>(),
        [(22, remembered(SSH)), (443, remembered(RECEIVER))]
    );
    // An administrators' way in remembers nobody past its ceiling (A-8
    // (a)); another port beside it does.
    let ports = proven_ports(&openings, &BTreeSet::from([22]));
    assert_eq!(ports.get(&22).map(|port| port.remembered), Some(false));
    assert_eq!(ports.get(&443).map(|port| port.remembered), Some(true));
}

#[test]
fn two_ceilings_on_one_port_give_way_to_the_wider_in_either_order() {
    let narrow = Limit {
        rate: NonZeroU32::MIN,
        ..SSH
    };
    for openings in [
        [
            opening("fibre", 22, narrow, true),
            opening("lte", 22, SSH, true),
        ],
        [
            opening("fibre", 22, SSH, true),
            opening("lte", 22, narrow, true),
        ],
    ] {
        assert_eq!(
            proven_ports(&openings, &BTreeSet::new())
                .get(&22)
                .map(|port| port.limit),
            Some(SSH)
        );
    }
}

#[test]
fn the_wider_ceiling_takes_the_greater_rate_and_the_greater_burst_each_on_its_own() {
    // A second's rate is sixty of a minute's: 2/second is the greater rate
    // beside 100/minute, and 100/minute's burst of 1000 the greater burst.
    let per_second = Limit {
        rate: NonZeroU32::MIN.saturating_add(1),
        per: atomos_config::openings::Interval::Second,
        burst: NonZeroU32::MIN,
        ..SSH
    };
    let per_minute = Limit {
        rate: NonZeroU32::MIN.saturating_add(99),
        per: atomos_config::openings::Interval::Minute,
        burst: NonZeroU32::MIN.saturating_add(999),
        ..SSH
    };
    let both = Limit {
        burst: per_minute.burst,
        ..per_second
    };
    assert_eq!(wider(per_second, per_minute), both);
    assert_eq!(wider(per_minute, per_second), both);
    let deeper = Limit {
        burst: per_minute.burst.saturating_add(1),
        ..per_minute
    };
    assert_eq!(wider(per_minute, deeper), deeper);
    assert_eq!(wider(deeper, per_minute), deeper);
    assert_eq!(wider(SSH, SSH), SSH);
}

#[test]
fn two_kinds_crossed_in_rate_and_burst_are_held_at_neither_s_lower_part() {
    // Kind A refills faster, kind B holds more at once: the port's ceiling
    // is 1200/minute with a burst of 32, below neither kind's own.
    let a = Limit {
        rate: NonZeroU32::MIN.saturating_add(1199),
        per: atomos_config::openings::Interval::Minute,
        burst: NonZeroU32::MIN.saturating_add(4),
        ..SSH
    };
    let b = Limit {
        rate: NonZeroU32::MIN.saturating_add(599),
        per: atomos_config::openings::Interval::Minute,
        burst: NonZeroU32::MIN.saturating_add(31),
        ..SSH
    };
    let both = Limit {
        burst: b.burst,
        ..a
    };
    assert_eq!(wider(a, b), both);
    assert_eq!(wider(b, a), both);
    let openings = [opening("fibre", 22, a, true), opening("lte", 22, b, true)];
    assert_eq!(
        proven_ports(&openings, &BTreeSet::new())
            .get(&22)
            .map(|port| port.limit),
        Some(both)
    );
}

#[test]
fn what_one_address_has_in_flight_is_held_at_the_hub_s_crowd_or_its_own_burst() {
    assert_eq!(in_flight(&SSH).burst.get(), IN_FLIGHT);
    assert_eq!(in_flight(&SSH).rate, SSH.rate);
    let deep = Limit {
        burst: NonZeroU32::MIN.saturating_add(IN_FLIGHT),
        ..SSH
    };
    assert_eq!(in_flight(&deep), deep);
}

#[test]
fn an_address_past_its_ceiling_is_refused_as_long_as_its_burst_takes_to_come_back() {
    // Decision 0465: short, so that many people behind one address are not
    // held for long. The clock's keys' 32 at 600 a minute come back in
    // 3.2 s: 4 s.
    assert_eq!(refused_for(&CLOCK_KEYS), Expiry(4));
    // SSH's and the receiver's five at thirty a minute, a person's until
    // question sshd-1 is answered, in 10 s.
    assert_eq!(refused_for(&SSH), Expiry(10));
    assert_eq!(refused_for(&RECEIVER), Expiry(10));
    let slow = Limit {
        rate: NonZeroU32::MIN,
        per: atomos_config::openings::Interval::Minute,
        burst: NonZeroU32::MIN.saturating_add(4),
        ..SSH
    };
    assert_eq!(refused_for(&slow), Expiry(300));
    // A burst that comes back within a second: a second, never none.
    let quick = Limit {
        rate: NonZeroU32::MIN.saturating_add(299),
        per: atomos_config::openings::Interval::Second,
        burst: NonZeroU32::MIN.saturating_add(49),
        ..SSH
    };
    assert_eq!(refused_for(&quick), Expiry(1));
}
