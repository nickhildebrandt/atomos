// SPDX-License-Identifier: Apache-2.0

//! What an integration test cannot reach: what happens when the ruleset
//! template and the context disagree.

#![cfg(test)]

use super::{BASELINE, Expiry, IDLE, NEW_KEPT, OWN_KEPT, SLOTS, nft_time, once, ruleset};

#[test]
fn a_set_s_expired_elements_are_collected_every_tenth_of_its_timeout() {
    assert_eq!(
        IDLE.lines(),
        "\t\tflags dynamic,timeout\n\t\ttimeout 10m\n\t\tgc-interval 1m\n"
    );
    assert!(
        NEW_KEPT
            .lines()
            .ends_with("\t\ttimeout 1m\n\t\tgc-interval 6s\n")
    );
    assert!(
        OWN_KEPT
            .lines()
            .ends_with("\t\ttimeout 5d\n\t\tgc-interval 12h\n")
    );
    // A tenth of a timeout under ten seconds is less than a second:
    // collected every second, the kernel's own interval, never at none.
    assert!(
        Expiry(5)
            .lines()
            .ends_with("\t\ttimeout 5s\n\t\tgc-interval 1s\n")
    );
}

#[test]
fn a_time_is_written_in_the_largest_unit_that_holds_it_whole() {
    for (seconds, written) in [
        (432_000, "5d"),
        (43_200, "12h"),
        (600, "10m"),
        (90, "90s"),
        (6, "6s"),
        (0, "0s"),
    ] {
        assert_eq!(nft_time(seconds), written);
    }
}

#[test]
fn a_name_or_a_port_is_listed_once_in_the_order_it_was_first_named() {
    let mut ports: Vec<u16> = Vec::new();
    for port in [443, 80, 443, 22, 80] {
        once(&mut ports, port);
    }
    assert_eq!(ports, [443, 80, 22]);
    let mut names: Vec<String> = Vec::new();
    for name in ["\"lan\"", "\"lan-wg\"", "\"lan\""] {
        once(&mut names, name.to_owned());
    }
    assert_eq!(names, ["\"lan\"", "\"lan-wg\""]);
}

#[test]
fn the_dhcp_limit_per_client_is_the_xdp_program_s() {
    // Decision 0086: the program in front of the stack lets a known
    // client through at the rate the ruleset means, its burst too.
    // Technique: equivalence of two independent tables (oracle: the
    // XDP program's own budget, which the kernel enforces first).
    use atomos_ingress_definition::budgets::{Budget, Class, Scope, rate};
    let program = rate(Budget {
        class: Class::Dhcp,
        scope: Scope::Source,
    })
    .expect("a budget per client");
    let limit = atomos_config::openings::DHCP;
    assert_eq!(
        (
            u64::from(limit.rate.get()),
            u64::from(limit.per.seconds()),
            u64::from(limit.burst.get()),
            limit.by
        ),
        (
            program.frames,
            program.seconds,
            program.burst,
            atomos_config::openings::Source::Hardware
        )
    );
}

#[test]
fn a_slot_the_context_does_not_hold_stops_the_build_with_the_name_in_it() {
    // The state the module is written to make impossible, reached directly:
    // the template names something nobody set. Before decision 0014 this
    // left the word in the ruleset and nftables read it as a rule.
    let error =
        ruleset("{{ sets }}\n", &atomos_template::Context::new()).expect_err("a name nobody set");
    let said = error.to_string();
    assert!(said.contains("firewall"), "{said}");
    assert!(said.contains("could not be rendered"), "{said}");
}

#[test]
fn the_baseline_names_exactly_the_slots_a_step_carries() {
    // The two lists are one list, and this is what says so: a slot in the
    // ruleset that no step fills is a build that stops, and a slot in a step
    // that the ruleset ignores is a value nobody uses.
    let mut context = atomos_template::Context::new();
    for slot in SLOTS {
        assert!(
            BASELINE.contains(&format!("{{{{ {slot} }}}}")),
            "the ruleset does not use {slot}"
        );
        context.set(*slot, String::new());
    }
    let empty = ruleset(BASELINE, &context).expect("every slot is filled");
    assert!(
        !empty.contains("{{"),
        "nothing is left unrendered:\n{empty}"
    );
    assert!(empty.contains("policy drop;"), "{empty}");
}

#[test]
fn the_ruleset_declares_one_table_the_one_the_base_is_judged_by() {
    // `layers:lower_layers_serve` reads the base's own table of the
    // ruleset by `atomos_feeds::sets::TABLE`, and a table of any other name
    // is the workload's (the cluster's QEMU run of 2026-12-25: k3s deletes
    // and makes its own at each start). The ruleset, rendered with every
    // slot empty, flushes the ruleset and declares that one table, at the
    // start of a line as nftables' grammar has it, and no other.
    let mut context = atomos_template::Context::new();
    for slot in SLOTS {
        context.set(*slot, String::new());
    }
    let empty = ruleset(BASELINE, &context).expect("every slot is filled");
    let declared: Vec<&str> = empty
        .lines()
        .filter(|line| line.starts_with("table "))
        .collect();
    assert_eq!(
        declared,
        [format!("table {} {{", atomos_feeds::sets::TABLE)],
        "{empty}"
    );
    assert!(empty.starts_with("flush ruleset\n"), "{empty}");
}

/// The scan service's browse in a whole ruleset, as the plan carries it
/// where the machine runs the service: what no integration test can
/// reach while the Desktop root does not take the service (roadmap
/// M22.130), for the module writes it only there.
mod browsing {
    use atomos_modulekit::material::Generated;
    use atomos_modulekit::module::Legacy as _;

    use super::super::{Browse, Firewall, browse, rendered};

    /// A desktop session for Ada, which runs the scan service once the
    /// Desktop root takes it.
    const DESKTOP: &str = "target: vm\nusers:\n  - name: ada\n    service: false\n    \
                           shell: /bin/bash\ndesktop:\n  users: [ada]\n";

    /// A desktop machine's ruleset with the scan service's browse in it.
    /// Not held to the proof before the version: its reader takes no set
    /// of an address and a port yet, which roadmap M22.130 teaches it
    /// before the service is carried; nftables takes it, by
    /// `the_scan_service_s_browse_is_answered_through_the_ruleset`.
    fn written() -> String {
        let config = atomos_config::recommended::on("domain: home.arpa\n", DESKTOP)
            .expect("the configuration reads");
        let browse = browse(true);
        let step = Firewall
            .steps(&config, &Generated::default())
            .expect("its steps")
            .remove(0)
            .with("browse_sets", browse.sets)
            .with("browse_asked", browse.asked)
            .with("browse_answers", browse.answers);
        rendered(&step).expect("rendered")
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
        assert_eq!(browse(false), Browse::default());
        let written = written();
        for line in [
            "\tset scans.asked {\n\t\ttype ipv4_addr . inet_service\n\t\tsize 240\n\
             \t\tflags dynamic,timeout\n\t\ttimeout 1500ms\n\t\tgc-interval 10s\n\t}\n",
            "\tset scans.asked.6 {\n\t\ttype ipv6_addr . inet_service\n\t\tsize 240\n\
             \t\tflags dynamic,timeout\n\t\ttimeout 1500ms\n\t\tgc-interval 10s\n\t}\n",
            "\t\tmeta skuid \"atomos-scand\" ip daddr 224.0.0.251 udp dport 5353 update \
             @scans.asked { ip saddr . udp sport }\n",
            "\t\tmeta skuid \"atomos-scand\" ip6 daddr ff02::fb udp dport 5353 update \
             @scans.asked.6 { ip6 saddr . udp sport }\n",
            "\t\tudp sport 5353 ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, \
             100.64.0.0/10, 169.254.0.0/16 } ip daddr . udp dport @scans.asked accept\n",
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
    /// collection's interval as the ruleset says them, read in nft(8)'s
    /// units of time.
    #[test]
    fn a_set_of_the_browse_holds_twice_every_port_asked_from_until_it_is_collected() {
        let written = written();
        for set in ["scans.asked", "scans.asked.6"] {
            let declared = |key: &str| -> &str {
                written
                    .split(&format!("set {set} {{"))
                    .nth(1)
                    .and_then(|declaration| {
                        declaration
                            .lines()
                            .take_while(|line| line.trim() != "}")
                            .find_map(|line| line.trim().strip_prefix(key))
                    })
                    .unwrap_or_else(|| panic!("{key} of {set} in:\n{written}"))
            };
            let held: u64 = declared("size ").parse().expect("a count");
            let kept = milliseconds(declared("timeout ")) + milliseconds(declared("gc-interval "));
            let asked = u64::try_from(atomos_mdns::browse::QUERIES_A_SECOND).expect("a count")
                * kept.div_ceil(1000);
            assert!(
                held >= 2 * asked,
                "{set}: {held} elements for twice {asked}"
            );
        }
    }

    /// A span of time as nft(8) writes one -- numbers each with its
    /// unit, `d`, `h`, `m`, `s` or `ms`, `1s500ms` say -- in
    /// milliseconds.
    fn milliseconds(said: &str) -> u64 {
        let mut total = 0;
        let mut rest = said;
        while !rest.is_empty() {
            let digits = rest
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(rest.len());
            let number: u64 = rest[..digits]
                .parse()
                .unwrap_or_else(|_| panic!("{said:?}"));
            rest = &rest[digits..];
            let unit = rest
                .find(|c: char| c.is_ascii_digit())
                .unwrap_or(rest.len());
            let (_, scale) = [
                ("d", 86_400_000),
                ("h", 3_600_000),
                ("m", 60_000),
                ("s", 1_000),
                ("ms", 1),
            ]
            .into_iter()
            .find(|(name, _)| *name == &rest[..unit])
            .unwrap_or_else(|| panic!("no unit of time in {said:?}"));
            total += number * scale;
            rest = &rest[unit..];
        }
        total
    }

    /// Requirement: a responder's unicast answer to the scan service's
    /// browse reaches the port the browse asked from, and nothing else
    /// from port 5353 does (decision 0224, RFC 6762 section 6.7), over
    /// IPv4 and over IPv6. Technique: partition -- each family, and the
    /// scan service's account the uid that asks or another, the control
    /// -- as a packet test through the ruleset as it is written where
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
        let written = written();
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

/// Unbound's port of the resolver's front, which the front's account alone
/// reaches (Q-634; the coordinator's ruling of 2026-12-28).
mod reserved {
    use atomos_modulekit::material::Generated;
    use atomos_modulekit::module::Legacy as _;

    use super::super::{Firewall, rendered, reserved};

    /// A router of `lan` whose vault opens at boot: it serves DNS over TLS.
    const ROUTER: &str =
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n";

    /// Its project's networks.
    const NETWORKS: &str = "domain: home.arpa\nnetworks:\n  - name: lan\n    vlan: 10\n    \
                            range: 192.168.10.0/24\n    internet: none\n";

    /// The ruleset the firewall module writes for `source`, and its claims.
    fn written(source: &str) -> (String, Vec<atomos_config::expectations::Expectation>) {
        let config =
            atomos_config::recommended::on(NETWORKS, source).expect("the configuration reads");
        let step = Firewall
            .steps(&config, &Generated::default())
            .expect("its steps")
            .remove(0);
        (
            rendered(&step).expect("rendered"),
            atomos_config::expectations::derive(&config),
        )
    }

    /// Requirement: where the machine serves DNS over TLS, every account's
    /// connection to Unbound's port of the front is reset but the front's
    /// account's, by its name, over IPv4 and IPv6 (the family `inet`), in
    /// the output chain -- and the claim's breaker takes away exactly
    /// those rules; where it serves none, nothing of the port is written.
    /// Technique: equivalence partitioning -- a router, a machine of its
    /// network that serves it nothing. Oracle: the one declaration both are written from,
    /// `crate::unbound::FRONT_ONLY`, and the claim's own needle.
    #[test]
    fn the_front_s_account_alone_reaches_unbound_s_port_of_it() {
        assert_eq!(reserved(None), "");
        let rules = "\t\toifname \"lo\" tcp dport 8853 meta skuid \"atomos-resolver-tls\" accept\n\
                     \t\toifname \"lo\" tcp dport 8853 reject with tcp reset\n";
        assert!(
            reserved(Some(crate::unbound::FRONT_ONLY)).ends_with(rules),
            "{}",
            reserved(Some(crate::unbound::FRONT_ONLY))
        );
        let (ruleset, claims) = written(ROUTER);
        let output = ruleset
            .find("hook output priority filter")
            .expect("its output chain");
        let at = ruleset.find(rules).expect("the rules for the port");
        assert!(output < at, "{ruleset}");
        // The breaker's needle, as the claim writes it, finds those two
        // lines and no other.
        let claim = claims
            .iter()
            .find(|claim| claim.id == "dns:proxied_for_the_front_alone")
            .expect("claimed");
        let atomos_config::expectations::Breaker::Commands { breaks, .. } = &claim.breaker else {
            panic!("broken by commands: {:?}", claim.breaker);
        };
        let needle = "tcp dport 8853";
        assert!(
            breaks.contains(&format!("grep -F -- '{needle}'")),
            "{breaks}"
        );
        assert_eq!(
            ruleset.lines().filter(|line| line.contains(needle)).count(),
            2,
            "{ruleset}"
        );
        let (alone, _) = written("networks:\n  - network: lan\n    address: 192.168.10.5\n");
        assert!(!alone.contains("8853"), "{alone}");
    }
}
