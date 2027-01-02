// SPDX-License-Identifier: Apache-2.0

//! The operator's tests (Q-186, Q-254): each kind a claim, from inside
//! and from outside.

use atomos_config::expectations::{
    Action, Breaker, Check, Expectation, Level, PACKAGE_LIST, Stopped,
};
use atomos_test_world::answer::Outcome;
use atomos_test_world::steps::Role;

use super::common::claims::{claims, claims_on};
use super::common::projects::{alone, on};
use super::held_apart;

/// The claim the operator's test `name` derives, from `block` under `tests:`.
fn test_claim(block: &str, name: &str) -> Expectation {
    the_test(claims(&format!("tests:\n{block}")), name)
}

/// The claim of the operator's test `name` among `claims`.
fn the_test(claims: Vec<Expectation>, name: &str) -> Expectation {
    claims
        .into_iter()
        .find(|claim| claim.id == format!("tests:{name}"))
        .unwrap_or_else(|| panic!("tests:{name} is claimed"))
}

/// Whether a command claim's words hold, run here -- the image's list of
/// its packages, which this machine has none of, read from the fixture's.
fn holds_here(check: &Check) -> bool {
    let Check::CommandSucceeds { argv } = check else {
        panic!("{check:?}")
    };
    let list = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/packages/list");
    atomos_testkit::run::command(&argv[0])
        .args(
            argv[1..]
                .iter()
                .map(|word| word.replace(PACKAGE_LIST, list)),
        )
        .status()
        .expect("it runs")
        .success()
}

#[test]
fn an_operators_test_is_a_claim_of_its_kind_and_not_turns_it_round() {
    // Q-186: each kind a check the daemon asks already, by its own id.
    let backup = test_claim(
        "  - name: backup\n    file: /srv/backup/last\n    contains: ok\n",
        "backup",
    );
    assert_eq!(
        backup.check,
        Check::FileContains {
            path: "/srv/backup/last".to_owned(),
            needle: "ok".to_owned()
        }
    );
    assert_eq!(backup.origin.field(), "tests.file");
    assert_eq!(backup.breaker, Breaker::OfItsKind);
    let not_there = test_claim(
        "  - name: gone\n    file: /usr/sbin/telnetd\n    holds: false\n",
        "gone",
    );
    assert_eq!(
        not_there.check,
        Check::CommandSucceeds {
            argv: ["test", "!", "-e", "/usr/sbin/telnetd"]
                .map(str::to_owned)
                .to_vec()
        }
    );
    // Turned round, it is broken by making it true for a moment.
    assert_eq!(
        not_there.breaker,
        Breaker::Commands {
            breaks: "touch '/usr/sbin/telnetd'".to_owned(),
            mends: "rm '/usr/sbin/telnetd'".to_owned(),
            outcome: Outcome::Otherwise,
        }
    );
    let quiet = test_claim(
        "  - name: quiet\n    file: /etc/motd\n    contains: Debian\n    holds: false\n",
        "quiet",
    );
    let Breaker::Commands {
        breaks, outcome, ..
    } = &quiet.breaker
    else {
        panic!("{quiet:?}");
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert!(
        breaks.ends_with("printf '%s\\n' 'Debian' >> '/etc/motd'"),
        "{breaks}"
    );
    let running = test_claim(
        "  - name: running\n    unit: telnet.socket\n    holds: false\n",
        "running",
    );
    assert!(
        matches!(&running.breaker, Breaker::Commands { breaks, outcome: Outcome::Otherwise, .. } if breaks.starts_with("systemctl start")),
        "{running:?}"
    );
    let wiki = test_claim("  - name: wiki\n    unit: wiki.service\n", "wiki");
    assert_eq!(wiki.level, Level::Three);
    assert_eq!(
        wiki.breaker,
        Breaker::Stopped(Stopped::units(["wiki.service"], Outcome::Otherwise))
    );
    // A mount by its unit, as systemd escapes the path into its name.
    let kept = test_claim("  - name: kept\n    mount: /srv/a-b\n", "kept");
    assert_eq!(
        kept.breaker,
        Breaker::Stopped(Stopped::units(["srv-a\\x2db.mount"], Outcome::Otherwise))
    );
    let stopped = test_claim(
        "  - name: wiki\n    unit: wiki.service\n    holds: false\n",
        "wiki",
    );
    // Turned round, a unit's run is asked of the same run as every derived
    // claim asks it, its negation: no command of its own.
    assert_eq!(
        stopped.check,
        Check::UnitInactive {
            unit: "wiki.service".to_owned()
        }
    );
    assert_eq!(
        wiki.check,
        Check::UnitActive {
            unit: "wiki.service".to_owned()
        }
    );
    let forwarding = test_claim(
        "  - name: forwarding\n    sysctl: net.ipv4.ip_forward\n    value: \"1\"\n",
        "forwarding",
    );
    assert_eq!(
        forwarding.check,
        Check::KernelSetting {
            name: "net.ipv4.ip_forward".to_owned(),
            value: "1".to_owned(),
            held: true,
        }
    );
}

#[test]
fn an_operators_kernel_setting_test_turned_round_holds_another_value() {
    // Q-186: `holds: false` turns a setting's claim round, as it does every
    // kind: the setting holds another value than the one named.
    let routed = test_claim(
        "  - name: forwarding\n    sysctl: net.ipv4.ip_forward\n    value: \"0\"\n    \
         holds: false\n",
        "forwarding",
    );
    assert_eq!(
        routed.check,
        Check::KernelSetting {
            name: "net.ipv4.ip_forward".to_owned(),
            value: "0".to_owned(),
            held: false,
        }
    );
}

/// The claim the operator's test `name` derives on a machine with an uplink
/// and two networks of its own -- so a domain, and a vault for its CA --
/// from `block` under `tests:`.
fn outside_claim(block: &str, name: &str) -> Expectation {
    the_test(
        claims_on(
            "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: \
             lan\n    vlan: 10\n    range: 192.168.10.0/24\n  - name: dmz\n    vlan: 20\n    \
             range: 172.16.20.0/24\n",
            &format!(
                "tests:\n{block}networks:\n  - network: uplink\n  - network: lan\n    role: \
                 provider\n  - network: dmz\n    role: provider\ndns:\n  upstream: [9.9.9.9, \
                 149.112.112.112]\nvault:\n  unlock: passphrase\n"
            ),
        ),
        name,
    )
}

#[test]
fn an_operators_test_from_outside_is_the_prober_s_claim_of_its_kind() {
    // Q-186: a port, a route and an echo, asked from the network `from`
    // names -- each a claim the prober asks already, broken as its kind is.
    let ssh = outside_claim("  - name: ssh\n    port: tcp/22\n    from: lan\n", "ssh");
    assert_eq!(
        ssh.check,
        Check::PortReachableFrom {
            network: "lan".to_owned(),
            on: "lan".to_owned(),
            port: atomos_config::schema::firewall::Port::tcp(22)
        }
    );
    assert_eq!(
        (ssh.origin.field(), ssh.level, &ssh.breaker),
        ("tests.port", Level::Three, &Breaker::OfItsKind)
    );
    let elsewhere = outside_claim(
        "  - name: ssh\n    port: tcp/22\n    network: lan\n    from: dmz\n    holds: false\n",
        "ssh",
    );
    assert_eq!(
        elsewhere.check,
        Check::PortNotReachableFrom {
            network: "dmz".to_owned(),
            on: "lan".to_owned(),
            port: atomos_config::schema::firewall::Port::tcp(22)
        }
    );
    let route = |block: &str| outside_claim(block, "r").check;
    assert_eq!(
        route("  - name: r\n    route: uplink\n    from: lan\n"),
        Check::RoutesFrom {
            from: "lan".to_owned(),
            to: "uplink".to_owned(),
        }
    );
    assert_eq!(
        route("  - name: r\n    route: dmz\n    port: tcp/443\n    from: lan\n"),
        Check::ForwardsPort {
            from: "lan".to_owned(),
            to: "dmz".to_owned(),
            port: atomos_config::schema::firewall::Port::tcp(443),
        }
    );
    assert_eq!(
        route("  - name: r\n    route: lan\n    port: udp/53\n    from: dmz\n    holds: false\n"),
        Check::DoesNotRouteFrom {
            from: "dmz".to_owned(),
            to: "lan".to_owned(),
            port: Some(atomos_config::schema::firewall::Port::udp(53))
        }
    );
    assert_eq!(
        route("  - name: r\n    route: lan\n    from: dmz\n    holds: false\n"),
        Check::DoesNotRouteFrom {
            from: "dmz".to_owned(),
            to: "lan".to_owned(),
            port: None
        }
    );
    for (not, answered) in [("", true), ("    holds: false\n", false)] {
        let echo = outside_claim(
            &format!("  - name: e\n    ping: uplink\n    from: lan\n{not}"),
            "e",
        );
        assert_eq!(
            echo.check,
            Check::Echoed {
                from: "lan".to_owned(),
                to: "uplink".to_owned(),
                answered
            }
        );
        assert_eq!(echo.origin.field(), "tests.ping");
    }
}

#[test]
fn an_operators_name_is_asked_of_the_resolver_and_broken_by_telling_it_otherwise() {
    // Technique: decision table -- the network asked at and from, served
    // or not, and whether the name is to resolve. Oracle: Q-230 and the
    // view a client of a served network is answered from first
    // (unbound.md): broken in that network's view, through the control
    // socket, and mended by taking the zone away. Whether the view
    // holds the name is no input: a zone of the name's own answers it
    // either way, which the oracle
    // `the_names_a_router_answers_fail_from_the_network_while_their_breakers_hold`
    // (atomos-modules) asserts against the pinned Unbound.
    let found = outside_claim(
        "  - name: n\n    resolves: wiki.example.org\n    authenticated: true\n    network: dmz\n    \
         from: dmz\n",
        "n",
    );
    assert_eq!(
        found.check,
        Check::Resolves(atomos_config::expectations::NameFrom {
            network: "dmz".to_owned(),
            on: "dmz".to_owned(),
            name: "wiki.example.org".to_owned(),
            address: None,
            dnssec: true,
            answered: true
        })
    );
    assert_eq!(found.origin.field(), "tests.resolves");
    // Asked at dmz's address from dmz, which it serves: told nowhere in
    // dmz's view, which the asker is answered from.
    assert_eq!(
        found.breaker,
        Breaker::Commands {
            breaks: "/usr/lib/atomos/atomos-testd view-local-zone 'dmz' 'wiki.example.org.' \
                     always_nxdomain"
                .to_owned(),
            mends: "/usr/lib/atomos/atomos-testd view-local-zone-remove 'dmz' \
                    'wiki.example.org.'"
                .to_owned(),
            outcome: Outcome::Otherwise,
        }
    );
    // Written whole, with the root's dot, the same name.
    let whole = outside_claim(
        "  - name: n\n    resolves: wiki.example.org.\n    from: dmz\n",
        "n",
    );
    assert_eq!(whole.breaker, found.breaker);
    // Turned round, with the address it is not to resolve to: told it is
    // there alone, in a zone of its own.
    let refused = outside_claim(
        "  - name: n\n    resolves: intranet.example.org\n    address: 192.168.50.5\n    \
         from: lan\n    holds: false\n",
        "n",
    );
    assert!(
        matches!(&refused.check, Check::Resolves(asked)
            if asked.address.as_deref() == Some("192.168.50.5") && !asked.answered),
        "{refused:?}"
    );
    assert_eq!(
        refused.breaker,
        Breaker::Commands {
            breaks: "/usr/lib/atomos/atomos-testd view-local-zone 'lan' 'intranet.example.org.' \
                     static && /usr/lib/atomos/atomos-testd view-local-data 'lan' \
                     'intranet.example.org.' '192.168.50.5'"
                .to_owned(),
            mends: "/usr/lib/atomos/atomos-testd view-local-zone-remove 'lan' \
                    'intranet.example.org.'"
                .to_owned(),
            outcome: Outcome::Otherwise,
        }
    );
    // Turned round, with no address: at one of TEST-NET-1's.
    let nowhere = outside_claim(
        "  - name: n\n    resolves: intranet.example.org\n    from: lan\n    holds: false\n",
        "n",
    );
    let Breaker::Commands {
        breaks, outcome, ..
    } = &nowhere.breaker
    else {
        panic!("{nowhere:?}");
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert!(
        breaks.ends_with(" view-local-data 'lan' 'intranet.example.org.' '192.0.2.53'"),
        "{breaks}"
    );
}

#[test]
fn an_operators_name_on_a_network_its_resolver_does_not_serve_is_never_broken() {
    use atomos_config::expectations::Why;

    // Technique: decision table, the row of
    // `an_operators_name_is_asked_of_the_resolver_and_broken_by_telling_it_otherwise`
    // where atomos's resolver answers nobody: asked at uplink's address
    // from uplink, which the machine does not serve. Oracle: the networks
    // Unbound serves (unbound.md): never broken, either way round. One asked
    // at one network from another is refused when the file is read
    // (`a_test_is_asked_at_the_machine_s_address_where_an_answer_can_come`).
    for asked in ["    from: uplink\n", "    from: uplink\n    holds: false\n"] {
        let unanswered = outside_claim(
            &format!("  - name: n\n    resolves: intranet.example.org\n{asked}"),
            "n",
        );
        assert!(
            matches!(unanswered.breaker, Breaker::Unbreakable(Why::Operators, said)
                if said.contains("a service of the operator's")),
            "{asked}: {:?}",
            unanswered.breaker
        );
    }
}

#[test]
fn an_operators_page_is_asked_as_a_browser_asks_it() {
    let page = outside_claim(
        "  - name: p\n    http: https://wiki.example.org/health\n    contains: ok\n    \
         timeout: 30s\n    network: dmz\n    from: dmz\n",
        "p",
    );
    assert_eq!(
        page.check,
        Check::Page(atomos_config::expectations::PageFrom {
            network: "dmz".to_owned(),
            on: "dmz".to_owned(),
            url: "https://wiki.example.org/health".to_owned(),
            method: "GET".to_owned(),
            body: None,
            status: 200,
            holds: atomos_config::expectations::Holding::Text("ok".to_owned()),
            seconds: 30,
            answered: true
        })
    );
    assert_eq!(
        (page.origin.field(), &page.breaker),
        ("tests.http", &Breaker::OfItsKind)
    );
    // Turned round, nothing here can make the machine answer it so.
    let otherwise = outside_claim(
        "  - name: p\n    http: http://wiki.example.org/admin\n    status: 200\n    \
         from: lan\n    holds: false\n",
        "p",
    );
    assert!(
        matches!(&otherwise.check, Check::Page(asked) if !asked.answered && asked.seconds == 10),
        "{otherwise:?}"
    );
    assert!(matches!(otherwise.breaker, Breaker::Unbreakable(..)));
}

#[test]
fn an_operators_certificate_clock_and_address_are_the_prober_s_claims() {
    let claim = |block: &str| outside_claim(block, "t");
    let site =
        claim("  - name: t\n    tls: wiki.example.org:8443\n    network: dmz\n    from: dmz\n");
    assert_eq!(
        site.check,
        Check::Certified(atomos_config::expectations::CertFrom {
            network: "dmz".to_owned(),
            on: "dmz".to_owned(),
            name: "wiki.example.org".to_owned(),
            port: 8443,
            valid_for: None,
            answered: true
        })
    );
    assert_eq!(
        (site.origin.field(), &site.breaker),
        ("tests.tls", &Breaker::OfItsKind)
    );
    assert!(matches!(
        claim("  - name: t\n    tls: wiki.example.org\n    from: lan\n").check,
        Check::Certified(atomos_config::expectations::CertFrom { port: 443, .. })
    ));
    let clock = claim("  - name: t\n    ntp: lan\n    from: dmz\n    holds: false\n");
    assert_eq!(
        clock.check,
        Check::Clocked {
            network: "dmz".to_owned(),
            on: "lan".to_owned(),
            answered: false
        }
    );
    // Turned round, nothing here makes a clock answer that is not to.
    assert!(matches!(clock.breaker, Breaker::Unbreakable(..)));
    let leased = claim("  - name: t\n    dhcp: 192.168.10.100-192.168.10.200\n    from: lan\n");
    assert_eq!(
        leased.check,
        Check::Leased {
            network: "lan".to_owned(),
            within: "192.168.10.100-192.168.10.200".to_owned(),
            answered: true
        }
    );
    assert_eq!(
        (leased.origin.field(), leased.level),
        ("tests.dhcp", Level::Three)
    );
}

/// Requirement M3.150, a page's claims by equivalence partition (the
/// kinds' table in docs/schema/README.md the oracle): a request with its
/// method and its body -- its media type by the file's ending, its content
/// left to `atomos test` -- and a page asked without one; a node with and
/// without its value, turned round unbreakable.
#[test]
fn an_application_s_request_and_a_node_of_its_answer_are_the_prober_s_claims() {
    use atomos_config::expectations::{Body, Holding, PageFrom, Why};

    let put = outside_claim(
        "  - name: p\n    http: http://sensor.example.org/readings\n    method: PUT\n    \
         body: tests/reading.json\n    status: 201\n    from: lan\n",
        "p",
    );
    assert_eq!(
        put.check,
        Check::Page(PageFrom {
            network: "lan".to_owned(),
            on: "lan".to_owned(),
            url: "http://sensor.example.org/readings".to_owned(),
            method: "PUT".to_owned(),
            body: Some(Body {
                from: "tests/reading.json".to_owned(),
                media_type: "application/json",
            }),
            status: 201,
            holds: Holding::Status,
            seconds: 10,
            answered: true
        })
    );
    assert_eq!(put.breaker, Breaker::OfItsKind);
    let node = |block: &str| outside_claim(block, "n");
    let state = node(
        "  - name: n\n    http: http://sensor.example.org/state\n    json: $.state\n    \
         value: up\n    from: lan\n",
    );
    assert!(
        matches!(&state.check, Check::Page(PageFrom { method, holds: Holding::Node { path, value }, answered: true, .. })
            if method == "GET" && path == "$.state" && value.as_deref() == Some("up")),
        "{state:?}"
    );
    assert_eq!(state.breaker, Breaker::OfItsKind);
    let nothing = node(
        "  - name: n\n    http: http://sensor.example.org/state\n    \
         json: \"$.sensors[?@.state == 'faulty']\"\n    from: lan\n    holds: false\n",
    );
    assert!(
        matches!(
            &nothing.check,
            Check::Page(PageFrom {
                holds: Holding::Node { value: None, .. },
                answered: false,
                ..
            })
        ),
        "{nothing:?}"
    );
    assert!(matches!(
        nothing.breaker,
        Breaker::Unbreakable(Why::TurnedRound, _)
    ));
}

/// Requirement M3.150, a request's media type by equivalence partition of
/// its file's ending, the oracle the registered types the function's
/// documentation names: each format by each of its endings, in any case and
/// under a directory; a name of no ending, one of another and one whose
/// only dot is a directory's are bytes nothing is said of.
#[test]
fn a_request_s_media_type_is_the_registered_one_of_its_file_s_ending() {
    use atomos_config::expectations::media_type;

    for (from, media) in [
        ("reading.json", "application/json"),
        ("tests/feed.XML", "application/xml"),
        ("a.yaml", "application/yaml"),
        ("a.yml", "application/yaml"),
        ("page.html", "text/html; charset=utf-8"),
        ("page.htm", "text/html; charset=utf-8"),
        ("rows.csv", "text/csv; charset=utf-8"),
        ("note.txt", "text/plain; charset=utf-8"),
        ("firmware.bin", "application/octet-stream"),
        ("README", "application/octet-stream"),
        ("v1.json.d/README", "application/octet-stream"),
    ] {
        assert_eq!(media_type(from), media, "{from}");
    }
}

/// Requirement M3.150, a horizon in seconds, and a journal's line by each
/// of its three, unbreakable either way (the kinds' table the oracle).
#[test]
fn a_horizon_and_a_journal_s_line_are_claims_of_their_kind() {
    use atomos_config::expectations::{CertFrom, LoggedBy, Why};

    let horizon = outside_claim(
        "  - name: t\n    tls: wiki.example.org\n    valid_for: 30d\n    from: lan\n",
        "t",
    );
    assert!(
        matches!(
            horizon.check,
            Check::Certified(CertFrom {
                valid_for: Some(2_592_000),
                answered: true,
                ..
            })
        ),
        "{horizon:?}"
    );
    assert_eq!(horizon.breaker, Breaker::OfItsKind);
    for (block, logged) in [
        (
            "    contains: started\n",
            LoggedBy {
                unit: "sensor.service".to_owned(),
                contains: Some("started".to_owned()),
                message_id: None,
                severity: None,
                logged: true,
            },
        ),
        (
            "    message_id: 39f53479d3a045ac8e11786248231fbf\n",
            LoggedBy {
                unit: "sensor.service".to_owned(),
                contains: None,
                message_id: Some("39f53479d3a045ac8e11786248231fbf".to_owned()),
                severity: None,
                logged: true,
            },
        ),
        (
            "    severity: err\n    holds: false\n",
            LoggedBy {
                unit: "sensor.service".to_owned(),
                contains: None,
                message_id: None,
                severity: Some(atomos_journal::Priority::Error),
                logged: false,
            },
        ),
    ] {
        let said = test_claim(
            &format!("  - name: j\n    journal: sensor.service\n{block}"),
            "j",
        );
        assert_eq!(said.check, Check::Logged(logged), "{block}");
        assert_eq!(
            (said.origin.field(), said.level),
            ("tests.journal", Level::Three)
        );
        assert!(
            matches!(said.breaker, Breaker::Unbreakable(Why::Said, _)),
            "{block}"
        );
    }
}

#[test]
fn an_operators_security_tests_are_asked_as_a_stranger_asks() {
    use atomos_config::schema::firewall::Port;
    let claim = |block: &str| outside_claim(block, "t");
    let exposed = claim("  - name: t\n    reachable: [tcp/443, udp/51820]\n    from: uplink\n");
    assert_eq!(
        exposed.check,
        Check::Exposed {
            network: "uplink".to_owned(),
            on: "uplink".to_owned(),
            ports: vec![Port::tcp(443), Port::udp(51820)],
            answered: true
        }
    );
    assert_eq!(
        (exposed.origin.field(), &exposed.breaker),
        ("tests.reachable", &Breaker::OfItsKind)
    );
    assert!(matches!(
        claim("  - name: t\n    reachable: []\n    from: uplink\n").check,
        Check::Exposed { ref ports, answered: true, .. } if ports.is_empty()
    ));
    let clear = claim("  - name: t\n    encrypted: tcp/8080\n    from: lan\n    holds: false\n");
    assert_eq!(
        clear.check,
        Check::Encrypted {
            network: "lan".to_owned(),
            on: "lan".to_owned(),
            port: Port::tcp(8080),
            answered: false
        }
    );
    assert!(matches!(clear.breaker, Breaker::Unbreakable(..)));
    // An SSH server's audit broken as its own claim's is: a weak MAC
    // offered first; a TLS server this file does not describe, not at all.
    let ssh = claim("  - name: t\n    audit: ssh\n    network: dmz\n    from: dmz\n");
    assert_eq!(
        ssh.check,
        Check::Audited {
            network: "dmz".to_owned(),
            on: "dmz".to_owned(),
            target: "ssh".to_owned(),
            answered: true
        }
    );
    assert!(
        matches!(&ssh.breaker, Breaker::Commands { breaks, outcome: Outcome::Otherwise, .. } if breaks.contains("hmac-sha1")),
        "{ssh:?}"
    );
    let elsewhere = claim("  - name: t\n    audit: shop.example.net\n    from: lan\n");
    assert!(matches!(elsewhere.breaker, Breaker::Unbreakable(..)));
}

#[test]
fn an_operators_command_runs_as_written_and_runs_out_of_time_failing_either_way() {
    // No shell reads its words; turned round, it holds where the command
    // fails -- and not where it ran out of time, which is no answer.
    let ran = |block: &str| holds_here(&test_claim(block, "check").check);
    assert!(ran("  - name: check\n    command: [/bin/true]\n"));
    assert!(!ran("  - name: check\n    command: [/bin/false]\n"));
    assert!(ran(
        "  - name: check\n    command: [/bin/false]\n    holds: false\n"
    ));
    assert!(!ran(
        "  - name: check\n    command: [/bin/true]\n    holds: false\n"
    ));
    assert!(!ran(
        "  - name: check\n    command: [/bin/sleep, \"5\"]\n    timeout: 1s\n"
    ));
    assert!(
        !ran(
            "  - name: check\n    command: [/bin/sleep, \"5\"]\n    timeout: 1s\n    holds: false\n"
        ),
        "out of time is no failure to turn round"
    );
    // A word a shell would read is handed over as it is.
    assert!(ran(
        "  - name: check\n    command: [/usr/bin/test, \"$HOME; false\", =, \"$HOME; false\"]\n"
    ));
    let check = test_claim("  - name: check\n    command: [/bin/true]\n", "check");
    assert_eq!(check.origin.field(), "tests.command");
    assert!(matches!(check.breaker, Breaker::Unbreakable(..)));
}

#[test]
fn a_test_of_steps_is_a_claim_of_its_steps_roles_and_a_claim_each_step() {
    // Decision 0277 §3 and §6: the test a claim the run answers, of kind
    // `steps` with each step's role in order; each step a claim of its own,
    // `tests:<name>/<number>` -- a check as the test it reads as is claimed,
    // an act as an act, upgrading not built.
    let claims = claims(
        "tests:\n  - name: seeded\n    steps:\n\
         \x20     - command: [/usr/bin/curl, -fsS, -X, POST, http://localhost/seed]\n\
         \x20     - restart: readings.service\n\
         \x20     - journal: readings.service\n        contains: seeded\n\
         \x20     - disturb: reboot\n\
         \x20     - file: /srv/readings/seed\n\
         \x20     - upgrade: readings\n\
         \x20     - unit: readings.service\n",
    );
    let test = the_test(claims.clone(), "seeded");
    assert_eq!(
        test.check,
        Check::Steps(vec![
            Role::CheckedAct,
            Role::Act,
            Role::Check,
            Role::Act,
            Role::Check,
            Role::Act,
            Role::Check,
        ])
    );
    assert_eq!(test.origin.field(), "tests.steps");
    assert_eq!(test.level, Level::Three);
    assert!(matches!(test.breaker, Breaker::Unbreakable(..)));
    let step = |number: usize| the_test(claims.clone(), &format!("seeded/{number}"));
    // A check, claimed as its kind claims it, at its field among the steps.
    assert!(matches!(step(1).check, Check::CommandSucceeds { .. }));
    assert_eq!(step(1).origin.field(), "tests.steps.command");
    assert_eq!(step(5).origin.field(), "tests.steps.file");
    assert_eq!(step(5).breaker, Breaker::OfItsKind);
    // An act, done by the run, never broken.
    assert_eq!(
        step(2).check,
        Check::Act(Action::Restart("readings.service".to_owned()))
    );
    assert_eq!(step(2).origin.field(), "tests.steps.restart");
    assert!(matches!(step(2).breaker, Breaker::Unbreakable(..)));
    assert_eq!(
        step(4).check,
        Check::Act(Action::Disturb("reboot".to_owned()))
    );
    // Upgrading is not built (roadmap M3.158).
    let Check::Unbuilt { why, claim } = step(6).check else {
        panic!("{:?}", step(6).check);
    };
    assert!(why.contains("M3.158"), "{why}");
    assert_eq!(*claim, Check::Act(Action::Upgrade("readings".to_owned())));
    // No step is claimed twice, and none beyond the steps.
    assert_eq!(
        claims
            .iter()
            .filter(|claim| claim.id.starts_with("tests:seeded"))
            .count(),
        8
    );
}

#[test]
fn a_journal_step_after_an_act_reads_the_unit_s_lines_since_the_act() {
    // Logged after the command: what `logged_by` asked, as steps (decision
    // 0277 §3) -- a journal claim of the unit's line, which the daemon
    // reads since the mark before the act.
    let claims = claims(
        "tests:\n  - name: refused\n    steps:\n\
         \x20     - command: [/usr/bin/dig, listed.example]\n        timeout: 2min\n\
         \x20     - journal: unbound.service\n        contains: \"rpz: applied [feodo]\"\n",
    );
    let journal = the_test(claims, "refused/2");
    assert_eq!(journal.origin.field(), "tests.steps.journal");
    assert!(
        matches!(&journal.check, Check::Logged(_)),
        "{:?}",
        journal.check
    );
}

#[test]
fn the_ready_kinds_of_q_254_and_q_256_hold_here_as_they_hold_on_the_machine() {
    // Q-254: a group, a package of Debian's -- of a version beginning so --
    // a link and where it points, a port something listens on; Q-256: memory
    // available and space free, at least. Each turned round by `not`.
    // Technique: partition, each kind held and not. Oracle: what this
    // machine is, asked by the claim's own command.
    let ran = |block: &str| holds_here(&test_claim(block, "t").check);
    let both = |block: &str, holds: bool| {
        assert_eq!(ran(block), holds, "{block}");
        assert_eq!(
            ran(&format!("{block}    holds: false\n")),
            !holds,
            "turned round: {block}"
        );
    };
    both("  - name: t\n    group: root\n", true);
    both("  - name: t\n    group: no-such-group\n", false);
    both("  - name: t\n    package: coreutils\n", true);
    both(
        "  - name: t\n    package: coreutils\n    version: \"9\"\n",
        true,
    );
    both(
        "  - name: t\n    package: coreutils\n    version: \"1.\"\n",
        false,
    );
    both("  - name: t\n    package: no-such-package\n", false);
    both("  - name: t\n    link: /bin\n    to: usr/bin\n", true);
    both("  - name: t\n    link: /bin\n    to: /usr/bin\n", false);
    both(
        "  - name: t\n    link: /etc/hostname\n    to: anything\n",
        false,
    );
    // Memory and space are compared by the daemon itself, which says the
    // bytes it found (docs/boot/testd.md, "What it says"): the claim is the
    // bytes and the side of them, turned round by `not`.
    for (holds, at_least) in [("", true), ("    holds: false\n", false)] {
        assert_eq!(
            test_claim(&format!("  - name: t\n    memory: 1MiB\n{holds}"), "t").check,
            Check::MemoryAvailable {
                bytes: 1_048_576,
                at_least
            }
        );
        assert_eq!(
            test_claim(
                &format!("  - name: t\n    disk: /\n    free: 1KiB\n{holds}"),
                "t"
            )
            .check,
            Check::SpaceAvailable {
                path: "/".to_owned(),
                bytes: 1024,
                at_least
            }
        );
    }
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("a port");
    let port = listener.local_addr().expect("its address").port();
    both(&format!("  - name: t\n    listening: tcp/{port}\n"), true);
    // Not listening: the local end of a connection the test holds, whose
    // port nothing listens on and nothing else can take while it lasts -- a
    // port let go is free for a test beside this one to listen on at once.
    let held = std::net::TcpStream::connect(("127.0.0.1", port)).expect("a connection");
    let port = held.local_addr().expect("its end").port();
    both(&format!("  - name: t\n    listening: tcp/{port}\n"), false);
    let socket = std::net::UdpSocket::bind(("127.0.0.1", 0)).expect("a port");
    let port = socket.local_addr().expect("its address").port();
    both(&format!("  - name: t\n    listening: udp/{port}\n"), true);
    // A link broken by moving it aside, and put back.
    let link = test_claim(
        "  - name: t\n    link: /etc/alternatives/x\n    to: y\n",
        "t",
    );
    let Breaker::Commands {
        breaks,
        mends,
        outcome,
    } = &link.breaker
    else {
        panic!("{link:?}");
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert_eq!(
        breaks,
        "mv -T -- '/etc/alternatives/x' '/etc/alternatives/x.atomos-broken'"
    );
    assert_eq!(
        mends,
        "mv -T -- '/etc/alternatives/x.atomos-broken' '/etc/alternatives/x'"
    );
    assert_eq!(link.origin.field(), "tests.link");
}

#[test]
fn a_connection_is_timed_from_a_network_and_held_to_its_bound() {
    // Q-256: the bound beside the kind, at most; turned round, more.
    let lan = "domain: home.arpa\nnetworks:\n  - name: lan\n    vlan: 10\n    range: \
               192.168.10.0/24\n";
    let source = |tests: &str| {
        format!(
            "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: \
             provider\ntests:\n{tests}"
        )
    };
    let timed = "  - name: t\n    latency: tcp/22\n    within: 5ms\n    from: lan\n";
    let claim = the_test(claims_on(lan, &source(timed)), "t");
    assert_eq!(
        claim.check,
        Check::Latency {
            network: "lan".to_owned(),
            on: "lan".to_owned(),
            port: atomos_config::schema::firewall::Port::tcp(22),
            within: 5,
            answered: true,
        }
    );
    assert_eq!(claim.breaker, Breaker::OfItsKind);
    assert_eq!(claim.origin.field(), "tests.latency");
    let turned = the_test(
        claims_on(lan, &source(&format!("{timed}    holds: false\n"))),
        "t",
    );
    assert!(matches!(
        turned.check,
        Check::Latency {
            answered: false,
            ..
        }
    ));
    assert!(matches!(turned.breaker, Breaker::Unbreakable(..)));
    for (block, field) in [
        (
            "  - name: t\n    latency: tcp/22\n    from: lan\n",
            "tests.within",
        ),
        (
            "  - name: t\n    latency: udp/53\n    within: 5ms\n    from: lan\n",
            "tests.latency",
        ),
        (
            "  - name: t\n    latency: tcp/22\n    within: 5ms\n",
            "tests.from",
        ),
        (
            "  - name: t\n    port: tcp/22\n    within: 5ms\n    from: lan\n",
            "tests.within",
        ),
    ] {
        let parsed = on(lan, &source(block));
        let Err(atomos_config::error::Error::Invalid(refused)) = &parsed else {
            panic!("{block}: {parsed:?}");
        };
        assert_eq!(refused.field, field, "{block}");
    }
}

#[test]
fn a_ready_kind_is_held_to_what_it_takes() {
    for (block, field) in [
        ("  - name: t\n    link: /bin\n", "tests.to"),
        ("  - name: t\n    disk: /srv\n", "tests.free"),
        ("  - name: t\n    disk: srv\n    free: 1GiB\n", "tests.disk"),
        ("  - name: t\n    listening: 22\n", "tests.listening"),
        ("  - name: t\n    package: Not_A_Package\n", "tests.package"),
        (
            "  - name: t\n    group: sudo\n    version: \"1\"\n",
            "tests.version",
        ),
        ("  - name: t\n    user: root\n    to: x\n", "tests.to"),
        (
            "  - name: t\n    unit: a.service\n    free: 1GiB\n",
            "tests.free",
        ),
    ] {
        let parsed = alone(&format!("tests:\n{block}"));
        let Err(atomos_config::error::Error::Invalid(refused)) = &parsed else {
            panic!("{block}: {parsed:?}");
        };
        assert_eq!(refused.field, field, "{block}");
    }
    // A bound of nothing is no size, as it is read.
    for block in [
        "  - name: t\n    memory: 0MiB\n",
        "  - name: t\n    disk: /\n    free: 0GiB\n",
    ] {
        let parsed = alone(&format!("tests:\n{block}"));
        assert!(
            matches!(&parsed, Err(atomos_config::error::Error::Parse { message, .. })
                if message.starts_with("expected a size")),
            "{block}: {parsed:?}"
        );
    }
}

#[test]
fn an_operators_process_is_found_by_the_name_the_kernel_keeps() {
    // tee(1), which answers a line with it once it runs, beside the claim
    // alone (`held_apart`): a name none of the claim's own processes has.
    let ran = |block: &str| held_apart(&["tee"], &test_claim(block, "p").check);
    assert!(ran("  - name: p\n    process: tee\n"));
    assert!(!ran("  - name: p\n    process: tee\n    holds: false\n"));
    assert!(!ran("  - name: p\n    process: no-such-thing\n"));
    assert!(ran(
        "  - name: p\n    process: no-such-thing\n    holds: false\n"
    ));
    // A name that is only part of another's is none.
    assert!(!ran("  - name: p\n    process: te\n"));
}

#[test]
fn a_test_s_files_are_in_the_world_by_where_and_whose_never_by_what_they_hold() {
    // Roadmap M3.151, decision 0277 §4, Q-146: the image says which test
    // places what, where, with which mode and for whom -- and never the
    // file's source or a byte of it, which `atomos test` reads from the
    // configuration it has just read. The oracle: the world's format
    // (`docs/boot/testd.md`), read back by its reader.
    use atomos_config::expectations::wire::{Fixture, world, world_read};

    let config = on(
        "tests:\n  - name: shared\n    on: gw\n    command: [/bin/true]\n    files:\n      - \
         from: tests/shared.csv\n        to: /srv/shared.csv\n",
        "tests:\n  - name: imported\n    command: [/bin/true]\n    files:\n      - from: \
         ./readings.csv\n        to: /srv/import/readings.csv\n        mode: \"640\"\n        \
         owner: www-data\n      - from: expected.csv\n        to: /srv/import/expected.csv\n",
    )
    .expect("a machine whose tests place files");
    let written = world(&config);
    assert!(
        written.contains("fixture\ttests:imported\t/srv/import/readings.csv\t0640\twww-data\n"),
        "{written}"
    );
    let read = world_read(&written).expect("read back");
    assert_eq!(
        read.fixtures,
        [
            Fixture {
                claim: "tests:imported".to_owned(),
                to: "/srv/import/readings.csv".to_owned(),
                mode: Some(0o640),
                owner: "www-data".to_owned(),
            },
            Fixture {
                claim: "tests:imported".to_owned(),
                to: "/srv/import/expected.csv".to_owned(),
                mode: None,
                owner: "root".to_owned(),
            },
            Fixture {
                claim: "tests:shared".to_owned(),
                to: "/srv/shared.csv".to_owned(),
                mode: None,
                owner: "root".to_owned(),
            },
        ]
    );
    // A line that is no fixture's: a mode that is none, and one that names
    // a source and the file naming it, as no world does.
    for (line, said) in [
        (
            "fixture\ttests:x\t/srv/x\tu+x\troot\n",
            "line 1: \"u+x\" is no mode",
        ),
        (
            "fixture\ttests:x\t/srv/x\t-\troot\tmachine\tx\n",
            "line 1: a `fixture` line has 4 field(s) after its word, not 6",
        ),
    ] {
        let refused = world_read(line).expect_err("refused").to_string();
        assert!(refused.contains(said), "{refused}");
    }
}

#[test]
fn a_test_s_file_s_source_is_no_part_of_the_image_s_world() {
    // Q-146, roadmap M3.151 -- requirement: nothing of a test's sources
    // ships, so where a source lies on the build machine changes no byte
    // of what the image says. Technique: equivalence of two configurations
    // that differ only in a test's file's source -- two of the project's
    // files, the machine's file and the project's (an absolute source is
    // refused before, D-20261224-1424-2). Oracles: the two worlds, byte
    // for byte; and the type the world is read into, destructured whole,
    // which holds no field a source could be kept in.
    use atomos_config::expectations::wire::{Fixture, world, world_read};

    let of = |machine: &str, project: &str| {
        let config = on(
            &format!(
                "tests:\n  - name: shared\n    on: gw\n    command: [/bin/true]\n    files:\n      \
                 - from: {project}\n        to: /srv/shared.csv\n"
            ),
            &format!(
                "tests:\n  - name: imported\n    command: [/bin/true]\n    files:\n      - from: \
                 {machine}\n        to: /srv/import/readings.csv\n        mode: \"0640\"\n"
            ),
        )
        .expect("a machine whose tests place files");
        world(&config)
    };
    let here = of("readings.csv", "tests/shared.csv");
    let elsewhere = of("exports/token", "elsewhere/shared.csv");
    assert_eq!(here.as_bytes(), elsewhere.as_bytes());
    for written in [&here, &elsewhere] {
        assert!(!written.contains("readings.csv\tmachine"), "{written}");
        assert!(!written.contains("exports"), "{written}");
        assert!(!written.contains("shared.csv\tproject"), "{written}");
    }
    let read = world_read(&here).expect("read back");
    assert_eq!(read.fixtures.len(), 2);
    for fixture in read.fixtures {
        // Every field the type has: a source added to it fails to compile
        // here.
        let Fixture {
            claim,
            to,
            mode,
            owner,
        } = fixture;
        assert!(claim.starts_with("tests:"), "{claim}");
        assert!(to.starts_with("/srv/"), "{to}");
        assert!(mode.is_none() || mode == Some(0o640), "{mode:?}");
        assert_eq!(owner, "root");
    }
}

#[test]
fn a_suite_s_report_is_read_by_the_daemon_after_its_command_under_the_test_s_timeout() {
    // Requirement: decision 0277 §5 (roadmap M3.153) -- a command a person
    // runs as a test may name its `report`, read after it by the test
    // daemon. Technique: example of the claim a test with a report derives.
    // Oracle: the claims file's `command-reports` (docs/boot/testd.md):
    // the report's place, then the command run under the test's timeout --
    // the claim the report's, as what fails is a case of it.
    let check = test_claim(
        "  - name: suite\n    command: [/usr/bin/pytest, --junitxml, /var/tmp/suite.xml]\n    \
         report: /var/tmp/suite.xml\n    timeout: 5min\n",
        "suite",
    );
    assert_eq!(check.origin.field(), "tests.report");
    assert_eq!(check.level, Level::Three);
    assert!(matches!(check.breaker, Breaker::Unbreakable(..)));
    assert_eq!(
        check.check,
        Check::CommandReports {
            argv: [
                "timeout",
                "300",
                "/usr/bin/pytest",
                "--junitxml",
                "/var/tmp/suite.xml"
            ]
            .map(str::to_owned)
            .to_vec(),
            report: "/var/tmp/suite.xml".to_owned(),
        }
    );
}

#[test]
fn a_report_is_refused_beside_another_kind_outside_a_place_a_program_writes_and_turned_round() {
    // Requirement: decision 0277 §5 and the rulebook's one-meaning fields
    // (docs/schema/rules.md). Technique: equivalence partition over where
    // `report` is written -- beside no command, a relative path, the system
    // the image verifies, the kernel's file systems, a test turned round --
    // one refusal each. Oracle: the field's specification in
    // docs/schema/README.md ("Where your own assertions fit").
    for (block, field, problem) in [
        (
            "  - name: t\n    file: /etc/hostname\n    report: /var/tmp/r.xml\n",
            "tests.report",
            "a field of another kind",
        ),
        (
            "  - name: t\n    command: [/usr/bin/true]\n    report: r.xml\n",
            "tests.report",
            "not a path on the machine",
        ),
        (
            "  - name: t\n    command: [/usr/bin/true]\n    report: /usr/share/r.xml\n",
            "tests.report",
            "a file placed inside the system the image verifies",
        ),
        (
            "  - name: t\n    command: [/usr/bin/true]\n    report: /proc/r\n",
            "tests.report",
            "a file placed where the kernel presents itself",
        ),
        (
            "  - name: t\n    command: [/usr/bin/true]\n    report: /\n",
            "tests.report",
            "a place that names no file",
        ),
        (
            "  - name: t\n    command: [/usr/bin/true]\n    report: /var/tmp/r.xml\n    holds: \
             false\n",
            "tests.holds",
            "a suite's report turned round",
        ),
    ] {
        let parsed = alone(&format!("tests:\n{block}"));
        let Err(atomos_config::error::Error::Invalid(refused)) = &parsed else {
            panic!("{block}: {parsed:?}");
        };
        assert_eq!(
            (refused.field.as_str(), refused.problem.as_str()),
            (field, problem),
            "{block}"
        );
    }
    // Written as the field says, it is taken.
    assert!(
        alone("tests:\n  - name: t\n    command: [/usr/bin/true]\n    report: /var/tmp/r.tap\n")
            .is_ok()
    );
}
