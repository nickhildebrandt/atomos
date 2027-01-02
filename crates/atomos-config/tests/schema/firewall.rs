// SPDX-License-Identifier: Apache-2.0

//! The firewall: what a route carries, and rates as nftables lists them.

use atomos_config::error::Error;

use super::{SERVED, SERVING, on_served};
use crate::common::projects::on;
use crate::common::refusals::expect_invalid_on;

#[test]
fn a_rate_is_spelled_the_way_nftables_lists_it() {
    // Confirmed against nftables by the module's oracle; written down here so
    // that every spelling is held on every machine.
    use atomos_config::schema::firewall::nft_named_limit;
    use atomos_config::schema::units::Rate;
    for (written, listed) in [
        ("100/min", "rate over 100/minute"),
        ("7/h", "rate over 7/hour"),
        ("1500B/s", "rate over 1500 bytes/second"),
        ("4096B/s", "rate over 4 kbytes/second"),
        ("2048KiB/min", "rate over 2 mbytes/minute"),
        ("500KiB/min", "rate over 500 kbytes/minute"),
        ("10MiB/s", "rate over 10 mbytes/second"),
        ("1GiB/s", "rate over 1024 mbytes/second"),
    ] {
        let rate = written.parse::<Rate>().expect("a rate");
        assert_eq!(nft_named_limit(&rate), listed, "{written}");
    }
}

/// The lines `error` refuses as the file is read, each refusal's own.
fn refused_lines(error: &Error) -> Vec<u64> {
    match error {
        Error::Refusals(refusals) => refusals.iter().flat_map(refused_lines).collect(),
        Error::Parse {
            location: Some(location),
            ..
        } => vec![location.line],
        _ => Vec::new(),
    }
}

/// `gw`'s file on [`SERVED`], its route from lan to wan saying `line`.
fn route_saying(line: &str) -> String {
    format!("firewall:\n  routes:\n    - from: lan\n      to: wan\n      {line}\n")
}

#[test]
fn a_route_s_ports_are_refused_at_their_line_naming_the_decisions() {
    // Verifies: REQ-FIREWALL-236. Technique: partition over what is
    // written under the key -- ports, none, an empty list, a family -- and
    // beside a `carries` or alone. Oracle: Q-336 (services, never ports),
    // decision 0082 (refused at its line, never translated) and decision
    // 0460.
    for written in ["ports: [tcp/443]", "ports: []", "ports:", "ports: [web]"] {
        for beside in ["", "carries: [web]\n      "] {
            let error =
                on_served(&route_saying(&format!("{beside}{written}"))).expect_err("refused");
            let said = atomos_error::said(&error);
            // Its own line: the fifth of the firewall's block, the sixth
            // where `carries` is written first.
            let line = u64::try_from(SERVING.lines().count()).expect("a count")
                + if beside.is_empty() { 5 } else { 6 };
            assert!(
                refused_lines(&error).contains(&line),
                "{written:?} {beside:?}: {:?} {said}",
                refused_lines(&error)
            );
            for words in [
                "a route's ports is no key any more",
                // What a family carries, as decision 0460 as amended says
                // it: its servers' ports, never the registry's.
                "the ports its protocols' servers answer on",
                "Q-336",
                "decision 0082",
                "Write `carries`",
            ] {
                assert!(said.contains(words), "{written:?} {beside:?}: {said}");
            }
        }
    }
}

#[test]
fn a_route_carries_families_and_nothing_else() {
    // Verifies: REQ-FIREWALL-235. Technique: partition -- a family, a
    // protocol of one, a protocol moved, a transport and port, a number, a
    // word of nothing, a list where a word goes. Oracle: D-20261222-2056-16 (a route names its
    // traffic by the families of the one catalogue, never by port) and
    // protocols.md's families.
    let config = on(SERVED, &limited("carries: [web, vpn]")).expect("accepted");
    let carried: Vec<_> = config.firewall.routes[0]
        .carries
        .iter()
        .map(|family| family.value)
        .collect();
    assert_eq!(
        carried,
        [
            atomos_config::protocols::Family::Web,
            atomos_config::protocols::Family::Vpn
        ]
    );
    for (written, words) in [
        ("https", "https is a protocol of the family web"),
        (
            "postgresql/15432",
            "postgresql is a protocol of the family database",
        ),
        (
            "tcp/443",
            "is a port, and a route carries what it is used for",
        ),
        ("443", "is a port, and a route carries what it is used for"),
        ("everything", "is no family of atomos's protocol catalogue"),
        (
            "[web]",
            "a family of atomos's protocol catalogue, such as web",
        ),
    ] {
        let error =
            on_served(&route_saying(&format!("carries: [{written}]"))).expect_err("refused");
        let said = atomos_error::said(&error);
        assert!(said.contains(words), "{written}: {said}");
    }
}

#[test]
fn rates_have_a_count_and_a_unit_of_time() {
    for bad in [
        "100",
        "100/",
        "0/s",
        "100/fortnight",
        "abc/s",
        // The spelling before the rules: a word for the window, and a byte
        // unit nobody else writes.
        "100/minute",
        "10mbyte/second",
        // And a unit nobody writes.
        "10bits/s",
    ] {
        let error = on(SERVED, &rated(&format!("{bad:?}"))).expect_err("rejected");
        assert!(
            error.to_string().contains("rate"),
            "for {bad:?}: {}",
            atomos_error::said(&error)
        );
    }
    // What the firewall cannot count, refused where the reason is readable
    // rather than rewritten into something else.
    let invalid = expect_invalid_on(SERVED, &rated("10MiB/h"));
    assert_eq!(invalid.field, "firewall.routes.rate");
    assert!(invalid.problem.contains("an hour"), "{}", invalid.problem);
}

/// A machine's file on [`SERVED`] whose route from lan to wan carries
/// `rate` as written, YAML and all.
fn rated(rate: &str) -> String {
    limited(&format!("rate: {rate}"))
}

/// A machine's file on [`SERVED`] with a route from lan to wan and what
/// limits it, as written.
fn limited(limits: &str) -> String {
    format!(
        "{SERVING}dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
         firewall:\n  routes:\n    - from: lan\n      to: wan\n      {limits}\n"
    )
}

#[test]
fn a_rate_is_one_for_both_ways_or_the_two_apart() {
    use atomos_config::schema::firewall::Way;
    let read = |limits: &str| {
        let config = on(SERVED, &limited(limits)).expect("accepted");
        let rated = config.firewall.routes[0].rated().expect("a rate");
        let way = |way| rated.way(way).map(|rate| rate.value.to_string());
        (way(Way::Ingress), way(Way::Egress))
    };
    let both = Some("1MiB/s".to_owned());
    assert_eq!(read("rate: 1MiB/s"), (both.clone(), both));
    assert_eq!(
        read("download: 10MiB/s\n      upload: 1MiB/s"),
        (Some("10MiB/s".to_owned()), Some("1MiB/s".to_owned()))
    );
    // A way left out is not held.
    assert_eq!(read("upload: 100/min"), (None, Some("100/min".to_owned())));
    assert_eq!(read("download: 5/s"), (Some("5/s".to_owned()), None));
}

#[test]
fn a_rate_both_ways_and_one_way_apart_is_two_answers() {
    for limits in [
        "rate: 1MiB/s\n      upload: 100KiB/s",
        "rate: 1MiB/s\n      download: 100KiB/s",
    ] {
        let Err(Error::Contradiction(contradiction)) = on(SERVED, &limited(limits)) else {
            panic!("refused: {limits}");
        };
        assert_eq!(contradiction.primary.field, "firewall.routes.rate");
        assert!(
            contradiction.problem.contains("alike and one way apart"),
            "{}",
            contradiction.problem
        );
    }
    // The map of before is no shape a rate has.
    let error = on(SERVED, &rated("{ ingress: 10MiB/s }")).expect_err("refused");
    assert!(
        matches!(error, Error::Parse { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_rate_the_firewall_cannot_count_is_refused_at_the_field_that_holds_it() {
    for (limits, field, problem) in [
        ("upload: 10MiB/h", "firewall.routes.upload", "an hour"),
        ("download: 10MiB/h", "firewall.routes.download", "an hour"),
        ("rate: 5000000TiB/s", "firewall.routes.rate", "more bytes"),
        ("rate: 5000000000/s", "firewall.routes.rate", "more packets"),
    ] {
        let invalid = expect_invalid_on(SERVED, &limited(limits));
        assert_eq!(invalid.field, field, "{limits}");
        assert!(
            invalid.problem.contains(problem),
            "{limits}: {}",
            invalid.problem
        );
    }
}

#[test]
fn the_three_units_of_time_are_accepted() {
    for good in [
        "1/s",
        "100/min",
        "5000/h",
        // And the byte spelling, which is what somebody means by "slow this
        // guest network down".
        "10MiB/s",
        "500KiB/min",
        "4096B/s",
    ] {
        on(SERVED, &rated(&format!("{good:?}")))
            .unwrap_or_else(|error| panic!("{good} should parse: {}", atomos_error::said(&error)));
    }
}

#[test]
fn a_rate_that_is_no_text_says_what_a_rate_is() {
    let said = on(SERVED, &limited("rate: [1, 2]"))
        .expect_err("refused")
        .to_string();
    assert!(said.contains("expected a rate"), "{said}");
}

#[test]
fn a_route_s_limit_name_stays_within_what_nftables_takes() {
    // `route.<from>.<to>.<way>` is a named limit of nftables's, whose name
    // holds 255 bytes (NFT_OBJ_MAXNAMELEN, 256 with its end). No name is
    // fitted to it: the bound holds because a network's name is at most
    // fifteen characters, an interface's -- the longest two, and the longer
    // way, stay far below it, and a name one character longer is refused.
    use atomos_config::schema::firewall::{Way, route_limit};
    use atomos_config::schema::units::NETWORK_NAME;
    let (from, to) = ("officefloor-one", "uplinkprovider1");
    assert_eq!((from.len(), to.len()), (NETWORK_NAME, NETWORK_NAME));
    let project = |from: &str, to: &str| {
        format!(
            "domain: home.arpa\nnetworks:\n  - name: {from}\n    range: 192.168.10.0/24\n    \
             vlan: 10\n  - name: {to}\n    internet: exposed\n"
        )
    };
    let machine = |from: &str, to: &str| {
        format!(
            "vault:\n  unlock: passphrase\nnetworks:\n  - network: {from}\n    role: \
             provider\n  - network: {to}\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
             firewall:\n  routes:\n    - from: {from}\n      to: {to}\n      rate: 1MiB/s\n"
        )
    };
    let config = on(&project(from, to), &machine(from, to)).expect("accepted");
    let route = &config.firewall.routes[0];
    for way in Way::BOTH {
        let name = route_limit(route, way);
        assert!(name.starts_with(&format!("route.{from}.{to}.")), "{name}");
        assert!(name.len() <= 255, "{name}: {} bytes", name.len());
    }
    let longer = format!("{from}x");
    let refused = on(&project(&longer, to), &machine(&longer, to))
        .expect_err("a name one character longer is refused")
        .to_string();
    assert!(refused.contains("networks.name"), "{refused}");
    assert!(refused.contains(&longer), "{refused}");
}

// --- a network's own limits (roadmap M5.64) --------------------------------

/// [`SERVED`], its network `lan` saying `lines` of its own: a rate, its
/// ceilings.
fn lan_says(lines: &str) -> String {
    SERVED.replace("    vlan: 10\n", &format!("    vlan: 10\n{lines}"))
}

/// `gw`'s file, with a route from lan to wan for a network's limits to hold.
fn routes_lan_out() -> String {
    limited("carries: [web]")
}

#[test]
fn a_network_s_rate_is_one_for_both_ways_or_the_two_apart() {
    use atomos_config::schema::firewall::Way;
    let read = |lines: &str| {
        let config = on(&lan_says(lines), &routes_lan_out()).expect("accepted");
        let lan = &config.networks[0];
        assert_eq!(lan.name.value, "lan");
        let rated = lan.rated().expect("a rate");
        let way = |way| rated.way(way).map(|rate| rate.value.to_string());
        (way(Way::Ingress), way(Way::Egress))
    };
    let both = Some("20MiB/s".to_owned());
    assert_eq!(read("    rate: 20MiB/s\n"), (both.clone(), both));
    assert_eq!(
        read("    upload: 2MiB/s\n    download: 20MiB/s\n"),
        (Some("20MiB/s".to_owned()), Some("2MiB/s".to_owned()))
    );
    // A way left out is not held, and a network that says none has none.
    assert_eq!(
        read("    upload: 100/s\n"),
        (None, Some("100/s".to_owned()))
    );
    let config = on(SERVED, &routes_lan_out()).expect("accepted");
    assert!(
        config
            .networks
            .iter()
            .all(|network| network.rated().is_none())
    );
}

#[test]
fn a_network_s_rate_is_refused_as_a_route_s_is() {
    // Both ways alike and one apart: two answers, at the project file's
    // lines.
    let contradiction = crate::common::refusals::expect_contradiction_on(
        &lan_says("    rate: 1MiB/s\n    download: 10MiB/s\n"),
        &routes_lan_out(),
    );
    assert_eq!(contradiction.primary.field, "networks.rate");
    assert_eq!(contradiction.related[0].field, "networks.download");
    assert!(
        contradiction.problem.contains("alike and one way apart"),
        "{}",
        contradiction.problem
    );
    // And what the firewall cannot count.
    for (lines, field) in [
        ("    upload: 10MiB/h\n", "networks.upload"),
        ("    rate: 5000000000/s\n", "networks.rate"),
    ] {
        let invalid = expect_invalid_on(&lan_says(lines), &routes_lan_out());
        assert_eq!(invalid.field, field, "{lines}");
        assert!(
            invalid.path.ends_with("atomos.project.yaml"),
            "said of the project's file: {}",
            invalid.path
        );
    }
}

#[test]
fn a_network_s_ceilings_are_what_the_connection_table_can_hold() {
    use atomos_config::schema::firewall::{CONNECTION_TABLE, MOST_A_SECOND};
    let read = |lines: &str| {
        let config = on(&lan_says(lines), &routes_lan_out()).expect("accepted");
        let connections = config.networks[0]
            .connections
            .as_ref()
            .expect("its ceilings")
            .value
            .clone();
        (
            connections.concurrent.as_ref().map(|n| n.value),
            connections.new_a_second(),
        )
    };
    assert_eq!(
        read("    connections:\n      concurrent: 1\n      new: 1/s\n"),
        (Some(1), Some(1))
    );
    assert_eq!(
        read(&format!(
            "    connections:\n      concurrent: {CONNECTION_TABLE}\n      new: \
             {MOST_A_SECOND}/s\n"
        )),
        (Some(CONNECTION_TABLE), Some(MOST_A_SECOND))
    );
    // Either alone: what it leaves out stays everyone's.
    assert_eq!(
        read("    connections:\n      new: 32/s\n"),
        (None, Some(32))
    );
    assert_eq!(
        read("    connections:\n      concurrent: 512\n"),
        (Some(512), None)
    );

    // Written with nothing in it, it is refused as every such field is.
    let empty = expect_invalid_on(&lan_says("    connections: {}\n"), &routes_lan_out());
    assert_eq!(empty.field, "networks.connections");
    assert!(empty.problem.contains("nothing in it"), "{}", empty.problem);

    for (lines, field, problem) in [
        (
            "    connections:\n      concurrent: 0\n",
            "networks.connections.concurrent",
            "connection table",
        ),
        (
            &format!(
                "    connections:\n      concurrent: {}\n",
                CONNECTION_TABLE + 1
            ),
            "networks.connections.concurrent",
            "connection table",
        ),
        (
            "    connections:\n      new: 100/min\n",
            "networks.connections.new",
            "new connections",
        ),
        (
            &format!("    connections:\n      new: {}/s\n", MOST_A_SECOND + 1),
            "networks.connections.new",
            "new connections",
        ),
        (
            "    connections:\n      new: 10MiB/s\n",
            "networks.connections.new",
            "new connections",
        ),
    ] {
        let invalid = expect_invalid_on(&lan_says(lines), &routes_lan_out());
        assert_eq!(invalid.field, field, "{lines}");
        assert!(
            invalid.problem.contains(problem),
            "{lines}: {}",
            invalid.problem
        );
        assert!(
            invalid.remedy.contains("for all of its clients"),
            "{}",
            invalid.remedy
        );
    }
}

#[test]
fn a_network_s_limit_and_set_names_stay_within_what_nftables_takes() {
    // `network.<name>.<way>`, `.concurrent`, `.new`: dotted, so that no name
    // a configuration can write meets another, and far below the 255 bytes
    // nftables takes for the longest network name.
    use atomos_config::schema::firewall::{
        Way, network_concurrent_set, network_limit, network_new_set,
    };
    use atomos_config::schema::units::NETWORK_NAME;
    let name = "officefloor-one";
    assert_eq!(name.len(), NETWORK_NAME);
    assert_eq!(
        network_limit(name, Way::Egress),
        "network.officefloor-one.egress"
    );
    assert_eq!(
        network_limit(name, Way::Ingress),
        "network.officefloor-one.ingress"
    );
    assert_eq!(
        network_concurrent_set(name),
        "network.officefloor-one.concurrent"
    );
    assert_eq!(network_new_set(name), "network.officefloor-one.new");
}
