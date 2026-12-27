// SPDX-License-Identifier: Apache-2.0

//! A machine's way out, derived where there is one and said where there
//! are several.

use atomos_config::error::Error;
use atomos_config::schema::networks::Internet;

use super::{DESK, routed};

#[test]
fn a_router_of_a_project_goes_out_by_its_ways_in_the_order_its_file_says() {
    // Multi-WAN (Q-272), as the acceptance test's router is written: each
    // way out's `priority` is the machine's own, in its file, and its first
    // is the one the internet reaches it by.
    let at = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../atomos-cli/data/machines/uplinks"
    );
    let read = |file: &str| {
        std::fs::read_to_string(format!("{at}/{file}"))
            .unwrap_or_else(|why| panic!("{file}: {why}"))
    };
    // With the administrator its tests admit, whom its `updates` is for.
    let router = read("router.atomos.yaml");
    let project = crate::common::administrators::admitted(&read("atomos.project.yaml"));
    let machines = super::assembled(&project, &[&router]).expect("assembles");
    let ways: Vec<(&str, Option<u8>)> = machines[0]
        .ways_out()
        .iter()
        .map(|network| {
            (
                network.name.value.as_str(),
                network.priority.as_ref().map(|priority| priority.value),
            )
        })
        .collect();
    assert_eq!(ways, [("fibre", Some(1)), ("lte", Some(2))]);
    assert_eq!(
        machines[0]
            .exposed_network()
            .map(|network| network.name.value.as_str()),
        Some("fibre")
    );
    // The priority is the machine's to write: both ways out the internet
    // reaches into, one without it is two places a public address comes
    // from, and no order between them.
    let unordered = router.replace("    priority: 2\n", "");
    let Err(Error::Contradiction(refused)) = super::assembled(&project, &[&unordered]) else {
        panic!("refused");
    };
    assert_eq!(refused.path, "atomos.project.yaml");
    assert_eq!(refused.primary.note, "\"lte\"");
}

#[test]
fn a_machine_s_way_out_is_derived_where_there_is_one_and_said_where_there_are_several() {
    let way_out = |machine: &atomos_config::schema::Config| {
        machine
            .networks
            .iter()
            .find(|network| network.reaches_internet().is_some())
            .map(|network| network.name.value.clone())
    };
    // On one network the router routes out: that is its way out, derived
    // from its entry in the project file -- a network the internet is
    // behind and does not reach into (Q-330), whose inward services are
    // accepted from its range.
    let one = routed(DESK).expect("assembles");
    assert_eq!(way_out(&one[0]).as_deref(), Some("uplink"));
    assert_eq!(way_out(&one[1]).as_deref(), Some("lan"));
    assert_eq!(one[1].networks[0].internet(), Internet::Outbound);
    assert_eq!(
        one[1].exposed_network().map(|n| n.name.value.as_str()),
        None
    );
    assert_eq!(
        one[1].networks[0].inward_subnet().as_deref(),
        Some("192.168.10.0/24")
    );
    let claims = atomos_config::expectations::derive(&one[1]);
    let public = claims
        .iter()
        .find(|claim| claim.id == "networks:way_out/lan")
        .expect("its default route claimed");
    assert_eq!(
        (
            public.origin.file(),
            public.origin.field.as_str(),
            public.origin.line
        ),
        (
            "atomos.project.yaml: ".to_owned(),
            "machines.name",
            Some(26)
        )
    );

    // On both: it says which, and where it says nothing, it is refused.
    let both = "networks:\n  - network: lan\n    role: consumer\n    address: dhcp\n  - network: \
                guests\n    role: consumer\n    address: dhcp\n";
    let Err(Error::Invalid(several)) = routed(both) else {
        panic!("two ways out, none named");
    };
    assert_eq!(several.field, "networks.way_out");
    assert!(
        several.found.contains("lan and guests"),
        "{}",
        several.found
    );
    let named = routed(&both.replace(
        "    address: dhcp\n  - network: guests",
        "    address: dhcp\n    way_out: true\n  - network: guests",
    ))
    .expect("its way out named");
    assert_eq!(way_out(&named[1]).as_deref(), Some("lan"));
    let claims = atomos_config::expectations::derive(&named[1]);
    let public = claims
        .iter()
        .find(|claim| claim.id == "networks:way_out/lan")
        .expect("its default route claimed");
    assert_eq!(
        (
            public.origin.file(),
            public.origin.field.as_str(),
            public.origin.line
        ),
        (String::new(), "networks.way_out", Some(5)),
        "said at its own line, of the field written there"
    );
}

/// Verifies: S-CLASS-8.
#[test]
fn a_way_out_written_on_the_derived_one_states_it_and_on_another_is_refused() {
    // `lan` is the desk's one way out, derived: written, it states that
    // (D8), and the machine is as it is without it.
    let derived = routed(DESK).expect("assembles");
    let stated =
        routed(&format!("{DESK}    way_out: true\n")).expect("the derived way out, stated");
    assert_eq!(
        stated[1]
            .ways_out()
            .iter()
            .map(|network| network.name.value.as_str())
            .collect::<Vec<_>>(),
        ["lan"]
    );
    assert_eq!(stated[1].networks[0].internet(), Internet::Outbound);
    assert_eq!(
        stated[1].networks[0].inward_subnet(),
        derived[1].networks[0].inward_subnet()
    );
    // Written on `lab` -- which nobody of the project routes out -- beside
    // it, it names a way out other than the one there is: refused at its
    // line in the desk's file.
    let Err(Error::Invalid(other)) = routed(&format!(
        "{DESK}  - network: lab\n    role: consumer\n    way_out: true\n"
    )) else {
        panic!("a way out other than the one there is");
    };
    assert_eq!(
        (
            other.path.as_str(),
            other.field.as_str(),
            other.location.line
        ),
        ("desk.atomos.yaml", "networks.way_out", 7),
        "{other}"
    );
    assert_eq!(
        other.problem, "a way out other than the one the project knows",
        "{other}"
    );
    assert_eq!(
        other.found, "way_out on \"lab\", where \"lan\" is its one way out",
        "{other}"
    );
}

#[test]
fn a_way_out_is_never_said_beside_one_or_on_one_that_cannot_be_it() {
    // Nor beside the network the internet is behind that it is on: its
    // own way out.
    let Err(Error::Invalid(beside)) = routed(
        "networks:\n  - network: uplink\n    role: consumer\n  - network: lan\n    role: \
         consumer\n    address: dhcp\n    way_out: true\n  - network: guests\n    role: \
         consumer\n    address: dhcp\n",
    ) else {
        panic!("a way out beside a network the internet is behind");
    };
    assert!(
        beside.found.contains("where \"uplink\" is its one way out"),
        "{}",
        beside.found
    );
    // And never on a network it provides.
    let desk = "networks:\n  - network: lab\n    role: provider\n    way_out: true\n";
    let provided = match routed(desk) {
        Err(Error::Invalid(invalid)) => *invalid,
        other => panic!("refused, not {other:?}"),
    };
    assert_eq!(provided.field, "networks.way_out");
    assert!(
        provided.remedy.contains("provides it"),
        "{}",
        provided.remedy
    );
    // On one the internet reaches into or is behind, the project says it is
    // a way out already: written, it states that (D8).
    for (network, internet) in [("uplink", Internet::Exposed), ("home", Internet::Outbound)] {
        let desk =
            format!("networks:\n  - network: {network}\n    role: consumer\n    way_out: true\n");
        let machines = routed(&desk)
            .unwrap_or_else(|error| panic!("{network}: {}", atomos_error::said(&error)));
        assert_eq!(machines[1].networks[0].internet(), internet, "{network}");
    }
}

#[test]
fn a_way_out_written_false_says_nothing_and_is_refused() {
    // `lan` is the desk's one way out, derived: `false` would neither
    // withdraw that nor say anything else, on it or on another network.
    for (desk, line) in [
        (format!("{DESK}    way_out: false\n"), 5),
        (
            format!("{DESK}  - network: lab\n    role: consumer\n    way_out: false\n"),
            7,
        ),
    ] {
        let Err(Error::Invalid(refused)) = routed(&desk) else {
            panic!("`way_out: false` read:\n{desk}");
        };
        assert_eq!(
            (
                refused.path.as_str(),
                refused.field.as_str(),
                refused.location.line
            ),
            ("desk.atomos.yaml", "networks.way_out", line),
            "{refused}"
        );
        assert_eq!(
            refused.problem, "`way_out: false`, which says nothing",
            "{refused}"
        );
        assert_eq!(
            refused.expected, "`way_out: true`, or no `way_out`",
            "{refused}"
        );
    }
}
