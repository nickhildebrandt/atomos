// SPDX-License-Identifier: Apache-2.0

//! A machine's way out, derived where there is one and said where there
//! are several.

use atomos_config::error::Error;
use atomos_config::schema::networks::Internet;

use super::routed;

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
    let router = read("router.atomos.yaml");
    let machines = super::assembled(&read("atomos.project.yaml"), &[&router]).expect("assembles");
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
    // The priority is the machine's to write, at its line in its file.
    let unordered = router.replace("    priority: 2\n", "");
    let Err(Error::Contradiction(refused)) =
        super::assembled(&read("atomos.project.yaml"), &[&unordered])
    else {
        panic!("refused");
    };
    assert_eq!(refused.path, "router.atomos.yaml");
    assert_eq!(refused.primary.note, "\"lte\", a way out with no priority");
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
    let one = routed("networks:\n  - network: lan\n    role: consumer\n    address: dhcp\n")
        .expect("assembles");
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
            Some(25)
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

    // Where the project knows it, it is not said.
    let Err(Error::Invalid(twice)) = routed(
        "networks:\n  - network: lan\n    role: consumer\n    address: dhcp\n    way_out: true\n",
    ) else {
        panic!("a way out said twice");
    };
    assert!(twice.problem.contains("already knows"), "{}", twice.problem);
}

#[test]
fn a_way_out_is_never_said_beside_one_or_on_one_that_cannot_be_it() {
    // Nor beside the network the internet is behind that it is on: its
    // own way out.
    let Err(Error::Invalid(beside)) = routed(
        "networks:\n  - network: uplink\n    role: consumer\n    address: dhcp\n  - network: lan\n    \
         role: consumer\n    address: dhcp\n    way_out: true\n  - network: guests\n    role: \
         consumer\n    address: dhcp\n",
    ) else {
        panic!("a way out beside a network the internet is behind");
    };
    assert!(
        beside.found.contains("where \"uplink\" is its one way out"),
        "{}",
        beside.found
    );
    // And never on a network it provides, or on one the internet is behind.
    for (desk, why) in [
        (
            "networks:\n  - network: lab\n    role: provider\n    way_out: true\n",
            "provides it",
        ),
        (
            "networks:\n  - network: uplink\n    role: consumer\n    address: dhcp\n    way_out: \
             true\n",
            "the internet reaches into the network already",
        ),
        (
            "networks:\n  - network: home\n    role: consumer\n    address: dhcp\n    way_out: \
             true\n",
            "the internet is behind the network already",
        ),
    ] {
        let refused = match routed(desk) {
            Err(Error::Invalid(invalid)) => *invalid,
            other => panic!("{desk}: refused, not {other:?}"),
        };
        assert_eq!(refused.field, "networks.way_out", "{desk}");
        assert!(refused.remedy.contains(why), "{desk}: {}", refused.remedy);
    }
}
