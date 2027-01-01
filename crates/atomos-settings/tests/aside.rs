// SPDX-License-Identifier: Apache-2.0

//! Where a lease on a network that is no way out routes (Q-330; finding
//! acts-r5-1, the study leasewayout): the profile of every such network
//! learnt by DHCP keeps `never-default` and puts its lease's routes in a
//! table of its own, asked by rules for the private ranges and its written
//! range alone -- after `main` without its default where the machine has no
//! places, between the places' marked rules and their tables whole where it
//! has -- as `atomos_network_plan::learnt_routing` gives them, read back by
//! the key file reader atomos has.
//!
//! The kernel's side of it -- that these rules answer a destination as the
//! atomos Network Manager's own policy and rules do, and that develop's form
//! does not -- is shown in network namespaces of the tests' own
//! (`crates/atomos-network-manager/tests/aside.rs`).

mod common;

use atomos_desktop_entry::keyfile::{self, KeyFile};
use atomos_settings::{File, Place, Unbound, profiles};

use common::machines::{side, sided, sided_settings};

/// Where the keyfiles go.
const KEYFILES: &str = "etc/NetworkManager/system-connections";

/// The profile of `network` among `files`.
fn aside_profile<'a>(files: &'a [File], network: &str) -> &'a str {
    let path = format!("{KEYFILES}/{network}.nmconnection");
    &files
        .iter()
        .find(|file| file.path == path)
        .unwrap_or_else(|| panic!("no {path}"))
        .contents
}

/// What a profile says of its IPv4 routing, read back by the key file
/// reader: `never-default`, its table and its rules in their order.
fn aside_routing(contents: &str) -> (Option<String>, Option<String>, Vec<String>) {
    let file: KeyFile =
        keyfile::read(contents).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let string = |key: &str| {
        file.string("ipv4", key)
            .unwrap_or_else(|error| panic!("ipv4.{key}: {}", atomos_error::said(&error)))
    };
    (
        string("never-default"),
        string("route-table"),
        (1..)
            .map_while(|number| string(&format!("routing-rule{number}")))
            .collect(),
    )
}

/// Verifies: REQ-NET-872, REQ-NET-873, REQ-NET-875. Technique: partition. Oracle: reference.
/// On a machine whose one way out has no place, a side network learnt by DHCP
/// keeps `never-default`, gets a table of its own in its place among the
/// networks learnt by DHCP by their names, and rules: `main` without its
/// default first (R0), then each private block and its written range, each
/// passing over a route of the table shorter than itself; the way out gets
/// none. Inputs: a side network with no range, one with a range, and the way
/// out between them by name. Decided by: the form the study leasewayout
/// measured in a guest (`32701: from all to 10.0.0.0/8 lookup 2000
/// suppress_prefixlength 7`), worked by hand.
#[test]
fn a_side_network_s_lease_is_asked_after_main_for_the_private_ranges_and_its_range_alone() {
    let files = profiles(&sided(), &sided_settings(&[])).expect("bound");
    // lab, office, storage: the first, second and third learnt by DHCP.
    assert_eq!(
        aside_routing(aside_profile(&files, "lab")),
        (
            Some("true".to_owned()),
            Some("2000".to_owned()),
            vec![
                "priority 32500 from 0.0.0.0/0 table 254 suppress_prefixlength 0".to_owned(),
                "priority 32501 to 10.0.0.0/8 table 2000 suppress_prefixlength 7".to_owned(),
                "priority 32502 to 100.64.0.0/10 table 2000 suppress_prefixlength 9".to_owned(),
                "priority 32503 to 172.16.0.0/12 table 2000 suppress_prefixlength 11".to_owned(),
                "priority 32504 to 192.168.0.0/16 table 2000 suppress_prefixlength 15".to_owned(),
            ]
        )
    );
    assert_eq!(
        aside_routing(aside_profile(&files, "storage")),
        (
            Some("true".to_owned()),
            Some("2002".to_owned()),
            vec![
                "priority 32512 from 0.0.0.0/0 table 254 suppress_prefixlength 0".to_owned(),
                "priority 32513 to 10.0.0.0/8 table 2002 suppress_prefixlength 7".to_owned(),
                "priority 32514 to 100.64.0.0/10 table 2002 suppress_prefixlength 9".to_owned(),
                "priority 32515 to 172.16.0.0/12 table 2002 suppress_prefixlength 11".to_owned(),
                "priority 32516 to 192.168.0.0/16 table 2002 suppress_prefixlength 15".to_owned(),
                "priority 32517 to 192.0.2.0/24 table 2002 suppress_prefixlength 23".to_owned(),
            ]
        )
    );
    // The way out keeps its lease's routes as a way out's, and the networks
    // the machine runs, with an address of their own, get no table.
    for network in ["office", "private", "guests"] {
        let (_, table, rules) = aside_routing(aside_profile(&files, network));
        assert_eq!((table, rules), (None, Vec::new()), "{network}");
    }
}

/// Verifies: REQ-NET-872. Technique: partition. Oracle: specification.
/// On a machine with places (Q-272), a side network's rules are its blocks and
/// range alone, with no R0, between every place's marked rule (34,000 and a
/// byte) and every place's table whole (35,000 on). Inputs: the way out given a
/// place. Decided by: the places' bands, and the study's row MB-after.
#[test]
fn beside_places_a_side_network_s_lease_is_asked_after_the_marked_and_before_the_places() {
    let mut networks = sided();
    networks[2].place = Some(Place {
        metric: 100,
        table: 1001,
        neighbours: 33_001,
        marked: 34_001,
        in_its_place: 35_001,
    });
    let files = profiles(&networks, &sided_settings(&[])).expect("bound");
    let (never, table, rules) = aside_routing(aside_profile(&files, "lab"));
    assert_eq!(
        (never.as_deref(), table.as_deref()),
        (Some("true"), Some("2000"))
    );
    assert_eq!(
        rules,
        [
            "priority 34500 to 10.0.0.0/8 table 2000 suppress_prefixlength 7",
            "priority 34501 to 100.64.0.0/10 table 2000 suppress_prefixlength 9",
            "priority 34502 to 172.16.0.0/12 table 2000 suppress_prefixlength 11",
            "priority 34503 to 192.168.0.0/16 table 2000 suppress_prefixlength 15",
        ]
    );
    let (_, _, storage) = aside_routing(aside_profile(&files, "storage"));
    assert_eq!(
        storage.last().map(String::as_str),
        Some("priority 34514 to 192.0.2.0/24 table 2002 suppress_prefixlength 23")
    );
}

/// Verifies: REQ-NET-872, REQ-NET-875. Technique: boundary. Oracle: specification.
/// A range that is no network's -- a host's address with its length -- is
/// refused, naming the network and the value; the forty-fourth network learnt
/// by DHCP is routed and the forty-fifth refused, naming it, whether it is a
/// way out or not (`LEARNT_AT_MOST`). Decided by: the bound, and the refusals'
/// words.
#[test]
fn a_range_of_no_network_and_a_forty_fifth_learnt_network_are_refused() {
    let mut networks = sided();
    networks[4].range = Some("192.0.2.5/24".to_owned());
    let refused = profiles(&networks, &sided_settings(&[])).expect_err("no range");
    assert!(
        matches!(&refused, Unbound::Unplannable { network, value, .. }
            if network == "storage" && value == "192.0.2.5/24"),
        "{refused:?}"
    );
    // Three learnt by DHCP already: lab, office, storage. The names sort
    // after theirs, so that each new one is the next in place.
    let named =
        |count: usize| -> Vec<String> { (0..count).map(|at| format!("z{at:02}")).collect() };
    let with = |more: &[String]| {
        let mut networks = sided();
        networks.extend(more.iter().map(|name| side(name, None)));
        profiles(&networks, &sided_settings(more))
    };
    let most = named(41);
    let files = with(&most).expect("forty-four learnt networks");
    let (_, table, rules) = aside_routing(aside_profile(&files, "z40"));
    assert_eq!(table.as_deref(), Some("2043"));
    assert_eq!(
        rules.last().map(String::as_str),
        Some("priority 32762 to 192.168.0.0/16 table 2043 suppress_prefixlength 15")
    );
    assert_eq!(
        with(&named(42)).expect_err("forty-five").to_string(),
        "the network z41 is past the machine's forty-fourth learnt by DHCP: forty-four have a \
         table and rules of their own, asked before main or the ways out's places, and no more"
    );
    // The forty-fifth a way out: refused all the same.
    let mut networks = sided();
    networks.extend(named(41).iter().map(|name| side(name, None)));
    let mut last = side("zz", None);
    last.way_out = true;
    networks.push(last);
    let mut more = named(41);
    more.push("zz".to_owned());
    assert!(matches!(
        profiles(&networks, &sided_settings(&more)),
        Err(Unbound::Unlearnt(network)) if network == "zz"
    ));
}
