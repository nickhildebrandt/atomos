// SPDX-License-Identifier: Apache-2.0

//! Who may ask what on the model's socket (`atomos_network_manager::scope`):
//! the accounts of `/etc/passwd` read by their uids, root's uid never a
//! row's, an account the image does not have granting nothing, anyone else
//! asking whether a network is configured and nothing more; and a fact or
//! an element refused, with why, where the caller's row does not cover it
//! or the plan has no such network.

mod common;

use std::net::Ipv4Addr;

use atomos_network_manager::control::{ElementRequest, Fact};
use atomos_network_manager::intended::{Hardware, Lease, Served};
use atomos_network_manager::model::Kind;
use atomos_network_manager::scope::{
    ACCOUNTS, ANYONE, CONNECTIONS, PER_ACCOUNT, QUEUE, ROOT, SUBSCRIPTIONS, Scope, Scopes, uid_of,
};

use common::{gateway, name, prefix};

/// Who user `uid` is to `scopes`, what it may do, and whether it is
/// listed: the row of the rule of [`Scopes::rules`] that admits it, as
/// `atomos-peer` judges it -- by the user alone, nothing of a process read.
fn scope(scopes: &Scopes, uid: u32) -> (String, Scope, bool) {
    let rule = atomos_peer::judged_process(uid, 0, &atomos_peer::Roots::machine(), &scopes.rules())
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    scopes.row(rule, uid)
}

/// The scope of `account` in the table.
fn row(account: &str) -> Scope {
    ACCOUNTS
        .iter()
        .find(|(name, _)| *name == account)
        .map_or_else(|| panic!("{account} is no row"), |(_, scope)| *scope)
}

/// A lease of `network`.
fn lease_of(network: &str) -> Fact {
    Fact::Lease {
        network: name(network),
        lease: Lease {
            local: prefix("203.0.113.7/24"),
            router: None,
            routes: Vec::new(),
        },
    }
}

/// A served lease of `network`.
fn served_of(network: &str) -> Fact {
    Fact::ServedLease {
        network: name(network),
        address: Ipv4Addr::new(192, 168, 10, 50),
        served: Served {
            hardware: Hardware([2, 0, 0, 0, 0, 1]),
            hostname: None,
            expires: 1,
        },
    }
}

/// An element of `set`.
fn element_of(set: &str) -> ElementRequest {
    ElementRequest {
        set: set.to_owned(),
        element: prefix("192.168.10.66/32"),
        timeout: None,
        cause: "a test".to_owned(),
        remove: false,
    }
}

const PASSWD: &str = "\
root:x:0:0:root:/root:/bin/sh
atomos-firewall:x:961:961::/:/usr/sbin/nologin
atomos-kea-leases:x:962:962::/:/usr/sbin/nologin
atomos-respond:x:0:0::/:/usr/sbin/nologin
broken
atomos-dyndns:x:not-a-number:1::/:/usr/sbin/nologin
atomos-node:x:963:963::/:/usr/sbin/nologin
atomos-cut:x:964
";

#[test]
fn an_account_s_uid_is_the_third_field_of_its_line() {
    assert_eq!(uid_of(PASSWD, "atomos-firewall"), Some(961));
    assert_eq!(uid_of(PASSWD, "atomos-node"), Some(963));
    assert_eq!(uid_of(PASSWD, "root"), Some(0));
    assert_eq!(uid_of(PASSWD, "atomos-dyndns"), None, "no number");
    assert_eq!(uid_of(PASSWD, "broken"), None, "no uid field");
    assert_eq!(
        uid_of(PASSWD, "atomos-cut"),
        None,
        "a line cut short is no entry of passwd(5)"
    );
    assert_eq!(uid_of(PASSWD, "atomos-time-adapter"), None, "not there");
    assert_eq!(uid_of(PASSWD, "atomos"), None, "a prefix is no name");
    assert_eq!(uid_of("", "root"), None);
}

#[test]
fn the_table_holds_the_accounts_the_image_has_by_their_uids() {
    let scopes = Scopes::of(PASSWD, ACCOUNTS);
    // The rules, in their order: each account by its uid, root, anyone.
    assert_eq!(
        scopes.rules(),
        [
            atomos_peer::Rule::User(961),
            atomos_peer::Rule::User(962),
            atomos_peer::Rule::User(963),
            atomos_peer::Rule::User(0),
            atomos_peer::Rule::AnyUser,
        ]
    );
    assert_eq!(
        scope(&scopes, 961),
        ("atomos-firewall".to_owned(), row("atomos-firewall"), true)
    );
    assert_eq!(
        scope(&scopes, 962),
        (
            "atomos-kea-leases".to_owned(),
            row("atomos-kea-leases"),
            true
        )
    );
    assert_eq!(
        scope(&scopes, 963),
        ("atomos-node".to_owned(), row("atomos-node"), true)
    );
    // Root's uid is never a row's: an account of uid 0 is root.
    assert_eq!(scope(&scopes, 0), ("root".to_owned(), ROOT, true));
    // Anyone else asks whether a network is configured, and nothing more.
    assert_eq!(scope(&scopes, 1000), ("uid 1000".to_owned(), ANYONE, false));
    assert_eq!(Scopes::of("", ACCOUNTS), Scopes::default());
    assert_eq!(
        scope(&Scopes::default(), 961),
        ("uid 961".to_owned(), ANYONE, false)
    );
}

#[test]
fn accounts_that_share_a_uid_are_granted_nothing() {
    let passwd = "\
atomos-firewall:x:961:961::/:/usr/sbin/nologin
atomos-kea-leases:x:962:962::/:/usr/sbin/nologin
atomos-respond:x:961:961::/:/usr/sbin/nologin
";
    let scopes = Scopes::of(passwd, ACCOUNTS);
    // Whichever of them called, the uid cannot say.
    assert_eq!(scope(&scopes, 961), ("uid 961".to_owned(), ANYONE, false));
    assert!(!scopes.holds("atomos-firewall"));
    assert!(!scopes.holds("atomos-respond"));
    assert_eq!(
        scope(&scopes, 962),
        (
            "atomos-kea-leases".to_owned(),
            row("atomos-kea-leases"),
            true
        )
    );
    assert_eq!(
        scopes.shared(),
        &[(961, vec!["atomos-firewall", "atomos-respond"])]
    );
    assert_eq!(Scopes::of(PASSWD, ACCOUNTS).shared(), []);
}

#[test]
fn every_row_grants_what_its_agent_does_and_no_more() {
    let names: Vec<&str> = ACCOUNTS.iter().map(|(name, _)| *name).collect();
    assert_eq!(
        names,
        [
            "atomos-network-manager-front",
            "atomos-firewall",
            "atomos-kea-leases",
            "atomos-respond",
            "atomos-ingress-clients",
            "atomos-lease-names",
            "atomos-dyndns",
            "atomos-time-adapter",
            "atomos-node",
        ]
    );
    for (account, scope) in ACCOUNTS {
        assert!(!scope.administers, "{account} is no administrator");
        assert_eq!(
            scope.acknowledges,
            *account == "atomos-firewall",
            "{account} acknowledges"
        );
        assert_eq!(
            !scope.tells.is_empty(),
            *account == "atomos-kea-leases",
            "{account} tells"
        );
        assert_eq!(
            !scope.sets.is_empty(),
            *account == "atomos-respond",
            "{account} asks for elements"
        );
    }
    assert_eq!(
        row("atomos-firewall").reads,
        [Kind::Enforcement, Kind::Lease, Kind::LearntRoute]
    );
    assert_eq!(row("atomos-kea-leases").tells, [Kind::ServedLease]);
    assert_eq!(
        row("atomos-respond").sets,
        ["respond.destinations", "respond.quarantined"]
    );
    assert_eq!(row("atomos-dyndns").reads, [Kind::Network, Kind::Lease]);
    assert_eq!(row("atomos-time-adapter").reads, [Kind::Network]);
    for reader in ["atomos-ingress-clients", "atomos-lease-names"] {
        assert_eq!(row(reader).reads, [Kind::ServedLease]);
    }
    for whole in ["atomos-network-manager-front", "atomos-node"] {
        assert_eq!(row(whole).reads, Kind::ALL);
    }
}

#[test]
fn root_reads_everything_and_anyone_nothing() {
    for kind in Kind::ALL {
        assert!(ROOT.reads(kind));
        assert!(!ANYONE.reads(kind));
    }
    const { assert!(ROOT.administers && !ROOT.acknowledges) };
    assert!(ROOT.tells.is_empty() && ROOT.sets.is_empty());
    const { assert!(!ANYONE.administers && !ANYONE.acknowledges) };
    // The firewall's writer reads what the machine learnt, not its
    // clients' leases.
    assert!(!row("atomos-firewall").reads(Kind::ServedLease));
    assert!(row("atomos-firewall").reads(Kind::LearntRoute));
}

#[test]
fn the_limits_of_a_caller_are_stated() {
    assert_eq!(
        (SUBSCRIPTIONS, CONNECTIONS.get(), PER_ACCOUNT.get(), QUEUE),
        (4, 64, 8, 1024 * 1024)
    );
}

#[test]
fn a_fact_not_the_caller_s_kind_is_refused() {
    let plan = gateway();
    assert_eq!(
        ANYONE.refusal_of_fact(&served_of("lan"), &plan).as_deref(),
        Some("the caller does not tell facts of the kind servedLease")
    );
    assert_eq!(
        row("atomos-kea-leases")
            .refusal_of_fact(&lease_of("uplink"), &plan)
            .as_deref(),
        Some("the caller does not tell facts of the kind lease")
    );
    assert_eq!(
        row("atomos-kea-leases").refusal_of_fact(
            &Fact::LeaseGone {
                network: name("uplink"),
            },
            &plan
        ),
        Some("the caller does not tell facts of the kind lease".to_owned())
    );
}

#[test]
fn a_fact_of_a_network_the_plan_gives_no_such_fact_is_refused() {
    let plan = gateway();
    let kea = row("atomos-kea-leases");
    // A served lease is of a network the machine is the authority of.
    assert_eq!(kea.refusal_of_fact(&served_of("lan"), &plan), None);
    assert_eq!(
        kea.refusal_of_fact(
            &Fact::ServedLeaseGone {
                network: name("iot"),
                address: Ipv4Addr::new(192, 168, 20, 9),
            },
            &plan
        ),
        None
    );
    assert_eq!(
        kea.refusal_of_fact(&served_of("uplink"), &plan).as_deref(),
        Some("the plan has no network uplink that a fact of the kind servedLease is about")
    );
    assert_eq!(
        kea.refusal_of_fact(&served_of("guest"), &plan).as_deref(),
        Some("the plan has no network guest that a fact of the kind servedLease is about")
    );
    // A lease is of a network the machine learns.
    let engine = Scope {
        tells: &[Kind::Lease],
        ..ANYONE
    };
    assert_eq!(engine.refusal_of_fact(&lease_of("uplink"), &plan), None);
    assert_eq!(
        engine.refusal_of_fact(&lease_of("lan"), &plan).as_deref(),
        Some("the plan has no network lan that a fact of the kind lease is about")
    );
}

#[test]
fn an_element_of_a_set_not_the_caller_s_is_refused() {
    let respond = row("atomos-respond");
    assert_eq!(
        respond.refusal_of_element(&element_of("respond.quarantined")),
        None
    );
    assert_eq!(
        respond.refusal_of_element(&element_of("respond.destinations")),
        None
    );
    assert_eq!(
        respond
            .refusal_of_element(&element_of("feeds.drop"))
            .as_deref(),
        Some("the caller does not ask for elements of the set feeds.drop")
    );
    assert_eq!(
        ROOT.refusal_of_element(&element_of("respond.quarantined"))
            .as_deref(),
        Some("the caller does not ask for elements of the set respond.quarantined")
    );
}
