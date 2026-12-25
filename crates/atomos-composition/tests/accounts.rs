// SPDX-License-Identifier: Apache-2.0

//! The accounts and groups Debian makes, from decision 0026's own tables
//! (atomos-config's data): every name has a provider, a need on one is met
//! by the packages that make it, and a resource for one is refused.

mod common;

use std::collections::BTreeSet;

use atomos_composition::{Accounts, Builder, Composition, Derivation, Field, Interface, Node};
use atomos_graph::{Relation, Strength};
use proptest::prelude::{any, prop, prop_assert, prop_assert_eq, proptest};

use common::{node, reason};

const PASSWD: &str = include_str!("../../atomos-config/data/base-passwd/passwd.master");
const GROUP: &str = include_str!("../../atomos-config/data/base-passwd/group.master");
const PACKAGED: &str = include_str!("../../atomos-config/data/package-accounts.tab");

fn accounts() -> Accounts {
    Accounts::read(PASSWD, GROUP, PACKAGED)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Every name of the tables with the packages that make it, read by the
/// tables' own documented forms (decision 0026, `docs/build/accounts.md`):
/// the oracle the reader is held to.
fn lines() -> Vec<(Interface, BTreeSet<String>)> {
    let master = |text: &str, namespace: &str| {
        text.lines()
            .map(|line| {
                let name = line.split(':').next().unwrap_or_default();
                (
                    named(namespace, name),
                    BTreeSet::from(["base-passwd".to_owned()]),
                )
            })
            .collect::<Vec<_>>()
    };
    let mut lines = master(PASSWD, "account");
    lines.extend(master(GROUP, "group"));
    for line in PACKAGED.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        let packages: BTreeSet<String> = fields[2].split(',').map(str::to_owned).collect();
        for kind in fields[1].split(' ') {
            let namespace = if kind == "user" { "account" } else { "group" };
            lines.push((named(namespace, fields[0]), packages.clone()));
        }
    }
    lines
}

/// The interface of an account's or a group's name, read from its text.
fn named(namespace: &str, name: &str) -> Interface {
    match node(&format!("interface:{namespace}:{name}")) {
        Node::Interface(interface) => interface,
        other => panic!("{other} is no interface"),
    }
}

/// Verifies: REQ-PERM-2. Technique: exhaustive. Oracle: specification (decision 0026's tables
/// by their documented forms, and its counts of names).
#[test]
fn the_reader_holds_every_name_of_both_tables_and_nothing_else() {
    let lines = lines();
    let every: Vec<(Interface, BTreeSet<String>)> = accounts()
        .every()
        .map(|(interface, packages)| {
            (
                interface.clone(),
                packages.iter().map(ToString::to_string).collect(),
            )
        })
        .collect();
    let mut sorted = lines.clone();
    sorted.sort();
    assert_eq!(every, sorted);
    // Decision 0026's own counts: base-passwd's two lists, and the table's
    // 548 names, of which 408 are an account and a group.
    assert_eq!(lines.len(), 18 + 38 + 548 + 408);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-PERM-2. Technique: property. Oracle: specification (the packages each
    /// line of decision 0026's tables names).
    #[test]
    fn every_name_of_both_tables_has_a_provider_that_meets_a_need_on_it(
        at in any::<prop::sample::Index>(),
    ) {
        let lines = lines();
        let (interface, packages) = &lines[at.index(lines.len())];
        let mut builder = Builder::new();
        prop_assert!(accounts().draw(&mut builder, interface));
        let composition = builder
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let graph = composition.graph();
        let at = graph
            .node(&Node::Interface(interface.clone()))
            .unwrap_or_else(|| panic!("{interface:?} is not drawn"));
        prop_assert_eq!(graph.needed(at), Some(1));
        let members: BTreeSet<String> = graph
            .dependencies(at)
            .map(|step| {
                prop_assert_eq!(step.relation, Relation::HasMember);
                prop_assert_eq!(step.reason.derivation, Derivation::Accounts);
                Ok(step.to.to_string())
            })
            .collect::<Result<_, _>>()?;
        let expected: BTreeSet<String> = packages
            .iter()
            .map(|package| format!("interface:package:{package}"))
            .collect();
        prop_assert!(!expected.is_empty());
        prop_assert_eq!(members, expected);
    }
}

/// A module's needs on an account base-passwd makes, a group three
/// packages create, and an account no one makes; base-passwd and systemd
/// installed.
fn needs() -> Builder {
    let accounts = accounts();
    let mut builder = Builder::new();
    for text in [
        "artefact:system",
        "intent:module:journal",
        "component:debian:base-passwd_3.6.7_amd64",
        "component:debian:systemd_257.9-1_amd64",
    ] {
        builder.node(node(text));
    }
    builder.edge(
        node("artefact:system"),
        Relation::Contains,
        node("intent:module:journal"),
        reason(Derivation::Root, ""),
    );
    for name in ["base-passwd", "systemd"] {
        builder.node(node(&format!("interface:package:{name}")));
    }
    for (name, package) in [
        ("base-passwd", "component:debian:base-passwd_3.6.7_amd64"),
        ("systemd", "component:debian:systemd_257.9-1_amd64"),
    ] {
        builder.edge(
            node(&format!("interface:package:{name}")),
            Relation::HasMember,
            node(package),
            reason(Derivation::Field(Field::Package), ""),
        );
    }
    for interface in [
        named("account", "_apt"),
        named("group", "systemd-journal"),
        named("account", "no-one-makes-it"),
    ] {
        let named = Node::Interface(interface.clone());
        if !accounts.draw(&mut builder, &interface) {
            builder.node(named.clone());
        }
        builder.edge(
            node("intent:module:journal"),
            Relation::Requires(Strength::Hard),
            named,
            reason(Derivation::TypedNeed, ""),
        );
    }
    builder
}

/// Verifies: REQ-PERM-2. Technique: partition. Oracle: specification (an account base-passwd
/// makes, a group three packages make, a name no table brings).
#[test]
fn a_need_on_an_account_debian_makes_is_met_and_one_on_an_unknown_name_is_not() {
    let composition: Composition = needs()
        .build()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let graph = composition.graph();
    let at = |text: &str| {
        graph
            .node(&node(text))
            .unwrap_or_else(|| panic!("{text} is not drawn"))
    };
    let needed = |text: &str| graph.needed(at(text));
    assert_eq!(needed("interface:account:_apt"), Some(1));
    assert_eq!(needed("interface:group:systemd-journal"), Some(1));
    assert_eq!(
        needed("interface:account:no-one-makes-it"),
        None,
        "unprovided"
    );
    let members = |text: &str| -> Vec<String> {
        graph
            .dependencies(at(text))
            .map(|step| step.to.to_string())
            .collect()
    };
    assert_eq!(
        members("interface:account:_apt"),
        ["interface:package:base-passwd"]
    );
    assert_eq!(
        members("interface:group:systemd-journal"),
        [
            "interface:package:systemd",
            "interface:package:systemd-cron",
            "interface:package:systemd-netlogd",
        ]
    );
    assert_eq!(
        members("interface:package:systemd"),
        ["component:debian:systemd_257.9-1_amd64"]
    );
}

/// Verifies: REQ-PERM-4. Technique: partition. Oracle: specification (decision 0026: a module
/// needs an account or a group Debian makes, and never declares it).
#[test]
fn a_resource_for_an_account_or_group_debian_makes_is_refused() {
    for (resource, object, maker) in [
        (
            "component:resource:account:account:_apt",
            "object:account:_apt",
            "interface:package:base-passwd",
        ),
        (
            "component:resource:group:group:systemd-journal",
            "object:group:systemd-journal",
            "interface:package:systemd",
        ),
    ] {
        let mut builder = needs();
        builder.node(node(resource)).node(node(object)).edge(
            node(resource),
            Relation::Contains,
            node(object),
            reason(Derivation::Realised, ""),
        );
        let error = builder.build().map(|_| ()).expect_err("a second list");
        assert_eq!(
            atomos_error::said(&error),
            format!(
                "{resource} declares {object}, which Debian makes ({maker}): a module needs it instead"
            )
        );
        assert_eq!((error.rule(), error.class()), ("C-COMPOSITION-8", "C"));
    }
    // An account Debian does not make is a module's to declare.
    let mut builder = needs();
    let resource = "component:resource:account:account:no-one-makes-it";
    builder
        .node(node(resource))
        .node(node("object:account:no-one-makes-it"))
        .edge(
            node(resource),
            Relation::Contains,
            node("object:account:no-one-makes-it"),
            reason(Derivation::Realised, ""),
        )
        .edge(
            node("interface:account:no-one-makes-it"),
            Relation::HasMember,
            node(resource),
            reason(Derivation::Realised, ""),
        );
    let composition = builder
        .build()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let graph = composition.graph();
    let at = graph
        .node(&node("interface:account:no-one-makes-it"))
        .unwrap_or_else(|| panic!("not drawn"));
    assert_eq!(graph.needed(at), Some(1));
}
