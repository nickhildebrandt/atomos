// SPDX-License-Identifier: Apache-2.0

//! The interfaces a composition's components meet (`Composition::met`): an
//! account by the package that makes it, installed; a feature by one of its
//! sonames, through the package that ships it; never an interface with no
//! member, nor one whose members nothing installed meets -- held to the
//! decision 0026 tables' own sets over any choice of packages installed.

mod common;

use std::collections::BTreeSet;

use atomos_composition::{Accounts, Builder, Derivation, Field, Interface, Node};
use atomos_elf::dlopen::Priority;
use atomos_graph::Relation;
use atomos_objects::{Name, PackageName};
use proptest::prelude::{prop, prop_assert_eq, proptest};

use common::{node, reason};

const PASSWD: &str = include_str!("../../atomos-config/data/base-passwd/passwd.master");
const GROUP: &str = include_str!("../../atomos-config/data/base-passwd/group.master");
const PACKAGED: &str = include_str!("../../atomos-config/data/package-accounts.tab");

fn debian_accounts() -> Accounts {
    Accounts::read(PASSWD, GROUP, PACKAGED)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The name `text` is.
fn spelled(text: &str) -> Name {
    Name::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// `name` installed: its package, the package interface it meets.
fn installed(builder: &mut Builder, name: &str) {
    let package = node(&format!("component:debian:{name}_1.0-1_amd64"));
    let interface = node(&format!("interface:package:{name}"));
    builder.node(package.clone()).node(interface.clone()).edge(
        interface,
        Relation::HasMember,
        package,
        reason(Derivation::Field(Field::Package), ""),
    );
}

/// The interfaces met, by their texts.
fn met(builder: Builder) -> Vec<String> {
    let composition = builder
        .build()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    composition
        .met()
        .into_iter()
        .map(|interface| Node::Interface(interface.clone()).to_string())
        .collect()
}

#[test]
fn an_account_is_met_by_the_package_that_makes_it_and_only_once_that_is_installed() {
    let accounts = debian_accounts();
    let mut builder = Builder::new();
    installed(&mut builder, "base-passwd");
    installed(&mut builder, "chrony");
    for interface in [
        Interface::Account(spelled("_apt")),
        Interface::Account(spelled("_chrony")),
        Interface::Group(spelled("_chrony")),
        // unbound makes it, and unbound is not installed.
        Interface::Account(spelled("unbound")),
    ] {
        assert!(accounts.draw(&mut builder, &interface), "{interface:?}");
    }
    // A name nobody makes, and nothing provides.
    builder.node(node("interface:account:no-one-makes-it"));
    assert_eq!(
        met(builder),
        [
            "interface:account:_apt",
            "interface:account:_chrony",
            "interface:group:_chrony",
            "interface:package:base-passwd",
            "interface:package:chrony",
        ]
    );
}

#[test]
fn an_account_a_module_declares_is_met_by_its_resource() {
    let resource = "component:resource:account:account:atomos-feeds";
    let object = "object:account:atomos-feeds";
    let interface = "interface:account:atomos-feeds";
    let mut builder = Builder::new();
    builder
        .node(node(resource))
        .node(node(object))
        .node(node(interface))
        .edge(
            node(resource),
            Relation::Contains,
            node(object),
            reason(Derivation::Realised, ""),
        )
        .edge(
            node(interface),
            Relation::HasMember,
            node(resource),
            reason(Derivation::Realised, ""),
        );
    assert_eq!(met(builder), [interface]);
}

#[test]
fn a_feature_is_met_through_a_soname_of_an_installed_package_in_any_order() {
    // A soname is met by the package that ships it (`listed`), and a
    // feature by one of its sonames (UAPI.12): two rounds above the
    // component, whichever order the edges are handed over in. The set is
    // in the interfaces' own order, a soname's before a feature's.
    let feature = "interface:feature:systemd:tpm2";
    let shipped = "interface:soname:libtss2-esys.so.0";
    let absent = "interface:soname:libtss2-absent.so.0";
    let package = "component:debian:libtss2-esys-3.0.2-0t64_4.1.3-1_amd64";
    let edges = [
        (feature, shipped, Derivation::Note(Priority::Recommended)),
        (feature, absent, Derivation::Note(Priority::Recommended)),
        (shipped, package, Derivation::Listed),
    ];
    for reversed in [false, true] {
        let mut builder = Builder::new();
        for text in [feature, shipped, absent, package] {
            builder.node(node(text));
        }
        let mut ordered: Vec<_> = edges.to_vec();
        if reversed {
            ordered.reverse();
        }
        for (from, to, derivation) in ordered {
            builder.edge(
                node(from),
                Relation::HasMember,
                node(to),
                reason(derivation, ""),
            );
        }
        assert_eq!(met(builder), [shipped, feature], "reversed: {reversed}");
    }
}

#[test]
fn a_composition_of_no_component_meets_nothing() {
    let mut builder = Builder::new();
    builder
        .node(node("interface:account:_apt"))
        .node(node("interface:package:base-passwd"))
        .edge(
            node("interface:account:_apt"),
            Relation::HasMember,
            node("interface:package:base-passwd"),
            reason(Derivation::Accounts, "passwd.master"),
        );
    assert_eq!(met(builder), Vec::<String>::new());
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Over any choice of packages installed among those decision 0026's
    /// tables name, the accounts and groups met are exactly the names one
    /// of whose makers is installed -- the tables' own sets, read
    /// independently of the graph.
    #[test]
    fn the_names_met_are_those_one_of_whose_makers_is_installed(
        chosen in prop::collection::vec(prop::bool::weighted(0.05), 600),
    ) {
        let accounts = debian_accounts();
        let makers: BTreeSet<&PackageName> = accounts.every().flat_map(|(_, packages)| packages).collect();
        let installed_now: BTreeSet<&PackageName> = makers
            .iter()
            .zip(chosen.iter().cycle())
            .filter(|(_, chosen)| **chosen)
            .map(|(maker, _)| *maker)
            .collect();
        let mut builder = Builder::new();
        for package in &installed_now {
            installed(&mut builder, package.text());
        }
        let mut expected = BTreeSet::new();
        for (interface, packages) in accounts.every() {
            accounts.draw(&mut builder, interface);
            if packages.iter().any(|package| installed_now.contains(package)) {
                expected.insert(Node::Interface(interface.clone()).to_string());
            }
        }
        for package in &installed_now {
            expected.insert(format!("interface:package:{package}"));
        }
        let met: BTreeSet<String> = met(builder).into_iter().collect();
        prop_assert_eq!(met, expected);
    }
}
