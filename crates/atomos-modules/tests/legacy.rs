// SPDX-License-Identifier: Apache-2.0

//! The ratchet of the legacy steps (decision 0275; roadmap M3.137, the
//! primitivesplan study §7): the modules that still plan steps and do them
//! -- the two methods of the one trait `Legacy`, implemented whole --
//! rather than declaring resources, are one action kind of the one plan,
//! and their number may only fall. They are the debts of
//! `ci/legacy-modules.tsv`, each with the conversion that pays it and its
//! last day; C-LISTS-2 refuses a row the change's base does not hold, so
//! that the list only shrinks, and the trait goes when it is empty (roadmap
//! M3.218).
//!
//! What is counted is the trait's implementations among the registry's
//! modules, as each answers `Module::legacy`: a module that implements the
//! trait without answering it is one the count finds missing, and one that
//! plans no step in any configuration implements it not at all.

mod common;

use std::collections::BTreeSet;
use std::path::Path;

use atomos_modulekit::declare::{Facts, compose};
use atomos_modulekit::material::Generated;

/// The modules `ci/legacy-modules.tsv` lists, by their first column.
fn legacy_debts() -> BTreeSet<String> {
    let list = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ci/legacy-modules.tsv");
    let text = std::fs::read_to_string(&list)
        .unwrap_or_else(|error| panic!("{}: {}", list.display(), atomos_error::said(&error)));
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split('\t').next())
        .map(str::to_owned)
        .collect()
}

/// Verifies: REQ-RESOURCE-42. Technique: exhaustive over the registry's
/// modules, against a list. Oracle: the primitivesplan study §7's ratchet
/// and the review of M3.137, finding 6: the modules that implement the
/// legacy trait are exactly the list's debts, each a registered module.
#[test]
fn the_modules_that_plan_legacy_steps_are_the_listed_debts() {
    let registry = atomos_modules::registry().expect("the registry");
    let implementing: BTreeSet<String> = registry
        .ordered()
        .filter(|module| module.legacy().is_some())
        .map(|module| module.id().word().to_owned())
        .collect();
    let listed = legacy_debts();
    assert_eq!(
        implementing, listed,
        "the modules that implement the legacy trait against ci/legacy-modules.tsv: a module \
         converted to declare leaves the list"
    );
    for word in &listed {
        assert!(registry.named(word).is_some(), "{word} is registered");
    }
}

/// Verifies: REQ-RESOURCE-42. Technique: combinatorial (the pairwise
/// covering array over the schema's blocks) and scenario (every example and
/// fixture project). Oracle: the trait's contract: a module that plans no
/// legacy step in any configuration there is implements no legacy part, and
/// every one that does plans its steps without an error.
#[test]
fn every_module_with_a_legacy_part_plans_without_an_error_and_none_without_one_plans() {
    let registry = atomos_modules::registry().expect("the registry");
    let configurations = common::projects::every_configuration();
    let mut planning: BTreeSet<String> = BTreeSet::new();
    for (from, config) in &configurations {
        for module in registry.ordered() {
            if let Some(legacy) = module.legacy() {
                let steps = legacy
                    .steps(config, &Generated::unknown())
                    .unwrap_or_else(|error| panic!("{from}: {}", atomos_error::said(&error)));
                if !steps.is_empty() {
                    planning.insert(module.id().word().to_owned());
                }
            }
        }
    }
    assert!(
        planning.is_subset(&legacy_debts()),
        "{planning:?} beyond the list"
    );
    assert!(
        configurations.len() > 1,
        "more than one configuration measured"
    );
}

/// Verifies: REQ-RESOURCE-42. Technique: combinatorial and scenario, as
/// above. Oracle: the roadmap's row M3.137 and its carrier M15.79: until
/// the engine's executor asks `Module::declare` and realises what it gets,
/// no module of the standard library declares, so that no module's work
/// is dropped from an image unseen; a module converted with the executor
/// makes this the list of what the executor realises.
#[test]
fn no_module_of_the_standard_library_declares_before_the_executor_realises() {
    let registry = atomos_modules::registry().expect("the registry");
    let every = registry.instances(|_| true);
    for (from, config) in common::projects::every_configuration() {
        let finished = compose(
            &registry,
            &every,
            &config,
            &Facts::new(Generated::unknown()),
        )
        .unwrap_or_else(|error| panic!("{from}: {}", atomos_error::said(&error)));
        assert_eq!(
            finished.canonical(),
            "atomos-catalogue 1\ndeclarations 0\nexpectations 0\n",
            "{from}"
        );
        assert_eq!(finished.expectations(), &[], "{from}");
    }
}
