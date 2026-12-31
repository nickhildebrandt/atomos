// SPDX-License-Identifier: Apache-2.0

//! A machine's modules, closed over their needs on it (Q-464, roadmap
//! M3.60), over the configuration's pairwise variants
//! ([`atomos_testkit_machines::variants`]): a covering array over the schema's
//! blocks, which are what selects the modules, every two levels of every
//! two blocks in one variant. That every one of them validates and builds is
//! `tests/pairwise.rs`'s; here, what each machine's modules are.
//!
//! The owner's words this holds (D-20261223-0652-5, 2026-12-23): where
//! things do not strictly depend on each other, a person combines them in
//! an image as they like -- so the one thing that ties modules together is a
//! declared need, and a machine's modules are exactly what its file selects
//! and what those need.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use atomos_engine::plan;
use atomos_modulekit::instances::Presence;
use atomos_modulekit::module::ModuleId;
use atomos_testkit_machines::variants;

/// Requirement: a machine's modules are the ones its configuration asks
/// for work and everything those need on it, each pulled one with a chain
/// of declared needs (Q-464); and a module is pulled in only where its work
/// is done by what needs it, never one whose own steps the configuration
/// would have had to ask for -- a need that holds for some configurations
/// only would otherwise put a module on a machine whose build leaves it out
/// (the trait's `same_machine`). Technique: combinatorial (pairwise
/// covering array over the schema's blocks). Oracle: the modules'
/// declarations read directly, and the plan's own steps.
#[test]
fn every_variant_s_modules_are_what_it_asks_for_and_what_those_need_each_said_why() {
    let registry = atomos_modules::registry().expect("the registry");
    let declared: BTreeMap<ModuleId, &[ModuleId]> = registry
        .ordered()
        .map(|module| (module.id(), module.same_machine()))
        .collect();
    let mut planning_somewhere: BTreeSet<ModuleId> = BTreeSet::new();
    let mut pulled_somewhere: BTreeMap<ModuleId, String> = BTreeMap::new();
    let rows = variants::rows();
    for variant in &rows {
        let name = &variant.name;
        let config = common::projects::variant(variant)
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        let asked = plan::Answers::of(
            &config,
            &registry,
            &atomos_modulekit::material::Generated::default(),
        )
        .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        let auxiliary = asked
            .gather(&registry, &common::nothing_to_read(), None)
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        let planned = asked
            .derive(&registry, &auxiliary)
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        let modules = asked
            .modules(&registry)
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        let asked: BTreeSet<ModuleId> = planned.steps.iter().map(|step| step.module).collect();
        planning_somewhere.extend(&asked);

        for (id, presence) in modules.iter() {
            // Closed: what a module of the machine needs on it is there.
            for need in declared[&id] {
                assert!(
                    modules.contains(*need),
                    "{name}: {id} needs {need}, which is not on the machine"
                );
            }
            match presence {
                Presence::Selected => {
                    assert!(asked.contains(&id), "{name}: {id} selected, asked nothing");
                }
                Presence::Needed { chain } => {
                    assert!(!asked.contains(&id), "{name}: {id} asked for, said pulled");
                    assert!(
                        asked.contains(&chain[0]),
                        "{name}: {id}'s chain starts at {}, which the file asks nothing of",
                        chain[0]
                    );
                    for link in chain.windows(2) {
                        assert!(
                            declared[&link[0]].contains(&link[1]),
                            "{name}: {} does not need {}",
                            link[0],
                            link[1]
                        );
                    }
                    pulled_somewhere.insert(id, format!("{name}: {}", Presence::said(chain)));
                }
            }
        }
        // And nothing asked for is missing from it.
        for id in &asked {
            assert!(modules.contains(*id), "{name}: {id} planned and not on it");
        }
        assert_eq!(registry.in_project(&[(name.as_str(), &modules)]), Ok(()));
    }
    for (id, said) in &pulled_somewhere {
        assert!(
            !planning_somewhere.contains(id),
            "{said}; but {id} plans steps of its own in another variant, which a machine that \
             only needs it would not get"
        );
    }
    // Something is pulled in somewhere, or the closure was never tested;
    // and only what a module declares it needs on its machine ever is.
    assert!(!pulled_somewhere.is_empty(), "no variant pulls a module in");
    let needed: BTreeSet<ModuleId> = declared
        .values()
        .flat_map(|needs| needs.iter().copied())
        .collect();
    for (id, said) in &pulled_somewhere {
        assert!(
            needed.contains(id),
            "{said}; but no module declares it needs {id}"
        );
    }
    assert!(rows.len() > 1, "a covering array of more than one row");
}

/// Requirement: the registry's modules have an order, and every need on a
/// machine is ordered before what needs it (the trait's `same_machine`).
/// Technique: property over the real registry. Oracle: the levels.
#[test]
fn every_need_of_the_standard_library_runs_a_level_before_what_needs_it() {
    let registry = atomos_modules::registry().expect("the registry");
    let levels = registry.levels();
    let level = |id: ModuleId| levels.iter().position(|level| level.contains(&id));
    for module in registry.ordered() {
        for &need in module.same_machine() {
            assert!(
                level(need) < level(module.id()),
                "{} needs {need} and is not after it",
                module.id()
            );
            assert!(registry.users(need).contains(&module.id()));
        }
    }
}
