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

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use atomos_composition::Resource;
use atomos_modulekit::declare::{Facts, Screen, compose};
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

/// The modules of the standard library that declare their resources whole
/// rather than plan legacy steps, each realised by the engine's executor
/// (roadmap M15.79): the account module, which declares the accounts'
/// owner on every machine (M3.207), and the authority module, which
/// declares atomos's own polkit whole -- its account, its unit, its profile
/// and its name's files -- and was never on the list (M4.125, the
/// coordinator's ruling of 2026-12-31); the conversions of M3.207-M3.217
/// add theirs here as they leave `ci/legacy-modules.tsv`.
const DECLARING: &[&str] = &["account", "authority"];

/// Verifies: REQ-RESOURCE-42, REQ-RESOURCE-56, REQ-RESOURCE-88. Technique:
/// combinatorial and scenario, as above. Oracle: the roadmap's rows M3.137 and M15.79
/// (the executor realises what a module declares), decision 0275 points 1
/// and 6, and the coordinator's ruling of 2026-12-30 on M3.207: the modules
/// that declare in any configuration are exactly the converted ones and the
/// legacy ones whose legacy part declares their accounts; what a module of
/// the list declares is an account or a group and nothing else; for each
/// configuration the plan the build derives has one declared action for
/// each module that declares, realising exactly the resources the composer
/// finished for it; and the build lays every file, directory and home of
/// them and every declared account and group in the image's databases --
/// so that no module's work is dropped from an image unseen; and every
/// configuration's accounts and groups beyond the stand-in image's, with
/// their identifiers, homes, shells and members, are the table its golden
/// copy holds (`tests/golden/account/every-configuration.txt`), so that no
/// identifier moves unseen. (A converted
/// module whose resources read downloads brings the pins and the served
/// bytes this build needs with it: block declarefonts.)
#[test]
fn every_module_that_declares_is_realised_by_the_executor() {
    let registry = atomos_modules::registry().expect("the registry");
    let debts = legacy_debts();
    let mut declaring: BTreeSet<String> = BTreeSet::new();
    let base = common::image()
        .accounts()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut table = String::new();
    for (from, config) in common::projects::every_configuration() {
        let facts = Facts::new(Generated::unknown()).with_screen(Screen::of(&config));
        let instances = atomos_engine::plan::Answers::of(&config, &registry, &Generated::unknown())
            .and_then(|asked| asked.modules(&registry))
            .unwrap_or_else(|error| panic!("{from}: {}", atomos_error::said(&error)));
        let finished = compose(&registry, &instances, &config, &facts)
            .unwrap_or_else(|error| panic!("{from}: {}", atomos_error::said(&error)));
        assert_eq!(finished.expectations(), &[], "{from}");
        for composed in finished.resources() {
            let by_a_debt = composed
                .declared_by
                .iter()
                .any(|module| debts.contains(module.word()));
            assert!(
                !by_a_debt
                    || matches!(composed.resource, Resource::Account(_) | Resource::Group(_)),
                "{from}: a module of the list declares {}, which is no account and no group",
                composed.resource.canonical()
            );
        }
        let finished_actions = finished.actions();
        declaring.extend(
            finished_actions
                .keys()
                .map(|module| module.word().to_owned()),
        );
        let built = common::built_as_found(&from, config);
        let actions: Vec<_> = built
            .plan
            .steps
            .iter()
            .filter(|planned| planned.step.is_declared())
            .map(|planned| (planned.module, planned.step.realises().to_vec()))
            .collect();
        // In the plan's order, which is the footprints' and not the
        // modules': each module's once.
        let planned: BTreeMap<_, _> = actions.iter().cloned().collect();
        assert_eq!(planned.len(), actions.len(), "{from}: one action a module");
        assert_eq!(
            planned, finished_actions,
            "{from}: one declared action for each module that declares, its resources the \
             composer's"
        );
        let tables = built
            .image
            .accounts()
            .unwrap_or_else(|error| panic!("{from}: {}", atomos_error::said(&error)));
        tabled(&mut table, &from, &base, &tables);
        for (module, resources) in &actions {
            for resource in resources {
                let laid = match resource {
                    Resource::File(file) => Some(&file.path),
                    Resource::Directory(directory) => Some(&directory.path),
                    Resource::Account(account) => {
                        assert!(
                            tables.user(account.name.text()).is_some(),
                            "{from}: {module} declares the account {}, which the image's \
                             databases do not hold",
                            account.name.text()
                        );
                        account.home.as_ref()
                    }
                    Resource::Group(group) => {
                        assert!(
                            tables.group(group.name.text()).is_some(),
                            "{from}: {module} declares the group {}, which the image's \
                             databases do not hold",
                            group.name.text()
                        );
                        None
                    }
                    _ => None,
                };
                if let Some(path) = laid {
                    assert!(
                        built.image.exists(path.text()),
                        "{from}: {module} declares {}, which the build did not lay",
                        resource.canonical()
                    );
                }
            }
        }
    }
    // The whole table, every identifier among it, as reviewed: a number
    // moved is a file on a kept disk given to another account.
    common::golden_text("account/every-configuration", &table);
    let converted: BTreeSet<String> = DECLARING.iter().map(|word| (*word).to_owned()).collect();
    let whole: BTreeSet<String> = declaring.difference(&debts).cloned().collect();
    assert_eq!(
        whole, converted,
        "the modules off the list that declare in some configuration of the examples and \
         fixtures"
    );
    assert!(
        converted.is_disjoint(&debts),
        "a converted module is no debt of the list"
    );
}

/// The places of the configurations of every machine
/// (`common::projects::every_configuration`), each with what a table shows
/// of it in the checkout's place: the examples and the command's machines.
const SHOWN: [(&str, &str); 2] = [
    (
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/"),
        "examples/",
    ),
    (
        concat!(env!("CARGO_MANIFEST_DIR"), "/../atomos-cli/data/machines/"),
        "atomos-cli/data/machines/",
    ),
];

/// Write to `table` the accounts and groups of `tables`, the databases of
/// the configuration `from` built, that the stand-in image's, `base`, has
/// not as they are -- each account's identifiers, home and shell, each
/// group's identifier and members --, under the configuration's name with
/// the checkout's place left out ([`SHOWN`]).
fn tabled(
    table: &mut String,
    from: &str,
    base: &atomos_accounts::tables::Tables,
    tables: &atomos_accounts::tables::Tables,
) {
    let shown = SHOWN
        .iter()
        .find_map(|(place, shown)| {
            from.strip_prefix(place)
                .map(|rest| format!("{shown}{rest}"))
        })
        .unwrap_or_else(|| from.to_owned());
    let _ = writeln!(table, "== {shown}");
    for user in tables.users() {
        if base.user(user.name) != Some(user) {
            let _ = writeln!(
                table,
                "account {} {} {} {} {}",
                user.name, user.uid, user.gid, user.home, user.shell
            );
        }
    }
    for group in tables.groups() {
        if base.group(group.name) != Some(group) {
            let _ = writeln!(
                table,
                "group {} {} {}",
                group.name, group.gid, group.member_list
            );
        }
    }
}
