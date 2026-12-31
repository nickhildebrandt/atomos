// SPDX-License-Identifier: Apache-2.0

//! Holding modules, putting them in an order, and closing a machine's
//! modules over their needs (Q-464, roadmap M3.60).
//!
//! The registry knows nothing about what a module does, so the fixtures here
//! do nothing: what is being tested is the order, the closure, and the
//! refusals.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use atomos_config::schema::Config;
use atomos_modulekit::instances::{Instances, Presence, Removal};
use atomos_modulekit::migration::names::Name;
use atomos_modulekit::migration::rules::Compatibility;
use atomos_modulekit::migration::{Component, Migrations};
use atomos_modulekit::module::{Module, ModuleId};
use atomos_modulekit::registry::{
    Cycle, Declaration, Derived, Error, Link, Registry, Unmet, Unplaced,
};
use proptest::prelude::*;

/// A module that does nothing, so the declarations are the only thing under
/// test.
struct Fixture {
    id: ModuleId,
    after: &'static [ModuleId],
    same_machine: &'static [ModuleId],
    in_project: &'static [ModuleId],
}

impl Module for Fixture {
    fn id(&self) -> ModuleId {
        self.id
    }
    fn after(&self) -> &'static [ModuleId] {
        self.after
    }
    fn same_machine(&self) -> &'static [ModuleId] {
        self.same_machine
    }
    fn in_project(&self) -> &'static [ModuleId] {
        self.in_project
    }
}

/// `names` as identities, for as long as the test runs.
fn ids(names: &[&'static str]) -> &'static [ModuleId] {
    Box::leak(names.iter().map(|&name| ModuleId::new(name)).collect())
}

/// A module: its name, its `after` list, its needs on its machine and in
/// its project.
type Declared = (
    &'static str,
    &'static [&'static str],
    &'static [&'static str],
    &'static [&'static str],
);

fn made_with(modules: &[Declared]) -> Result<Registry, Error> {
    Registry::new(
        modules
            .iter()
            .map(|&(id, after, same_machine, in_project)| {
                Box::new(Fixture {
                    id: ModuleId::new(id),
                    after: ids(after),
                    same_machine: ids(same_machine),
                    in_project: ids(in_project),
                }) as Box<dyn Module>
            })
            .collect(),
        |_| Derived::new([1; 32], false),
    )
}

fn made(modules: &[(&'static str, &'static [&'static str])]) -> Result<Registry, Error> {
    let declared: Vec<Declared> = modules
        .iter()
        .map(|&(id, after)| (id, after, &[][..], &[][..]))
        .collect();
    made_with(&declared)
}

fn registry(modules: &[(&'static str, &'static [&'static str])]) -> Registry {
    made(modules).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

fn registry_with(modules: &[Declared]) -> Registry {
    made_with(modules).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

fn order(registry: &Registry) -> Vec<&'static str> {
    registry
        .ordered()
        .map(|module| module.id().word())
        .collect()
}

fn words_of(ids: impl IntoIterator<Item = ModuleId>) -> Vec<&'static str> {
    ids.into_iter().map(ModuleId::word).collect()
}

/// A machine's modules by name, each with the chain that pulled it in, or
/// nothing for one its configuration selected.
fn presences(instances: &Instances) -> Vec<(&'static str, Vec<&'static str>)> {
    instances
        .iter()
        .map(|(id, presence)| {
            let chain = match presence {
                Presence::Selected => Vec::new(),
                Presence::Needed { chain } => words_of(chain.iter().copied()),
            };
            (id.word(), chain)
        })
        .collect()
}

fn selecting(names: &[&str]) -> impl Fn(ModuleId) -> bool {
    let names: BTreeSet<String> = names.iter().map(|&name| name.to_owned()).collect();
    move |id| names.contains(id.word())
}

#[test]
fn a_module_comes_after_the_ones_it_named() {
    let registry = registry(&[
        ("files", &["apt"]),
        ("apt", &[]),
        ("systemd", &["apt", "files"]),
    ]);
    assert_eq!(order(&registry), ["apt", "files", "systemd"]);
}

#[test]
fn where_nothing_is_declared_the_name_decides() {
    // Not the order they were given in, and not whatever a map iterates in:
    // two runs of the same build must produce the same plan (§13).
    let forwards = registry(&[("zebra", &[]), ("apple", &[]), ("mango", &[])]);
    let backwards = registry(&[("mango", &[]), ("apple", &[]), ("zebra", &[])]);
    assert_eq!(order(&forwards), ["apple", "mango", "zebra"]);
    assert_eq!(order(&forwards), order(&backwards));
}

#[test]
fn a_declared_order_wins_over_the_alphabet() {
    let registry = registry(&[("apple", &["zebra"]), ("zebra", &[])]);
    assert_eq!((registry.len(), registry.is_empty()), (2, false));
    assert_eq!(order(&registry), ["zebra", "apple"]);
}

#[test]
fn a_level_is_every_module_whose_named_ones_came_before() {
    // `late` names one of the first level and one of the second: it is one
    // level after the later.
    let registry = registry(&[
        ("c", &["b"]),
        ("b", &["a"]),
        ("a", &[]),
        ("free", &[]),
        ("late", &["a", "b"]),
    ]);
    assert_eq!(order(&registry), ["a", "free", "b", "c", "late"]);
    let levels: Vec<Vec<&str>> = registry.levels().into_iter().map(words_of).collect();
    assert_eq!(levels, [vec!["a", "free"], vec!["b"], vec!["c", "late"]]);
}

/// Requirement: a need on the machine orders as an `after` does (the trait's
/// `same_machine`; decision 0022's fallback), and a need in the project
/// orders nothing (nothing waits across machines). Technique: partition of
/// the three declarations. Oracle: the levels each declaration implies.
#[test]
fn a_need_on_the_machine_orders_as_an_after_does_and_one_in_the_project_does_not() {
    let registry = registry_with(&[
        ("dashboard", &[], &["store"], &[]),
        ("store", &[], &[], &[]),
        ("viewer", &[], &[], &["dashboard"]),
        ("late", &["dashboard"], &[], &[]),
    ]);
    let levels: Vec<Vec<&str>> = registry.levels().into_iter().map(words_of).collect();
    assert_eq!(
        levels,
        [vec!["store", "viewer"], vec!["dashboard"], vec!["late"]]
    );
}

#[test]
fn two_modules_under_one_name_are_refused() {
    // Replacing silently would leave a build running code nobody asked for.
    let error =
        made(&[("files", &[]), ("apt", &[]), ("files", &[])]).expect_err("the name is taken");
    assert!(
        matches!(error, Error::Duplicate(id) if id.word() == "files"),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        error.to_string(),
        "two modules are registered as files; one of them would never be reached"
    );
}

#[test]
fn naming_a_module_that_is_not_there_says_which_one() {
    // Either that module belongs in the build or the declaration is stale, and
    // the message has to leave both open -- for a need as for an order.
    let error =
        made(&[("files", &["apt"])]).expect_err("apt is not registered, so there is no order");
    let Error::Unregistered(atomos_graph::Error::Unknown { from, missing, .. }) = &error else {
        panic!("expected Unregistered, got {}", atomos_error::said(&error));
    };
    assert_eq!((from.word(), missing.word()), ("files", "apt"));
    assert_eq!(
        atomos_error::said(&error),
        "a module names a module that is not registered, as a need or in its after list. Either \
         that module belongs in the build or the declaration is stale: the edge \"files comes \
         after apt\" names apt, which is no node of the graph"
    );
    let need = made_with(&[("dashboard", &[], &["store"], &[])]).expect_err("no store");
    assert_eq!(
        atomos_error::said(&need),
        "a module names a module that is not registered, as a need or in its after list. Either \
         that module belongs in the build or the declaration is stale: the edge \"dashboard \
         requires store\" names store, which is no node of the graph"
    );
}

/// Requirement: a module does not name another twice where one
/// declaration already says the other, and each refusal says why for the
/// pair it is (the owner's one dependency model, 2026-12-22 20:19; the
/// review of moduleclosure, finding 6); declarations that each say
/// something of their own stand together. Technique: partition of the
/// pairs of declarations -- after with on its machine, on its machine with
/// in its project, after with in its project, one declaration said twice.
/// Oracle: what each declaration means, as the trait's docs say it.
#[test]
fn a_module_named_where_one_declaration_says_the_other_is_refused_saying_why() {
    let error = made_with(&[("storage", &["zfs"], &["zfs"], &[]), ("zfs", &[], &[], &[])])
        .expect_err("zfs named twice");
    assert!(
        matches!(
            error,
            Error::Twice {
                module,
                named,
                first: Declaration::After,
                second: Declaration::SameMachine,
                why: "a need on its machine orders as an after does, and comes with it",
            } if module.word() == "storage" && named.word() == "zfs"
        ),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        error.to_string(),
        "storage names zfs twice, in its after list and as a need on its machine: one is enough \
         -- a need on its machine orders as an after does, and comes with it"
    );
    let error = made_with(&[
        ("dashboard", &[], &["store"], &["store"]),
        ("store", &[], &[], &[]),
    ])
    .expect_err("store named twice");
    assert_eq!(
        error.to_string(),
        "dashboard names store twice, as a need on its machine and as a need in its project: one \
         is enough -- a need on its machine is in its project wherever the module is"
    );
    // After and in its project: the order where both are on one machine,
    // and that the project has it -- two things, both kept.
    let registry = registry_with(&[
        ("dashboard", &["store"], &[], &["store"]),
        ("store", &[], &[], &[]),
    ]);
    assert_eq!(order(&registry), ["store", "dashboard"]);
    assert!(
        registry
            .before(ModuleId::new("dashboard"))
            .contains(&ModuleId::new("store"))
    );
    let alone = registry.instances(selecting(&["dashboard"]));
    assert!(!alone.contains(ModuleId::new("store")), "nothing pulled");
    assert!(registry.in_project(&[("viewer", &alone)]).is_err());
    // Named twice in one list is one declaration, said twice.
    let registry = registry_with(&[("a", &[], &["b", "b"], &[]), ("b", &[], &[], &[])]);
    assert_eq!(words_of(registry.users(ModuleId::new("b"))), ["a"]);
}

#[test]
fn an_order_that_cannot_exist_names_every_cycle_and_nothing_that_only_waits() {
    // `e` comes after the cycle and waits because of it, and `f` after `e`;
    // neither is in it. `p` and `q` are a cycle of their own.
    let error = made(&[
        ("a", &["b"]),
        ("b", &["c"]),
        ("c", &["a"]),
        ("d", &[]),
        ("e", &["a"]),
        ("f", &["e"]),
        ("p", &["q"]),
        ("q", &["p"]),
    ])
    .expect_err("a cycle has no order");
    let Error::Cycles(cycles) = &error else {
        panic!("expected Cycles, got {}", atomos_error::said(&error));
    };
    let after = |from: &'static str, to: &'static str| Link {
        from: ModuleId::new(from),
        declaration: Declaration::After,
        to: ModuleId::new(to),
    };
    assert_eq!(
        cycles,
        &[
            Cycle {
                members: ids(&["a", "b", "c"]).to_vec(),
                path: vec![after("a", "b"), after("b", "c"), after("c", "a")],
            },
            Cycle {
                members: ids(&["p", "q"]).to_vec(),
                path: vec![after("p", "q"), after("q", "p")],
            },
        ],
        "d, e and f are not part of it and must not be named"
    );
    assert_eq!(
        error.to_string(),
        "the modules' needs and after lists go round: a comes after b, b comes after c, c comes \
         after a; p comes after q, q comes after p. No order satisfies all of them; one \
         declaration in each is wrong"
    );
}

/// Requirement: a cycle of needs is a registry (contract) error naming its
/// path (M3.60). Technique: breaker -- a circle through a need on the
/// machine and an `after`. Oracle: the shortest way round, each declaration
/// in its own words.
#[test]
fn needs_that_go_round_are_refused_by_their_path() {
    let error = made_with(&[
        ("dashboard", &[], &["store"], &[]),
        ("store", &["dashboard"], &[], &[]),
    ])
    .expect_err("a circle of a need and an after");
    assert_eq!(
        error.to_string(),
        "the modules' needs and after lists go round: dashboard needs store on its machine, \
         store comes after dashboard. No order satisfies all of them; one declaration in each \
         is wrong"
    );
    // Across machines nothing waits, so needs in the project may go round.
    let registry = registry_with(&[
        ("north", &[], &[], &["south"]),
        ("south", &[], &[], &["north"]),
    ]);
    assert_eq!(order(&registry), ["north", "south"]);
}

#[test]
fn a_cycle_made_without_its_path_is_said_by_its_members() {
    // A `Cycle`'s fields are public: one made by hand may have no path, and
    // saying it must not fail.
    let error = Error::Cycles(vec![
        Cycle {
            members: ids(&["a", "b"]).to_vec(),
            path: Vec::new(),
        },
        Cycle {
            members: ids(&["p"]).to_vec(),
            path: vec![Link {
                from: ModuleId::new("p"),
                declaration: Declaration::InProject,
                to: ModuleId::new("p"),
            }],
        },
    ]);
    assert_eq!(
        error.to_string(),
        "the modules' needs and after lists go round: a cycle among a, b; p needs p in its \
         project. No order satisfies all of them; one declaration in each is wrong"
    );
}

#[test]
fn an_empty_registry_has_an_empty_order() {
    let registry = registry(&[]);
    assert!(registry.is_empty());
    assert_eq!(registry.len(), 0);
    assert_eq!(order(&registry), Vec::<&str>::new());
    assert_eq!(registry.levels(), Vec::<Vec<ModuleId>>::new());
    assert!(registry.instances(|_| true).is_empty());
}

#[test]
fn a_module_can_be_looked_up_by_its_identity_and_by_its_name() {
    let registry = registry(&[("files", &[]), ("apt", &[])]);
    let files = ModuleId::new("files");
    assert_eq!(registry.get(files).map(Module::id), Some(files));
    assert_eq!(
        registry.named("apt").map(Module::id),
        Some(ModuleId::new("apt"))
    );
    assert!(registry.get(ModuleId::new("nothing")).is_none());
    assert!(registry.named("nothing").is_none());
}

#[test]
fn the_debug_rendering_says_which_modules_are_there_in_their_order() {
    // A module is code and has nothing to print; what a reader wants from a
    // registry in a log is the list.
    let registry = registry(&[("files", &["apt"]), ("apt", &[])]);
    assert_eq!(
        format!("{registry:?}"),
        r#"Registry { modules: ["apt", "files"] }"#
    );
}

/// Verifies: REQ-CI-65. Technique: state-transition. Oracle: specification.
/// What invalidates a module's results and whether it installs are worked
/// out for it, never written by it: modules given out of order, then
/// ordered, the derivation asked once by each module's identity, its answer
/// held beside that module in the registry's order.
#[test]
fn each_module_is_paired_with_what_the_derivation_says_of_its_name() {
    const APT: ModuleId = ModuleId::new("apt");
    let asked = std::cell::RefCell::new(Vec::new());
    let registry = Registry::new(
        vec![
            Box::new(Fixture {
                id: ModuleId::new("files"),
                after: &[APT],
                same_machine: &[],
                in_project: &[],
            }),
            Box::new(Fixture {
                id: APT,
                after: &[],
                same_machine: &[],
                in_project: &[],
            }),
        ],
        |id| {
            let id = id.word();
            asked.borrow_mut().push(id);
            Derived::new([u8::try_from(id.len()).unwrap_or(u8::MAX); 32], id == "apt")
        },
    )
    .expect("registers");
    let derived: Vec<(&str, Derived)> = registry
        .derived()
        .map(|(module, derived)| (module.id().word(), derived))
        .collect();
    assert_eq!(
        derived,
        [
            ("apt", Derived::new([3; 32], true)),
            ("files", Derived::new([5; 32], false))
        ]
    );
    assert_eq!(registry.derived().len(), 2);
    let mut asked = asked.into_inner();
    asked.sort_unstable();
    assert_eq!(asked, ["apt", "files"], "each name asked once");
}

/// The programs [`Running`] and [`Naming`] name: the keyring, everyone's,
/// and the journal's shipper, root's alone.
const NAMED: &[atomos_modulekit::module::Runs] = &[
    atomos_modulekit::module::Runs {
        program: &atomos_programs::KEYRING,
        mode: 0o755,
    },
    atomos_modulekit::module::Runs {
        program: &atomos_programs::NODE,
        mode: 0o700,
    },
];

/// A module that names [`NAMED`] and runs each of them for every
/// configuration.
struct Running;

impl Module for Running {
    fn id(&self) -> ModuleId {
        ModuleId::new("everything")
    }
    fn programs(&self) -> &'static [atomos_modulekit::module::Runs] {
        NAMED
    }
    fn runs(&self, _: &Config, _: &atomos_programs::Program) -> bool {
        true
    }
}

/// A module that names [`NAMED`] and says nothing of when it runs them:
/// it runs none, as a module's condition is by default.
struct Naming;

impl Module for Naming {
    fn id(&self) -> ModuleId {
        ModuleId::new("nothing")
    }
    fn programs(&self) -> &'static [atomos_modulekit::module::Runs] {
        NAMED
    }
}

#[test]
fn the_programs_run_are_of_those_a_module_names_and_no_others() {
    // Requirement: what the modules run for a configuration is a part of
    // what they name they run for some configuration -- never a program a
    // module does not name, which a release would not put beside the
    // command line. Technique: a module whose condition holds of every
    // program, one that names programs and leaves its condition as it is by
    // default, and one that names none. Oracle: the programs the first
    // names, with their modes, in order.
    let config =
        atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("a configuration");
    let registry = Registry::new(
        vec![
            Box::new(Running) as Box<dyn Module>,
            Box::new(Naming),
            Box::new(Fixture {
                id: ModuleId::new("none"),
                after: &[],
                same_machine: &[],
                in_project: &[],
            }),
        ],
        |_| Derived::new([1; 32], false),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let run: Vec<(&str, u32)> = registry
        .runs(&config)
        .into_iter()
        .map(|runs| (runs.program.name, runs.mode))
        .collect();
    assert_eq!(run, [("atomos-keyring", 0o755), ("atomos-node", 0o700)]);
    let named: Vec<&str> = registry
        .programs()
        .into_iter()
        .map(|program| program.name)
        .collect();
    assert_eq!(
        named,
        [
            "atomos-keyring",
            "atomos-node",
            "atomos-keyring",
            "atomos-node"
        ]
    );
}

/// The container images [`Packing`] and [`NamingOnly`] name.
const IMAGES: &[atomos_modulekit::module::Packs] = &[atomos_modulekit::module::Packs {
    name: "service",
    program: &atomos_programs::POOLS,
    arguments: &["--serve"],
    user: std::num::NonZeroU32::MIN,
    group: 1,
}];

/// A module that names [`IMAGES`] and packs each of them for every
/// configuration.
struct Packing;

impl Module for Packing {
    fn id(&self) -> ModuleId {
        ModuleId::new("packing")
    }
    fn images(&self) -> &'static [atomos_modulekit::module::Packs] {
        IMAGES
    }
    fn packs(&self, _: &Config, _: &atomos_modulekit::module::Packs) -> bool {
        true
    }
}

/// A module that names [`IMAGES`] and says nothing of when it packs them:
/// it packs none, as a module's condition is by default.
struct NamingOnly;

impl Module for NamingOnly {
    fn id(&self) -> ModuleId {
        ModuleId::new("declaring")
    }
    fn images(&self) -> &'static [atomos_modulekit::module::Packs] {
        IMAGES
    }
}

/// Verifies: REQ-CONTAINER-5. Technique: partition, a module that packs
/// what it names, one that names and packs nothing by default, and one
/// that runs. Oracle: specification -- the images packed are those a
/// module names and packs, and every program a module runs or packs is
/// one a release puts beside the command line.
#[test]
fn the_images_packed_are_of_those_a_module_names_and_their_programs_go_beside() {
    let config =
        atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("a configuration");
    let registry = Registry::new(
        vec![
            Box::new(Running) as Box<dyn Module>,
            Box::new(Packing),
            Box::new(NamingOnly),
        ],
        |_| Derived::new([1; 32], false),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(registry.images(&config), IMAGES);
    let mut named: Vec<&str> = (registry.programs().into_iter())
        .map(|program| program.name)
        .collect();
    // In the modules' order, which is the registry's to choose.
    named.sort_unstable();
    assert_eq!(
        named,
        [
            "atomos-keyring",
            "atomos-node",
            "atomos-pools",
            "atomos-pools"
        ]
    );
}

/// A module that keeps the component `store`, declared at one line for
/// every module of it.
struct Keeper {
    id: ModuleId,
}

impl Module for Keeper {
    fn id(&self) -> ModuleId {
        self.id
    }
    fn migrations(&self) -> Migrations {
        Migrations::new().component(Component::new(Name::new("store"), Compatibility::OWN))
    }
}

/// Verifies: REQ-MIGRATIONS-9. Technique: partition. Oracle: specification.
#[test]
fn modules_whose_migrations_do_not_hold_together_make_no_registry() {
    // The registry is refused whole, as for a cycle of after lists: a
    // component two modules declare (atomos-migrations section 2.3, one
    // owner of a component's state).
    let one = Registry::new(
        vec![Box::new(Keeper {
            id: ModuleId::new("alpha"),
        })],
        |_| Derived::new([1; 32], false),
    );
    assert_eq!(one.map(|registry| registry.len()).ok(), Some(1));
    let error = Registry::new(
        vec![
            Box::new(Keeper {
                id: ModuleId::new("alpha"),
            }),
            Box::new(Keeper {
                id: ModuleId::new("beta"),
            }),
        ],
        |_| Derived::new([1; 32], false),
    )
    .unwrap_err();
    let Error::Migrations(findings) = &error else {
        panic!("{}", atomos_error::said(&error));
    };
    assert_eq!(findings.len(), 1);
    assert_eq!(
        error.to_string(),
        format!(
            "the modules' migrations do not hold together:\n{}",
            findings[0]
        )
    );
    assert!(
        findings[0]
            .to_string()
            .starts_with("error[migration-component-declared-twice] "),
        "{}",
        findings[0]
    );
}

/// Requirement: each declaration says itself in words a refusal can carry,
/// and stands for the one relation of atomos-graph it is (decision 0159).
/// Technique: partition of the declarations, one case each. Oracle: the
/// texts and relations written out by hand.
#[test]
fn the_declarations_say_their_names_and_their_relations() {
    let (from, to) = (ModuleId::new("a"), ModuleId::new("b"));
    for (declaration, name, relation, said) in [
        (
            Declaration::After,
            "in its after list",
            "comes after",
            "a comes after b",
        ),
        (
            Declaration::SameMachine,
            "as a need on its machine",
            "requires",
            "a needs b on its machine",
        ),
        (
            Declaration::InProject,
            "as a need in its project",
            "uses",
            "a needs b in its project",
        ),
    ] {
        assert_eq!(declaration.to_string(), name);
        assert_eq!(declaration.relation().to_string(), relation);
        assert_eq!(declaration.said(from, to), said);
    }
}

/// Requirement: what comes before a module's steps is what it needs on its
/// machine and names in its `after` list, through modules that have no
/// steps of their own (decision 0022; 17-graphorder's `before_in_registry`
/// on the kept graph). Technique: partition. Oracle: the transitive closure
/// of the ordering declarations, by hand.
#[test]
fn what_comes_before_a_module_is_what_it_needs_and_names_transitively() {
    let registry = registry_with(&[
        ("desktop", &["apt"], &["memory"], &["telemetry"]),
        ("memory", &["systemd"], &[], &[]),
        ("systemd", &[], &[], &[]),
        ("apt", &[], &[], &[]),
        ("telemetry", &[], &[], &[]),
    ]);
    assert_eq!(
        words_of(registry.before(ModuleId::new("desktop"))),
        ["apt", "memory", "systemd"]
    );
    assert!(registry.before(ModuleId::new("apt")).is_empty());
    assert!(registry.before(ModuleId::new("nothing")).is_empty());
    assert_eq!(
        words_of(registry.users(ModuleId::new("memory"))),
        ["desktop"]
    );
    assert_eq!(registry.users(ModuleId::new("telemetry")), []);
    assert_eq!(registry.users(ModuleId::new("nothing")), []);
}

/// Requirement: a module that needs another on its machine gets it pulled
/// in, and `validate` lists it with why (Q-464). Technique: partition --
/// selected, pulled directly, pulled through a chain, never reached.
/// Oracle: the chain of needs written out by hand.
#[test]
fn a_machine_s_modules_are_what_it_selects_and_what_those_need_with_the_chain() {
    let registry = registry_with(&[
        ("dashboard", &[], &["store"], &[]),
        ("store", &[], &["disk"], &[]),
        ("disk", &[], &[], &[]),
        ("printer", &[], &[], &[]),
    ]);
    let machine = registry.instances(selecting(&["dashboard"]));
    assert_eq!(
        presences(&machine),
        [
            ("disk", vec!["dashboard", "store", "disk"]),
            ("store", vec!["dashboard", "store"]),
            ("dashboard", vec![]),
        ]
    );
    assert_eq!(machine.len(), 3);
    assert!(machine.contains(ModuleId::new("disk")));
    assert!(!machine.contains(ModuleId::new("printer")));
    assert_eq!(
        machine.presence(ModuleId::new("dashboard")),
        Some(&Presence::Selected)
    );
    assert_eq!(machine.presence(ModuleId::new("printer")), None);
    let pulled: Vec<(&str, Vec<&str>)> = machine
        .pulled()
        .map(|(id, chain)| (id.word(), words_of(chain.iter().copied())))
        .collect();
    assert_eq!(
        pulled,
        [
            ("disk", vec!["dashboard", "store", "disk"]),
            ("store", vec!["dashboard", "store"]),
        ]
    );
    assert_eq!(
        Presence::said(ids(&["networks", "networkmanager"])),
        "networks needs networkmanager on its machine"
    );
    assert_eq!(
        Presence::said(ids(&["dashboard", "store", "disk"])),
        "dashboard needs store, which needs disk, on its machine"
    );
    // A module both selected and needed is the configuration's.
    let both = registry.instances(selecting(&["dashboard", "store"]));
    assert_eq!(
        both.presence(ModuleId::new("store")),
        Some(&Presence::Selected)
    );
}

/// Requirement: the shortest chain explains a pulled module, the first
/// selected module among equals (deterministic to the byte, decision 0159).
/// Technique: boundary -- two roots at distances one and two. Oracle: the
/// shorter by hand.
#[test]
fn a_pulled_module_is_explained_by_its_shortest_chain() {
    let registry = registry_with(&[
        ("a", &[], &["b"], &[]),
        ("b", &[], &["c"], &[]),
        ("c", &[], &[], &[]),
        ("z", &[], &["c"], &[]),
    ]);
    let machine = registry.instances(selecting(&["a", "z"]));
    assert_eq!(
        machine.presence(ModuleId::new("c")),
        Some(&Presence::Needed {
            chain: ids(&["z", "c"]).to_vec()
        })
    );
}

/// Requirement: removing a module another one needs is refused, naming
/// the users (Q-488); removing one nothing needs takes what only it needed
/// with it (the owner, 2026-12-22 20:21: "it comes with it or neither
/// goes"). Technique: state transition -- select, add, remove, remove a
/// needed one, remove a pulled one, remove an absent one. Oracle: the
/// closure of the remaining selection.
#[test]
fn removing_a_module_is_refused_while_another_needs_it_and_takes_what_only_it_needed() {
    let registry = registry_with(&[
        ("dashboard", &[], &["store"], &[]),
        ("alerts", &[], &["store"], &[]),
        ("store", &[], &["disk"], &[]),
        ("disk", &[], &[], &[]),
        ("printer", &[], &[], &[]),
    ]);
    let start = registry.instances(selecting(&["dashboard", "printer"]));
    assert_eq!(
        words_of(start.iter().map(|(id, _)| id)),
        ["disk", "printer", "store", "dashboard"]
    );

    // Added: alerts, which needs what is there already.
    let added = registry.instances(selecting(&["dashboard", "printer", "alerts"]));
    assert_eq!(added.len(), start.len() + 1);

    // A selected module that another selected one needs.
    let needed = registry.instances(selecting(&["dashboard", "store"]));
    let refused = needed
        .without(&registry, ModuleId::new("store"))
        .expect_err("the dashboard needs the store");
    assert_eq!(
        refused,
        Removal::Needed {
            module: ModuleId::new("store"),
            users: ids(&["dashboard"]).to_vec(),
        }
    );
    assert_eq!(
        refused.to_string(),
        "store cannot be removed: dashboard needs store on this machine, and would lose it"
    );

    // Two users, both said.
    let shared = added
        .without(&registry, ModuleId::new("store"))
        .expect_err("both need the store");
    assert_eq!(
        shared.to_string(),
        "store cannot be removed: alerts and dashboard need store on this machine, and would \
         lose it"
    );

    // A pulled module is refused for what pulled it.
    assert!(matches!(
        start.without(&registry, ModuleId::new("disk")),
        Err(Removal::Needed { .. })
    ));

    // Removing the dashboard takes the store and the disk with it.
    let removed = start
        .without(&registry, ModuleId::new("dashboard"))
        .expect("nothing needs the dashboard");
    assert_eq!(words_of(removed.iter().map(|(id, _)| id)), ["printer"]);
    assert_eq!(removed, registry.instances(selecting(&["printer"])));

    // And what is not there cannot go.
    let absent = removed
        .without(&registry, ModuleId::new("dashboard"))
        .expect_err("gone already");
    assert_eq!(absent, Removal::Absent(ModuleId::new("dashboard")));
    assert_eq!(
        absent.to_string(),
        "dashboard is not on this machine, so there is nothing to remove"
    );
}

/// Requirement: across machines nothing is placed; a need no machine of the
/// project meets is refused naming the best-suited machine (Q-464).
/// Technique: breaker (unmet), partition (met on another machine, met on
/// its own) and boundary (a tie broken for the asking machine). Oracle:
/// the fewest modules brought, by hand.
#[test]
fn a_need_across_machines_is_never_placed_and_names_the_best_suited_machine() {
    let registry = registry_with(&[
        ("dashboard", &[], &[], &["metrics"]),
        ("metrics", &[], &["disk"], &[]),
        ("disk", &[], &[], &[]),
        ("printer", &[], &[], &[]),
    ]);
    let viewer = registry.instances(selecting(&["dashboard"]));
    let storage = registry.instances(selecting(&["disk"]));
    let printer = registry.instances(selecting(&["printer"]));
    let unmet = registry
        .in_project(&[
            ("viewer", &viewer),
            ("storage", &storage),
            ("printing", &printer),
        ])
        .expect_err("no machine has the metrics store");
    assert_eq!(
        unmet,
        Unmet(vec![Unplaced {
            machine: "viewer".to_owned(),
            module: ModuleId::new("dashboard"),
            needs: ModuleId::new("metrics"),
            best: "storage".to_owned(),
            brings: ids(&["metrics"]).to_vec(),
        }])
    );
    assert_eq!(
        unmet.to_string(),
        "dashboard on viewer needs metrics in its project, and no machine of the project has \
         it; nothing is placed across machines (Q-464). The machine best suited to carry it is \
         storage, where it would bring metrics"
    );

    // Among equals, the machine that needs it.
    let unmet = registry
        .in_project(&[("printing", &printer), ("viewer", &viewer)])
        .expect_err("still none");
    assert_eq!(unmet.0[0].best, "viewer");
    assert_eq!(
        words_of(unmet.0[0].brings.iter().copied()),
        ["disk", "metrics"]
    );

    // Met on another machine, or on its own.
    let store = registry.instances(selecting(&["metrics"]));
    assert_eq!(
        registry.in_project(&[("viewer", &viewer), ("store", &store)]),
        Ok(())
    );
    let whole = registry.instances(selecting(&["dashboard", "metrics"]));
    assert_eq!(registry.in_project(&[("viewer", &whole)]), Ok(()));
    assert_eq!(registry.in_project(&[]), Ok(()));
}

/// A registry of up to eight modules whose needs and `after` lists point
/// only to modules earlier in the list (so that there is an order), a
/// selection, and the same modules in a shuffled order.
fn arbitrary() -> impl Strategy<Value = (Vec<Declared>, Vec<&'static str>, Vec<Declared>)> {
    const NAMES: [&str; 8] = ["m0", "m1", "m2", "m3", "m4", "m5", "m6", "m7"];
    (1..=NAMES.len())
        .prop_flat_map(|count| {
            (
                Just(count),
                prop::collection::vec(prop::collection::vec(0..4u8, count), count),
                prop::collection::vec(any::<bool>(), count),
            )
        })
        .prop_map(|(count, kinds, selected)| {
            let modules = (0..count)
                .map(|at| {
                    let mut after = Vec::new();
                    let mut same = Vec::new();
                    let mut project = Vec::new();
                    for (earlier, kind) in kinds[at].iter().enumerate().take(at) {
                        match kind {
                            0 => same.push(NAMES[earlier]),
                            1 => after.push(NAMES[earlier]),
                            2 => project.push(NAMES[earlier]),
                            _ => {}
                        }
                    }
                    let leak = |list: Vec<&'static str>| -> &'static [&'static str] {
                        Box::leak(list.into_boxed_slice())
                    };
                    (NAMES[at], leak(after), leak(same), leak(project))
                })
                .collect();
            let chosen = (0..count)
                .filter(|&at| selected[at])
                .map(|at| NAMES[at])
                .collect();
            (modules, chosen)
        })
        .prop_flat_map(|(modules, chosen): (Vec<Declared>, Vec<&'static str>)| {
            let shuffled = Just(modules.clone()).prop_shuffle();
            (Just(modules), Just(chosen), shuffled)
        })
}

/// The least set holding `roots` and closed under the needs on the machine,
/// by a plain fixed point: the oracle the registry's closure is held to.
fn least_closed(modules: &[Declared], roots: &[&'static str]) -> BTreeSet<&'static str> {
    let needs: BTreeMap<&str, &[&'static str]> =
        modules.iter().map(|&(id, _, same, _)| (id, same)).collect();
    let mut set: BTreeSet<&'static str> = roots.iter().copied().collect();
    loop {
        let more: BTreeSet<&'static str> = set
            .iter()
            .flat_map(|id| needs[id].iter().copied())
            .collect();
        if more.is_subset(&set) {
            return set;
        }
        set.extend(more);
    }
}

/// The fewest needs from any of `roots` to `to`, by a plain breadth-first
/// search over the declarations.
fn distance(modules: &[Declared], roots: &[&'static str], to: &str) -> Option<usize> {
    let needs: BTreeMap<&str, &[&'static str]> =
        modules.iter().map(|&(id, _, same, _)| (id, same)).collect();
    let mut seen: BTreeSet<&str> = roots.iter().copied().collect();
    let mut queue: VecDeque<(&str, usize)> = roots.iter().map(|&root| (root, 0)).collect();
    while let Some((at, steps)) = queue.pop_front() {
        if at == to {
            return Some(steps);
        }
        for &next in needs[at] {
            if seen.insert(next) {
                queue.push_back((next, steps + 1));
            }
        }
    }
    None
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Requirement: a machine's modules are the least set containing what
    /// its configuration selects and closed under the needs on one machine
    /// (Q-464; the owner's 20:21 "comes with it"), the same however the
    /// registry and the selection were handed over (decision 0159 point 4),
    /// and closing it again changes nothing. Each pulled module's chain is
    /// a shortest chain of real needs from a selected module. Technique:
    /// property. Oracle: a plain fixed point and a breadth-first search.
    #[test]
    fn a_machine_s_modules_are_the_least_closed_set_and_every_chain_is_a_shortest_need_path(
        (modules, roots, shuffled) in arbitrary(),
    ) {
        let registry = registry_with(&modules);
        let machine = registry.instances(selecting(&roots));
        let got: BTreeSet<&str> = machine.iter().map(|(id, _)| id.word()).collect();
        prop_assert_eq!(&got, &least_closed(&modules, &roots));

        // In the registry's order.
        let ordered: Vec<&str> = order(&registry).into_iter().filter(|id| got.contains(id)).collect();
        prop_assert_eq!(words_of(machine.iter().map(|(id, _)| id)), ordered);

        // Idempotent: closing the closure is the closure.
        let members: Vec<&'static str> = got.iter().copied().collect();
        let again = registry.instances(selecting(&members));
        let again: BTreeSet<&str> = again.iter().map(|(id, _)| id.word()).collect();
        prop_assert_eq!(&again, &got);

        // Order-independent: the same modules given in another order.
        prop_assert_eq!(&registry_with(&shuffled).instances(selecting(&roots)), &machine);

        let needs: BTreeMap<&str, &[&str]> =
            modules.iter().map(|&(id, _, same, _)| (id, same)).collect();
        for (id, presence) in machine.iter() {
            match presence {
                Presence::Selected => prop_assert!(roots.contains(&id.word())),
                Presence::Needed { chain } => {
                    prop_assert!(!roots.contains(&id.word()));
                    prop_assert!(roots.contains(&chain[0].word()));
                    prop_assert_eq!(chain.last().copied(), Some(id));
                    for pair in chain.windows(2) {
                        prop_assert!(needs[pair[0].word()].contains(&pair[1].word()));
                    }
                    prop_assert_eq!(Some(chain.len() - 1), distance(&modules, &roots, id.word()));
                }
            }
        }
    }

    /// Requirement: removing a selected module nothing on the machine needs
    /// leaves exactly the closure of the rest; one that something needs is
    /// refused naming every direct user on the machine (Q-488). Technique:
    /// property (state transition over every member). Oracle: the plain
    /// fixed point of the remaining selection, and the declarations.
    #[test]
    fn a_removal_leaves_the_closure_of_the_rest_or_names_every_user(
        (modules, roots, _) in arbitrary(),
    ) {
        let registry = registry_with(&modules);
        let machine = registry.instances(selecting(&roots));
        for (id, _) in machine.iter() {
            let users: Vec<&str> = modules
                .iter()
                .filter(|(user, _, same, _)| same.contains(&id.word()) && machine.contains(ModuleId::new(user)))
                .map(|&(user, ..)| user)
                .collect();
            match machine.without(&registry, id) {
                Ok(rest) => {
                    prop_assert!(users.is_empty());
                    let kept: Vec<&'static str> =
                        roots.iter().copied().filter(|root| *root != id.word()).collect();
                    let got: BTreeSet<&str> = rest.iter().map(|(id, _)| id.word()).collect();
                    prop_assert_eq!(got, least_closed(&modules, &kept));
                }
                Err(Removal::Needed { module, users: said }) => {
                    prop_assert_eq!(module, id);
                    let mut users = users;
                    users.sort_unstable();
                    let mut said = words_of(said);
                    said.sort_unstable();
                    prop_assert_eq!(said, users);
                }
                Err(Removal::Absent(_)) => prop_assert!(false, "a member is there"),
            }
        }
    }
}
