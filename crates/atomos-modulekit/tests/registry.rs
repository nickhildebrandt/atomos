// SPDX-License-Identifier: Apache-2.0

//! Holding modules, and putting them in an order.
//!
//! The registry knows nothing about what a module does, so the fixtures here
//! do nothing: what is being tested is the order, and the refusals.

use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::migration::names::Name;
use atomos_modulekit::migration::rules::Compatibility;
use atomos_modulekit::migration::{Component, Migrations};
use atomos_modulekit::module::{Error as ModuleError, Module};
use atomos_modulekit::registry::{Cycle, Derived, Error, Registry};
use atomos_modulekit::step::Step;

/// A module that does nothing, so the order is the only thing under test.
struct Fixture {
    id: &'static str,
    after: &'static [&'static str],
}

impl Module for Fixture {
    fn id(&self) -> &'static str {
        self.id
    }
    fn after(&self) -> &'static [&'static str] {
        self.after
    }
    fn steps(
        &self,
        _: &Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<Step>, ModuleError> {
        Ok(Vec::new())
    }
    fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), ModuleError> {
        Ok(())
    }
}

fn made(modules: &[(&'static str, &'static [&'static str])]) -> Result<Registry, Error> {
    Registry::new(
        modules
            .iter()
            .map(|&(id, after)| Box::new(Fixture { id, after }) as Box<dyn Module>)
            .collect(),
        |_| Derived::new(1, false),
    )
}

fn registry(modules: &[(&'static str, &'static [&'static str])]) -> Registry {
    made(modules).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

fn order(registry: &Registry) -> Vec<&'static str> {
    registry.ordered().map(Module::id).collect()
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
    assert_eq!(
        registry.levels(),
        [vec!["a", "free"], vec!["b"], vec!["c", "late"]]
    );
}

#[test]
fn two_modules_under_one_name_are_refused() {
    // Replacing silently would leave a build running code nobody asked for.
    let error =
        made(&[("files", &[]), ("apt", &[]), ("files", &[])]).expect_err("the name is taken");
    assert!(
        matches!(error, Error::Duplicate("files")),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn coming_after_a_module_that_is_not_there_says_which_one() {
    // Either that module belongs in the build or the declaration is stale, and
    // the message has to leave both open.
    let error =
        made(&[("files", &["apt"])]).expect_err("apt is not registered, so there is no order");
    let Error::Unregistered(atomos_graph::Error::Unknown { from, missing, .. }) = &error else {
        panic!("expected Unregistered, got {}", atomos_error::said(&error));
    };
    assert_eq!((*from, *missing), ("files", "apt"));
    assert_eq!(
        atomos_error::said(&error),
        "a module declares that it comes after a module that is not registered. Either that module \
         belongs in the build or the declaration is stale: the edge \"files comes after apt\" names \
         apt, which is no node of the graph"
    );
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
    assert_eq!(
        cycles,
        &[
            Cycle {
                members: vec!["a", "b", "c"],
                path: vec!["a", "b", "c"],
            },
            Cycle {
                members: vec!["p", "q"],
                path: vec!["p", "q"],
            },
        ],
        "d, e and f are not part of it and must not be named"
    );
    assert_eq!(
        error.to_string(),
        "the modules' after lists go round: a comes after b comes after c comes after a; p comes \
         after q comes after p. No order satisfies all of them; one declaration in each is wrong"
    );
}

#[test]
fn a_cycle_made_without_its_path_is_said_by_its_members() {
    // A `Cycle`'s fields are public: one made by hand may have no path, and
    // saying it must not fail.
    let error = Error::Cycles(vec![
        Cycle {
            members: vec!["a", "b"],
            path: Vec::new(),
        },
        Cycle {
            members: vec!["p", "q"],
            path: vec!["p", "q"],
        },
    ]);
    assert_eq!(
        error.to_string(),
        "the modules' after lists go round: a cycle among a, b; p comes after q comes after p. No \
         order satisfies all of them; one declaration in each is wrong"
    );
}

#[test]
fn an_empty_registry_has_an_empty_order() {
    let registry = registry(&[]);
    assert!(registry.is_empty());
    assert_eq!(registry.len(), 0);
    assert_eq!(order(&registry), Vec::<&str>::new());
    assert_eq!(registry.levels(), Vec::<Vec<&str>>::new());
}

#[test]
fn a_module_can_be_looked_up_by_name() {
    let registry = registry(&[("files", &[]), ("apt", &[])]);
    assert_eq!(registry.get("files").map(Module::id), Some("files"));
    assert_eq!(registry.get("apt").map(Module::id), Some("apt"));
    assert!(registry.get("nothing").is_none());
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
/// ordered, the derivation asked once by each module's name, its answer
/// held beside that module in the registry's order.
#[test]
fn each_module_is_paired_with_what_the_derivation_says_of_its_name() {
    let asked = std::cell::RefCell::new(Vec::new());
    let registry = Registry::new(
        vec![
            Box::new(Fixture {
                id: "files",
                after: &["apt"],
            }),
            Box::new(Fixture {
                id: "apt",
                after: &[],
            }),
        ],
        |id| {
            asked.borrow_mut().push(id);
            Derived::new(id.len() as u64, id == "apt")
        },
    )
    .expect("registers");
    let derived: Vec<(&str, Derived)> = registry
        .derived()
        .map(|(module, derived)| (module.id(), derived))
        .collect();
    assert_eq!(
        derived,
        [
            ("apt", Derived::new(3, true)),
            ("files", Derived::new(5, false))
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
    fn id(&self) -> &'static str {
        "everything"
    }
    fn programs(&self) -> &'static [atomos_modulekit::module::Runs] {
        NAMED
    }
    fn runs(&self, _: &Config, _: &atomos_programs::Program) -> bool {
        true
    }
    fn steps(
        &self,
        _: &Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<Step>, ModuleError> {
        Ok(Vec::new())
    }
    fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), ModuleError> {
        Ok(())
    }
}

/// A module that names [`NAMED`] and says nothing of when it runs them:
/// it runs none, as a module's condition is by default.
struct Naming;

impl Module for Naming {
    fn id(&self) -> &'static str {
        "nothing"
    }
    fn programs(&self) -> &'static [atomos_modulekit::module::Runs] {
        NAMED
    }
    fn steps(
        &self,
        _: &Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<Step>, ModuleError> {
        Ok(Vec::new())
    }
    fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), ModuleError> {
        Ok(())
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
                id: "none",
                after: &[],
            }),
        ],
        |_| Derived::new(1, false),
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

/// A module that keeps the component `store`, declared at one line for
/// every module of it.
struct Keeper {
    id: &'static str,
}

impl Module for Keeper {
    fn id(&self) -> &'static str {
        self.id
    }
    fn migrations(&self) -> Migrations {
        Migrations::new().component(Component::new(Name::new("store"), Compatibility::OWN))
    }
    fn steps(
        &self,
        _: &Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<Step>, ModuleError> {
        Ok(Vec::new())
    }
    fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), ModuleError> {
        Ok(())
    }
}

/// Verifies: REQ-MIGRATIONS-9. Technique: partition. Oracle: specification.
#[test]
fn modules_whose_migrations_do_not_hold_together_make_no_registry() {
    // The registry is refused whole, as for a cycle of after lists: a
    // component two modules declare (atomos-migrations section 2.3, one
    // owner of a component's state).
    let one = Registry::new(vec![Box::new(Keeper { id: "alpha" })], |_| {
        Derived::new(1, false)
    });
    assert_eq!(one.map(|registry| registry.len()).ok(), Some(1));
    let error = Registry::new(
        vec![
            Box::new(Keeper { id: "alpha" }),
            Box::new(Keeper { id: "beta" }),
        ],
        |_| Derived::new(1, false),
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
