// SPDX-License-Identifier: Apache-2.0

//! Holding modules, and putting them in an order.
//!
//! The registry knows nothing about what a module does, so the fixtures here
//! do nothing: what is being tested is the order, and the refusals.

use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::module::{Error as ModuleError, Module};
use atomos_modulekit::registry::{Error, Registry};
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
    fn cache_epoch(&self) -> u64 {
        1
    }
    fn installs_packages(&self) -> bool {
        false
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

fn registry(modules: &[(&'static str, &'static [&'static str])]) -> Registry {
    let mut registry = Registry::new();
    for (id, after) in modules {
        registry
            .add(Box::new(Fixture { id, after }))
            .expect("a fixture registers");
    }
    registry
}

fn order(registry: &Registry) -> Vec<&'static str> {
    let Ok(ordered) = registry.ordered() else {
        panic!("an order exists")
    };
    ordered.iter().map(|module| module.id()).collect()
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
    // Not the order they were added in, and not whatever a map iterates in:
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
fn an_order_two_steps_long_is_respected_throughout() {
    let registry = registry(&[("c", &["b"]), ("b", &["a"]), ("a", &[])]);
    assert_eq!(order(&registry), ["a", "b", "c"]);
}

#[test]
fn two_modules_under_one_name_are_refused() {
    // Replacing silently would leave a build running code nobody asked for.
    let mut registry = registry(&[("files", &[])]);
    let error = registry
        .add(Box::new(Fixture {
            id: "files",
            after: &[],
        }))
        .expect_err("the name is taken");
    assert!(
        matches!(error, Error::Duplicate("files")),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn coming_after_a_module_that_is_not_there_says_which_one() {
    // Either that module belongs in the build or the declaration is stale, and
    // the message has to leave both open.
    let registry = registry(&[("files", &["apt"])]);
    let Err(error) = registry.ordered() else {
        panic!("apt is not registered, so there is no order");
    };
    let Error::MissingPredecessor { module, missing } = &error else {
        panic!(
            "expected MissingPredecessor, got {}",
            atomos_journal::said(&error)
        );
    };
    assert_eq!((*module, *missing), ("files", "apt"));
    assert!(
        error.to_string().contains("stale"),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn an_order_that_cannot_exist_names_everything_caught_in_it() {
    // `e` comes after the cycle and waits because of it, and `f` after `e`;
    // neither is in it.
    let registry = registry(&[
        ("a", &["b"]),
        ("b", &["c"]),
        ("c", &["a"]),
        ("d", &[]),
        ("e", &["a"]),
        ("f", &["e"]),
    ]);
    let Err(error) = registry.ordered() else {
        panic!("a cycle has no order");
    };
    let Error::Cycle(stuck) = &error else {
        panic!("expected Cycle, got {}", atomos_journal::said(&error));
    };
    assert_eq!(
        stuck, "a, b, c",
        "d, e and f are not part of it and must not be named"
    );
}

#[test]
fn an_empty_registry_has_an_empty_order() {
    let registry = Registry::new();
    assert!(registry.is_empty());
    assert_eq!(registry.len(), 0);
    let Ok(order) = registry.ordered() else {
        panic!("nothing to order");
    };
    assert!(order.is_empty());
}

#[test]
fn a_module_can_be_looked_up_by_name() {
    let registry = registry(&[("files", &[])]);
    assert_eq!(registry.get("files").map(Module::id), Some("files"));
    assert!(registry.get("nothing").is_none());
}

#[test]
fn the_debug_rendering_says_which_modules_are_there() {
    // A module is code and has nothing to print; what a reader wants from a
    // registry in a log is the list.
    let registry = registry(&[("apt", &[]), ("files", &[])]);
    let rendered = format!("{registry:?}");
    assert!(rendered.contains("apt"), "{rendered}");
    assert!(rendered.contains("files"), "{rendered}");
}
