// SPDX-License-Identifier: Apache-2.0

//! The atomos Shell on every image (D-20261223-0301, roadmap M24.47): the
//! `aosh` module names the program on every machine, whatever its
//! configuration, and does nothing else -- the build lays the program and
//! its trees where the table of programs places them, the account module
//! decides who logs in with it, and the libraries it links wait for
//! 03-aoshu4b. Each claim here is asked of the module as a build asks it,
//! and beside it its breaker: the same question asked where the answer is
//! the other, so that the question is shown to tell the two apart.

mod common;

use atomos_config::schema::Config;
use atomos_engine::plan;
use atomos_modulekit::module::{Module, ModuleId, Runs};
use atomos_modulekit::registry::{Derived, Registry};
use atomos_modules::aosh::{Aosh, ID};
use atomos_programs::AOSH;

/// The mode the machine's programs hold the Shell with, `config`'s, where
/// a module of `registry` runs it ([`Registry::runs`], what the engine
/// lays): none where none does.
fn shell_held(registry: &Registry, config: &Config) -> Option<u32> {
    registry
        .runs(config)
        .iter()
        .find(|runs| *runs.program == AOSH)
        .map(|runs| runs.mode)
}

/// A module of the breaker's own, which names no program.
struct Bare;

impl Module for Bare {
    fn id(&self) -> ModuleId {
        ModuleId::new("bare")
    }
}

/// Verifies: M24.47. Technique: partition. Oracle: specification.
/// every image carries the atomos Shell whatever its
/// configuration (D-20261223-0301), which every account may run: on every
/// machine, the programs a build lays hold the Shell, `0o755`, named by the
/// `aosh` module and by no other. The inputs: every configuration there is
/// to derive from -- the pairwise variants, the command line's machines,
/// every example's and fixture's -- against a registry whose modules name
/// no Shell, the breaker. What decides: the registry's programs of a
/// configuration (`Registry::runs`), which the engine lays and the command
/// line reads before anything is built.
#[test]
fn every_machine_s_programs_hold_the_shell_by_its_module() {
    let registry = atomos_modules::registry().expect("it registers");
    let configurations = common::projects::every_configuration();
    assert_ne!(configurations.len(), 0, "no configuration");
    for (from, config) in &configurations {
        assert_eq!(shell_held(&registry, config), Some(0o755), "{from}");
    }
    let naming: Vec<&str> = registry
        .ordered()
        .filter(|module| module.programs().iter().any(|runs| *runs.program == AOSH))
        .map(|module| module.id().word())
        .collect();
    assert_eq!(naming, [ID.word()]);
    // The breaker: the same configurations, of modules none of which names
    // the Shell, carry it on no machine.
    let bare = Registry::new(vec![Box::new(Bare)], |_| Derived::new([0; 32], false))
        .expect("it registers");
    for (from, config) in &configurations {
        assert_eq!(shell_held(&bare, config), None, "{from}");
    }
}

/// Verifies: M24.47. Technique: partition. Oracle: specification.
/// the module names the Shell, the one program it runs, and
/// no account (D-20261230-0857-12: who logs in with the Shell, and the
/// list of login shells, are the account module's): it writes nothing in
/// a build, and needs no module on its machine. The inputs: the
/// examples' images built in process, each module's writes read by the
/// step that wrote them; the breaker, the users module's writes read the
/// same way in the kiosk's image, which makes the kiosk's account. What decides:
/// the table's row (`atomos_programs::AOSH`) and the build's own record of
/// what each step wrote.
#[test]
fn the_module_names_the_shell_and_no_account() {
    assert_eq!(
        Aosh.programs(),
        [Runs {
            program: &AOSH,
            mode: 0o755,
        }]
    );
    assert_eq!(Aosh.id(), ID);
    assert_eq!(ID.word(), AOSH.name);
    assert_eq!(Aosh.same_machine(), [] as [ModuleId; 0]);
    for example in ["office/gw01.atomos.yaml", "lobby/kiosk01.atomos.yaml"] {
        let built = common::built_example(example);
        assert_eq!(built.written_by(ID.word()), "", "{example}");
        assert!(!built.writers().contains(&ID.word()), "{example}");
        if example.starts_with("lobby/") {
            // The breaker: the same reading finds the kiosk's account
            // where the module that makes it wrote it.
            let accounts = built.written_by("users");
            assert!(accounts.contains("etc/passwd"), "{accounts}");
        }
    }
}

/// Verifies: M24.47. Technique: partition. Oracle: specification.
/// the module asks for no package and plans no step: the
/// libraries the Shell links are 03-aoshu4b's to provide (D-20261231-0550).
/// The inputs: the module's answers, the generated table's reading of its
/// source, and the plan of every example's machine; the breaker, the
/// `manuals` module, which installs its reader, read the same three ways.
/// What decides: the registry's derived table (whether a module's steps can
/// install, Q-082) and the planner's steps of each module.
#[test]
fn the_module_asks_for_no_package() {
    let registry = atomos_modules::registry().expect("it registers");
    assert!(Aosh.legacy().is_none());
    assert!(Aosh.upstream().is_none());
    assert_eq!(Aosh.package_units(), [] as [&str; 0]);
    let installs = |id: ModuleId| {
        registry
            .derived()
            .find_map(|(module, derived)| (module.id() == id).then_some(derived.installs))
            .unwrap_or_else(|| panic!("{id} is registered"))
    };
    assert!(!installs(ID));
    let manuals = atomos_modules::manuals::ID;
    // The breaker: a module that installs is read as one.
    assert!(installs(manuals));
    for example in common::example_machines() {
        let planned = common::plan_of(&example);
        assert_eq!(
            plan::steps_of(&planned, ID),
            Vec::<&plan::Planned>::new(),
            "{example}"
        );
        assert_ne!(
            plan::steps_of(&planned, manuals),
            Vec::<&plan::Planned>::new(),
            "{example}"
        );
    }
}
