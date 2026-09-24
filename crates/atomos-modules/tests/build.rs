// SPDX-License-Identifier: Apache-2.0

//! A configuration, planned and run against a tree.
//!
//! The first end-to-end test of the build side: a YAML file becomes a plan,
//! the plan runs, and the tree afterwards is what the configuration asked for.
//! Level 2 — the file is there and says the right thing — with level 3 waiting
//! on a machine to run the live `hostname` against.

use std::fs;
use std::path::PathBuf;

use atomos_config::{Config, parse};
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_modulekit::Rootfs;

/// A tree of its own per test.
struct Workspace(PathBuf);

impl Workspace {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("atomos-build-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create workspace");
        Self(dir)
    }

    fn rootfs(&self) -> Rootfs {
        Rootfs::new(&self.0)
    }

    fn read(&self, path: &str) -> String {
        fs::read_to_string(self.0.join(path)).unwrap_or_else(|error| panic!("{path}: {error}"))
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn config(source: &str) -> Config {
    parse("gw.yaml", source).expect("the fixture must parse")
}

fn build(workspace: &Workspace, source: &str) -> atomos_engine::Report {
    let registry = atomos_modules::registry().expect("the standard library registers");
    let plan = plan::derive(&config(source), &registry, &Auxiliary::new()).expect("a plan");
    run::run(&plan, &registry, &workspace.rootfs()).expect("the build runs")
}

#[test]
fn a_configuration_becomes_a_tree() {
    let workspace = Workspace::new("hostname");
    let report = build(
        &workspace,
        "schema: 2\nname: gw\nsystem:\n  hostname: gw01\n",
    );

    assert_eq!(report.ran, ["call the machine gw01"]);
    assert!(
        workspace.read("etc/hostname").ends_with("gw01\n"),
        "the name has to be the last line, because that is what reads it"
    );
}

#[test]
fn the_hostname_defaults_to_the_build_name() {
    // And has to default to the same thing the derived expectation claims, or
    // the image is checked against something it was never asked to be.
    let workspace = Workspace::new("default");
    build(&workspace, "schema: 2\nname: gateway\n");
    assert!(workspace.read("etc/hostname").ends_with("gateway\n"));
}

#[test]
fn a_system_file_says_where_it_came_from() {
    // Somebody finding this file on a running machine has to be able to tell
    // that editing it is pointless, and what to edit instead.
    let workspace = Workspace::new("provenance");
    build(&workspace, "schema: 2\nname: gw\n");

    let written = workspace.read("etc/hostname");
    assert!(written.starts_with("# Written by atomos:"), "{written}");
    assert!(written.contains("system.hostname"), "{written}");
    assert!(
        written.contains("change the configuration instead"),
        "{written}"
    );
}

#[test]
fn a_system_file_has_the_one_mode_a_system_file_has() {
    // Not a default. Group-writable would mean somebody else can change it.
    use std::os::unix::fs::PermissionsExt as _;

    let workspace = Workspace::new("mode");
    build(&workspace, "schema: 2\nname: gw\n");
    let mode = fs::metadata(workspace.0.join("etc/hostname"))
        .expect("the file is there")
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(mode, 0o644);
}

#[test]
fn building_twice_gives_the_same_tree() {
    // Nothing accumulates: a second run over the same tree writes the same
    // bytes rather than appending to what is there.
    let workspace = Workspace::new("twice");
    build(&workspace, "schema: 2\nname: gw\n");
    let once = workspace.read("etc/hostname");
    build(&workspace, "schema: 2\nname: gw\n");
    assert_eq!(workspace.read("etc/hostname"), once);
}

#[test]
fn the_standard_library_has_an_order_that_can_be_satisfied() {
    // Every module comes after what it named, and a declaration naming
    // something absent would make every build fail at the plan. Checked as the
    // property rather than as a list, because a list has to be edited every
    // time a module is added and says nothing more.
    let registry = atomos_modules::registry().expect("registers");
    let modules = registry.ordered().unwrap_or_else(|error| panic!("{error}"));
    let order: Vec<&str> = modules.iter().map(|module| module.id()).collect();

    for module in &modules {
        for predecessor in module.after() {
            let (Some(theirs), Some(ours)) = (
                order.iter().position(|id| id == predecessor),
                order.iter().position(|id| *id == module.id()),
            ) else {
                panic!(
                    "{} comes after {predecessor}, which is not in the order",
                    module.id()
                );
            };
            assert!(
                theirs < ours,
                "{} comes after {predecessor} and was placed before it",
                module.id()
            );
        }
    }
    assert!(order.contains(&"system-file"), "{order:?}");
}

#[test]
fn the_base_module_contributes_nothing_on_its_own() {
    // Nothing in the configuration says "write this system file", and the
    // schema has no field for it (§11b). What it is registered for is the
    // interface other modules call.
    let registry = atomos_modules::registry().expect("registers");
    let plan = plan::derive(
        &config("schema: 2\nname: gw\n"),
        &registry,
        &Auxiliary::new(),
    )
    .expect("a plan");
    assert!(plan::steps_of(&plan, "system-file").is_empty());
    assert_eq!(plan.len(), 1, "one step, from hostname");
}

// --- what is refused ---------------------------------------------------

#[test]
fn the_base_module_says_so_if_a_step_ever_reaches_it() {
    // Nothing produces one. A step arriving here would mean the plan and the
    // module disagree about what the module does, and doing nothing quietly
    // would leave that undiscovered (§6a).
    use atomos_modulekit::{Module as _, Step};

    let workspace = Workspace::new("base-step");
    let module = atomos_modules::systemfile::SystemFileModule;
    let Err(error) = module.run(
        &Step::new("system-file", "write something"),
        &workspace.rootfs(),
    ) else {
        panic!("a step for a module with no steps should be refused");
    };
    assert!(error.to_string().contains("contributes none"), "{error}");
    assert!(error.to_string().contains("systemfile::install"), "{error}");
}

#[test]
fn a_step_without_what_it_needs_is_refused_rather_than_guessed_at() {
    use atomos_modulekit::{Module as _, Step};

    let workspace = Workspace::new("bad-step");
    let module = atomos_modules::hostname::Hostname;
    let Err(error) = module.run(
        &Step::new("hostname", "call the machine something"),
        &workspace.rootfs(),
    ) else {
        panic!("a step with no hostname in it should be refused");
    };
    assert!(
        error.to_string().contains("the planner does not produce"),
        "{error}"
    );
}

#[test]
fn a_module_that_fails_says_which_step_of_how_many() {
    // A build that says only "failed" leaves a person counting steps by hand.
    let workspace = Workspace::new("failing");
    let registry = atomos_modules::registry().expect("registers");
    let plan = plan::derive(
        &config("schema: 2\nname: gw\n"),
        &registry,
        &Auxiliary::new(),
    )
    .expect("a plan");

    // A tree that cannot be written into, so the one step fails for a reason
    // the module reports rather than one the test invents: a root underneath
    // an ordinary file, where making a directory is ENOTDIR.
    fs::write(workspace.0.join("not-a-directory"), b"x").expect("write the blocker");
    let blocked = Rootfs::new(workspace.0.join("not-a-directory/root"));
    let Err(error) = run::run(&plan, &registry, &blocked) else {
        panic!("writing into a file's child path cannot work");
    };
    let rendered = error.to_string();
    assert!(rendered.contains("step 1 of 1"), "{rendered}");
    assert!(rendered.contains("call the machine gw"), "{rendered}");
}

#[test]
fn a_plan_and_a_registry_that_do_not_match_say_so() {
    // Only possible if they came from different places, which is worth saying
    // rather than treating as impossible.
    use atomos_modulekit::Registry;

    let workspace = Workspace::new("mismatch");
    let plan = plan::derive(
        &config("schema: 2\nname: gw\n"),
        &atomos_modules::registry().expect("registers"),
        &Auxiliary::new(),
    )
    .expect("a plan");

    let Err(error) = run::run(&plan, &Registry::new(), &workspace.rootfs()) else {
        panic!("an empty registry cannot run a plan");
    };
    let rendered = error.to_string();
    assert!(rendered.contains("hostname"), "{rendered}");
    assert!(rendered.contains("do not match"), "{rendered}");
}

#[test]
fn every_module_carries_an_epoch_and_a_name_the_configuration_could_use() {
    // Not a specific number -- that is §13's business and the contract stage
    // checks it changes. What is checked here is that there is one at all, and
    // that the name is the kebab-case a YAML key would be.
    let registry = atomos_modules::registry().expect("registers");
    let modules = registry.ordered().unwrap_or_else(|error| panic!("{error}"));
    assert!(!modules.is_empty());

    for module in modules {
        let id = module.id();
        assert!(
            module.cache_epoch() > 0,
            "{id} has no cache epoch; zero reads as one that was never set"
        );
        assert!(
            id.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
            "{id} is not a name a YAML key could be"
        );
    }
}
