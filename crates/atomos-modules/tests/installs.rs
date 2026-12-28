// SPDX-License-Identifier: Apache-2.0

//! What a step says it installs is what it installs (Q-090).
//!
//! Every name a step declares is looked up in the archive's index before any
//! step runs, so that a typo is refused with every other one before half a
//! system is installed. A name a step installs without declaring it skips
//! that, and is the extractor's to refuse once the steps before it have run.
//! So every example, and configurations that reach what the examples do not,
//! are built against a sandbox whose extractor writes down what it is asked
//! to install: the names of each request, in order, are the names each step
//! that declares any said it would install.

mod common;

use std::sync::Mutex;

use atomos_modulekit::material::Generated;
use atomos_modulekit::packages::{Chosen, Packages, Root, Variant};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox};
use atomos_modulekit::sources::Sources;

/// A sandbox that runs nothing, whose extractor writes down what each
/// install asked for.
#[derive(Default)]
struct Installs(Mutex<Vec<Vec<String>>>);

impl Packages for Installs {
    fn root(&self, variant: Variant) -> Result<Root, Refusal> {
        common::sandboxes::Chooses.root(variant)
    }

    fn resolve(&self, held: &Rootfs, names: &[String]) -> Result<Vec<Vec<Chosen>>, Refusal> {
        self.0
            .lock()
            .expect("nothing else holds it")
            .push(names.to_vec());
        common::sandboxes::Chooses.resolve(held, names)
    }

    fn extract(&self, image: &mut Rootfs, packages: &[Chosen]) -> Result<Vec<String>, Refusal> {
        common::sandboxes::Chooses.extract(image, packages)
    }
}

impl Sandbox for Installs {
    fn packages(&self) -> Option<&dyn Packages> {
        Some(self)
    }

    fn run(&self, image: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
        common::installed_into(image, &common::sandboxes::handed(grant.commands()));
        Ok(())
    }

    fn facility(&self) -> Option<&dyn atomos_modulekit::facility::Facility> {
        Some(&common::sandboxes::StandIn)
    }

    fn downloads(&self) -> Option<&dyn atomos_modulekit::download::Downloads> {
        Some(&common::sandboxes::Months)
    }
}

/// The plan of the configuration `config`, named `name`, whose files are
/// beside `sources`, as a build derives it.
fn plan_of(
    name: &str,
    config: &atomos_config::schema::Config,
    sources: &Sources,
) -> atomos_engine::plan::Plan {
    let registry = atomos_modules::registry().expect("it registers");
    let mut auxiliary =
        atomos_engine::plan::gather(config, &registry, sources, &Generated::default())
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
    common::faces_pinned_in(&mut auxiliary);
    atomos_engine::plan::derive(config, &registry, &auxiliary)
        .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)))
}

/// What the steps of this configuration declare, step by step, and what they
/// asked the extractor for.
fn declared_and_asked(
    name: &str,
    config: &atomos_config::schema::Config,
    sources: &Sources,
) -> [Vec<Vec<String>>; 2] {
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan_of(name, config, sources);
    let sandbox = Installs::default();
    atomos_engine::run::run(
        &plan,
        &registry,
        &mut common::image(),
        sources,
        &sandbox,
        &atomos_engine::store::Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));

    // As the extractor is asked for them: sorted, each once.
    let declared = plan
        .steps
        .iter()
        .filter(|planned| !planned.step.installs.is_empty())
        .map(|planned| {
            let mut names = planned.step.installs.clone();
            names.sort_unstable();
            names.dedup();
            names
        })
        .collect();
    [
        declared,
        sandbox.0.into_inner().expect("nothing else holds it"),
    ]
}

#[test]
fn every_example_installs_exactly_what_its_steps_declare() {
    for example in &common::every_example_machine() {
        let (config, sources) = common::assembled_as_built(example);
        let [declared, asked] = declared_and_asked(example, &config, &sources);
        assert!(!asked.is_empty(), "{example} installs something");
        assert_eq!(declared, asked, "{example}");
    }
}

/// Every example machine of the repository, by its file.
const EXAMPLES: [&str; 9] = [
    "ci/runner.atomos.yaml",
    "laptop-desktop/kq7zvx.atomos.yaml",
    "lobby/kiosk01.atomos.yaml",
    "office/files.atomos.yaml",
    "office/gw01.atomos.yaml",
    "studio/desk.atomos.yaml",
    "studio/files.atomos.yaml",
    "studio/intranet.atomos.yaml",
    "studio/router.atomos.yaml",
];

/// Verifies: REQ-IMAGE-349. Technique: differential testing. Oracle: the
/// image's package set before the typed needs.
/// The packages every example's steps install, each example a line, held
/// to the golden copy `apt/package-sets` -- written from the tree before
/// the modules stated their work as typed needs (roadmap M15.65), and
/// written again where the base came to install otherwise, each line then
/// its row of `data/example-installs.tab` on the base -- so that a step
/// given its needs and what meets them
/// (`systemd::using_the_tpm`, the alarm service's) installs what it
/// installed: the old lists' intent, and any difference a reviewed diff.
#[test]
fn every_example_installs_the_package_set_it_installed_before_the_typed_needs() {
    use std::fmt::Write as _;

    let mut written = String::new();
    for example in EXAMPLES {
        let (config, sources) = common::assembled(example);
        let registry = atomos_modules::registry().expect("it registers");
        let auxiliary =
            atomos_engine::plan::gather(&config, &registry, &sources, &Generated::default())
                .unwrap_or_else(|error| panic!("{example}: {}", atomos_error::said(&error)));
        let plan = atomos_engine::plan::derive(&config, &registry, &auxiliary)
            .unwrap_or_else(|error| panic!("{example}: {}", atomos_error::said(&error)));
        let packages: std::collections::BTreeSet<&str> = plan
            .steps
            .iter()
            .flat_map(|planned| planned.step.installs.iter().map(String::as_str))
            .collect();
        let packages: Vec<&str> = packages.into_iter().collect();
        writeln!(written, "{example}: {}", packages.join(" ")).expect("written");
    }
    common::golden_text("apt/package-sets", &written);
}

#[test]
fn every_example_lays_its_root_before_anything_is_installed() {
    // Q-375: Debian's essential and required packages laid first, once, and
    // every step of every module that installs after it -- each of which
    // names the apt module in its `after`, which is what puts it there.
    for example in &common::every_example_machine() {
        let (config, sources) = common::assembled_as_built(example);
        let plan = plan_of(example, &config, &sources);
        let roots: Vec<usize> = plan
            .steps
            .iter()
            .enumerate()
            .filter(|(_, planned)| planned.step.summary == atomos_modules::apt::ROOT)
            .map(|(position, _)| position)
            .collect();
        assert_eq!(roots.len(), 1, "{example}: the root, once");
        let first = plan
            .steps
            .iter()
            .position(|planned| planned.installs)
            .expect("a step that installs");
        assert_eq!(roots[0], first, "{example}: before anything is installed");
        assert!(
            plan.steps[first].step.installs.is_empty(),
            "{example}: it names nothing to install"
        );
    }
}

#[test]
fn so_does_every_branch_the_examples_do_not_reach() {
    for (blocks, source) in [
        // A virtual machine's kernel, without the firmware of real hardware,
        // and the locale the C library carries, which installs nothing.
        ("", "target: vm\n"),
        // Every hardware category, and a machine that only joins a network.
        (
            "networks:\n  - name: office\n    internet: none\nsites:\n  - name: here\n    \
             timezone: Europe/Paris\n    country: FR\n",
            "locale: fr_FR.UTF-8\n\
             hardware: [amd_graphics, intel_graphics, audio, wifi, bluetooth]\n\
             networks:\n  - network: office\n",
        ),
    ] {
        let config = common::on(blocks, source);
        let [declared, asked] = declared_and_asked(
            common::projects::FILE,
            &config,
            &Sources::new("/nonexistent"),
        );
        assert_eq!(declared, asked, "{source}");
    }
}

/// The list of what each machine of atomos's examples installs, by name:
/// the selection the program behaviour catalogue measures (roadmap M3.165,
/// `crates/atomos-config/data/program-behaviour.py`).
const EXAMPLE_INSTALLS: &str = "data/example-installs.tab";

/// What the list says of itself, before its lines.
const EXAMPLE_INSTALLS_HEADER: &str = "\
# @generated by the test the_list_of_what_each_example_machine_installs_is_its_plan_s
# of tests/installs.rs, which ATOMOS_BLESS=1 makes write it: the Debian
# packages each machine of atomos's examples installs, by name, as the steps
# of its plan declare them (Q-090) -- what the program behaviour catalogue
# measures (roadmap M3.165). Not edited by hand. A machine a line:
# <project>/<machine file>, a tab, and its names, sorted, a space apart.
";

// Requirement (roadmap M3.165, re-scoped by modulearchitecture §6 and the
// brief conflictrescope, 2026-12-24): the catalogue measures the packages
// atomos's example images install, not a selection of Debian's archive --
// so the list it is generated from is each example machine's plan, every
// name a step of it declares it installs (Q-090), and a change to what an
// example installs changes the list in the same commit.
// Technique: example, every machine of every example project.
// Oracle: the plans the engine derives, held to the list byte for byte.
#[test]
fn the_list_of_what_each_example_machine_installs_is_its_plan_s() {
    use std::fmt::Write as _;
    let mut written = EXAMPLE_INSTALLS_HEADER.to_owned();
    let machines = common::every_example_machine();
    assert!(
        machines
            .iter()
            .any(|machine| machine == "office/gw01.atomos.yaml"),
        "{machines:?}"
    );
    for machine in &machines {
        let (config, sources) = common::assembled_as_built(machine);
        let plan = plan_of(machine, &config, &sources);
        let names: std::collections::BTreeSet<&str> = plan
            .steps
            .iter()
            .flat_map(|planned| planned.step.installs.iter().map(String::as_str))
            .collect();
        assert!(!names.is_empty(), "{machine} installs something");
        let names: Vec<&str> = names.into_iter().collect();
        writeln!(written, "{machine}\t{}", names.join(" ")).expect("a string takes it");
    }
    // A change that is meant is blessed (`cargo xtask bless atomos-modules
    // installs`), its diff read, and the program behaviour catalogue
    // generated again from it (docs/build/program-behaviour.md).
    atomos_testkit::golden::held(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(EXAMPLE_INSTALLS),
        &written,
    );
}
