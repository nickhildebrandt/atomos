// SPDX-License-Identifier: Apache-2.0

//! A step is held to what it declares it reads and writes (Q-106).
//!
//! The order a build runs its steps in is worked out from those declarations,
//! so a step that goes outside its own ran where nothing checked it could. Each
//! way of going outside is refused with the module and the path; going inside
//! -- including making the directories on the way to a declared path, and
//! looking at what it writes -- is not.

use std::collections::BTreeMap;

use atomos_engine::store::Cache;
use atomos_engine::{plan, run};
use atomos_modulekit::sandbox::Refusal;
use atomos_modulekit::{Build, Module, Place, Registry, Rootfs, Sandbox, Sources, Step};

/// What the test module does when its step runs.
#[derive(Clone, Copy)]
enum Does {
    /// Writes /etc/deep/declared, making /etc/deep on the way, and reads it
    /// back: all inside what it declares.
    AsDeclared,
    /// Writes /etc/other as well.
    WritesMore,
    /// Reads /etc/secret.
    ReadsMore,
    /// Walks the whole image.
    ReadsEverything,
    /// Runs a program.
    RunsAProgram,
}

struct Declares {
    does: Does,
    /// Whether the step says nothing at all about what it touches.
    silent: bool,
}

impl Module for Declares {
    fn id(&self) -> &'static str {
        "declares"
    }
    fn cache_epoch(&self) -> u64 {
        1
    }
    fn installs_packages(&self) -> bool {
        false
    }
    fn steps(
        &self,
        _: &atomos_config::Config,
        _: &atomos_modulekit::Generated,
    ) -> Result<Vec<Step>, atomos_modulekit::Error> {
        let step = Step::new("declares", "do what it says");
        Ok(vec![if self.silent {
            step
        } else {
            step.reads(Place::path("/etc/hostname"))
                .writes(Place::path("/etc/deep/declared"))
        }])
    }
    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), atomos_modulekit::Error> {
        let tree = |source| atomos_modulekit::Error::tree("declares", "writing", source);
        let _ = build.image.read("/etc/hostname");
        build
            .image
            .write("/etc/deep/declared", b"x", 0o644)
            .map_err(tree)?;
        let _ = build.image.exists("/etc/deep/declared");
        match self.does {
            Does::AsDeclared => {}
            Does::WritesMore => build.image.write("/etc/other", b"x", 0o644).map_err(tree)?,
            Does::ReadsMore => {
                let _ = build.image.read("/etc/secret");
            }
            Does::ReadsEverything => {
                let _ = build.image.entries().len();
            }
            Does::RunsAProgram => {
                let _ = build.sandbox.run(build.image, &[], &BTreeMap::new());
            }
        }
        Ok(())
    }
}

/// A sandbox that runs nothing and hands the tree back unchanged.
struct Empty;

impl Sandbox for Empty {
    fn run(
        &self,
        _: &Rootfs,
        _: &[Vec<String>],
        _: &BTreeMap<String, String>,
    ) -> Result<Rootfs, Refusal> {
        Ok(Rootfs::new())
    }
}

fn built(does: Does, silent: bool) -> Result<run::Report, run::Error> {
    let mut registry = Registry::new();
    registry
        .add(Box::new(Declares { does, silent }))
        .expect("registers");
    let config = atomos_config::parse("gw.yaml", "schema: 2\nname: gw\n").expect("it parses");
    let plan = plan::derive(&config, &registry, &plan::Auxiliary::new()).expect("a plan");
    run::run(
        &plan,
        &registry,
        &mut Rootfs::new(),
        &Sources::new("/nonexistent"),
        &Empty,
        &Cache::none(),
    )
}

fn refused(does: Does, silent: bool) -> String {
    match built(does, silent) {
        Ok(report) => panic!("accepted: {report:?}"),
        Err(error) => error.to_string(),
    }
}

#[test]
fn a_step_inside_what_it_declares_runs() {
    let report = built(Does::AsDeclared, false).unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(report.ran.len(), 1);
}

#[test]
fn a_step_that_writes_more_than_it_says_is_refused_with_the_path() {
    let said = refused(Does::WritesMore, false);
    assert!(
        said.contains("the declares module wrote /etc/other"),
        "{said}"
    );
    assert!(said.contains("Q-106"), "{said}");
}

#[test]
fn a_step_that_reads_more_than_it_says_is_refused_with_the_path() {
    let said = refused(Does::ReadsMore, false);
    assert!(said.contains("read /etc/secret"), "{said}");
}

#[test]
fn a_step_that_reads_the_whole_image_says_so() {
    let said = refused(Does::ReadsEverything, false);
    assert!(said.contains("read the whole image"), "{said}");
}

#[test]
fn a_step_that_runs_a_program_says_it_writes_anywhere() {
    let said = refused(Does::RunsAProgram, false);
    assert!(said.contains("ran a program in the sandbox"), "{said}");
    // And one that says nothing is taken to write anywhere, which is what a
    // program does.
    built(Does::RunsAProgram, true).unwrap_or_else(|error| panic!("{error}"));
}

#[test]
fn a_step_that_runs_no_program_says_what_it_writes() {
    let said = refused(Does::AsDeclared, true);
    assert!(said.contains("does not say what it writes"), "{said}");
}
