// SPDX-License-Identifier: Apache-2.0

//! A step is held to what it declares it reads and writes (Q-106).
//!
//! The order a build runs its steps in is worked out from those declarations,
//! so a step that goes outside its own ran where nothing checked it could. Each
//! way of going outside is refused with the module and the path; going inside
//! -- including making the directories on the way to a declared path, and
//! looking at what it has written -- is not.

use atomos_engine::store::Cache;
use atomos_engine::{plan, run};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::module::{Legacy, Module};
use atomos_modulekit::registry::Registry;
use atomos_modulekit::rootfs::{Entry, Rootfs};
use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox};
use atomos_modulekit::sources::Sources;
use atomos_modulekit::step::Step;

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
    /// Reads /etc/deep/declared before it writes it: what was there decides
    /// what it does.
    ReadsBeforeWriting,
    /// Changes /etc, which was there, on its way to /etc/deep/declared.
    ChangesADirectoryAbove,
    /// Runs a program.
    RunsAProgram,
    /// Takes the image into a custody of its own, which forgets what it
    /// wrote: the record the engine holds it to (roadmap M0.266).
    TakesTheRecord,
    /// Puts a tree of its own in the place of the one it was handed, with
    /// what it wrote copied into it.
    ReplacesTheTree,
    /// Reads a source of the configuration's it did not declare.
    ReadsAnUndeclaredSource,
}

struct Declares {
    does: Does,
    /// Whether the step says nothing at all about what it touches.
    silent: bool,
}

impl Module for Declares {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("declares")
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Declares {
    fn steps(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<Step>, atomos_modulekit::module::Error> {
        let step = Step::new(
            atomos_modulekit::module::ModuleId::new("declares"),
            "do what it says",
            atomos_modulekit::limit::Limit::minutes(1),
        );
        Ok(vec![if self.silent {
            step
        } else {
            step.reads(Place::path("/etc/hostname"))
                .writes(Place::path("/etc/deep/declared"))
        }])
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "the step that runs a program undeclared runs the dpkg step, as the package module does (§7a rule 17)"
    )]
    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), atomos_modulekit::module::Error> {
        let tree = |source| {
            atomos_modulekit::module::Error::tree(
                atomos_modulekit::module::ModuleId::new("declares"),
                "writing",
                source,
            )
        };
        if matches!(self.does, Does::ReadsBeforeWriting) {
            let _ = build.image.read("/etc/deep/declared");
        }
        let _ = build.image.read("/etc/hostname");
        build
            .image
            .write("/etc/deep/declared", b"x", 0o644)
            .map_err(tree)?;
        let _ = build.image.exists("/etc/deep/declared");
        match self.does {
            Does::AsDeclared | Does::ReadsBeforeWriting => {}
            Does::ChangesADirectoryAbove => build
                .image
                .put("/etc", Entry::directory(0o777))
                .map_err(tree)?,
            Does::WritesMore => build.image.write("/etc/other", b"x", 0o644).map_err(tree)?,
            Does::ReadsMore => {
                let _ = build.image.read("/etc/secret");
            }
            Does::ReadsEverything => {
                let _ = build.image.entries().len();
            }
            Does::RunsAProgram => {
                let _ = atomos_modulekit::packages::Installation::default()
                    .installed(build.sandbox, build.image);
            }
            Does::TakesTheRecord => {
                let _ = build.image.recorded();
            }
            Does::ReadsAnUndeclaredSource => {
                build.sources.read("motd").map_err(|source| {
                    atomos_modulekit::module::Error::source(self.id(), "reading motd", source)
                })?;
            }
            Does::ReplacesTheTree => {
                // A tree of the module's own making, through the writers a
                // module has, holding what the step was given and wrote: the
                // same files, in another custody than the build's.
                let mut own = Rootfs::new();
                own.write("/etc/hostname", b"gw\n", 0o644).map_err(tree)?;
                own.write("/etc/deep/declared", b"x", 0o644).map_err(tree)?;
                std::mem::swap(build.image, &mut own);
            }
        }
        Ok(())
    }
}

/// A sandbox that runs nothing and hands the tree back unchanged.
struct Empty;

impl Sandbox for Empty {
    fn run(&self, _: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
        Ok(())
    }
}

fn built(does: Does, silent: bool) -> Result<run::Report, run::Error> {
    let registry = Registry::new(vec![Box::new(Declares { does, silent })], |_| {
        atomos_modulekit::registry::Derived::new([1; 32], false)
    })
    .expect("registers");
    let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
    let plan = plan::derive(&config, &registry, &plan::Auxiliary::new()).expect("a plan");
    // What the step is given: /etc, and the file it reads in it.
    let mut image = Rootfs::new();
    image
        .write("/etc/hostname", b"gw\n", 0o644)
        .expect("written");
    run::run(
        &plan,
        &registry,
        &mut image,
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
    let report = built(Does::AsDeclared, false)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(report.ran.len(), 1);
}

#[test]
fn a_step_that_takes_the_record_it_is_held_to_or_replaces_its_tree_is_refused() {
    // The record of what a step did is the build's, taken once a step: a
    // module that made it its own, or swapped the tree it was handed for
    // one with no record, would have erased what it did from every check.
    for does in [Does::TakesTheRecord, Does::ReplacesTheTree] {
        let said = refused(does, false);
        assert_eq!(
            said,
            "the declares module took the image out of the build's custody: it took the \
             record of what was done through it, or put another tree in the place of the one \
             it was handed. A step is held to what it declared by that record (Q-106), and the \
             cache keeps its layer by it, so the build takes it, once a step, and no module does"
        );
    }
}

#[test]
fn a_step_that_reads_a_source_it_did_not_declare_is_refused() {
    // What a step reads reaches its key only as a Need it declares (§13):
    // the step is handed the sources as far as it declared them.
    let Err(error) = built(Does::ReadsAnUndeclaredSource, false) else {
        panic!("a step may read only the sources it declared");
    };
    assert_eq!(
        atomos_error::said(&error),
        "step 1 of 1, \"do what it says\": declares: reading motd: \"motd\" is no source this \
         step declared it reads: what a step reads goes into its key, so that a changed file \
         changes the step (§13), and a step reads only what it names as a Need"
    );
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
fn a_step_that_reads_what_it_then_writes_declares_the_read() {
    // Whether it does decides the order: a step whose result depends on what
    // was there runs after whoever put it there.
    let said = refused(Does::ReadsBeforeWriting, false);
    assert!(said.contains("read /etc/deep/declared"), "{said}");
}

#[test]
fn a_step_that_changes_a_directory_above_what_it_declares_is_refused() {
    // Making one on the way is not that: /etc/deep is made, and accepted.
    let said = refused(Does::ChangesADirectoryAbove, false);
    assert!(said.contains("wrote /etc,"), "{said}");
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
    built(Does::RunsAProgram, true)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

#[test]
fn a_step_that_runs_no_program_says_what_it_writes() {
    let said = refused(Does::AsDeclared, true);
    assert!(said.contains("does not say what it writes"), "{said}");
}
