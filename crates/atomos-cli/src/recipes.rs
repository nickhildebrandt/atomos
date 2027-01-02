// SPDX-License-Identifier: Apache-2.0

//! `atomos build --recipes-only`: a configuration's recipes -- what its
//! steps build from source in the build facility (decision 0056): OpenZFS
//! for the image's kernel, the XDP ingress program -- in the cache, and
//! nothing else made. For a build machine whose cache is to hold them before
//! the builds that need them start: a CI's, before its tests build their
//! images at once.
//!
//! The steps run the first through the last that builds from source, as a
//! build runs them, against material made for the run and a Secure Boot db
//! key made for it, both dropped at its end: a recipe's key is the hash of
//! its own inputs alone -- its module's, the kernel's and the packages of
//! its environment (docs/build/cache.md) -- so a result kept here is the
//! one every build of the same inputs finds, whatever it signs with. No
//! image, no record and no key is written. Two runs that ask for one recipe
//! at once build it once: the second waits for the first's result
//! ([`atomos_engine::store::Cache::recipe_making`]). A machine of a project
//! is planned on the project's lock list as its build takes it -- the state
//! of Debian's archive the list names, and the packages it pins -- read and
//! never written back: the packages of a recipe's environment are those the
//! project's build resolves, so that the recipes laid are the ones its build
//! asks for, not the archive's as it is now (row 4d541fe593 of the open
//! reds).

use std::path::{Path, PathBuf};

use atomos_engine::build::Prebuilt;
use atomos_error::{Context as _, Error};
use atomos_modulekit::facility::Made;
use atomos_modulekit::registry::Registry;
use atomos_modulekit::sandbox::Sandbox;
use atomos_output::{Output, Route, Summary};

use crate::reading::{self, Place, Reading};

/// That a run builds nothing an image is made of, which nothing but this
/// module can say: what binds a public half made for the run
/// ([`reading::Absent::MadeForTheRun`]) takes it, so that no build of an
/// image can bind one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NothingShipped(());

impl NothingShipped {
    /// For a test of what binds one.
    #[cfg(test)]
    pub(crate) const fn for_a_test() -> Self {
        Self(())
    }
}

/// The recipes of the machine `place` names in the cache at `cache` --
/// fresh, every one built again, where `fresh` -- each said as it was found
/// or built.
///
/// # Errors
///
/// Where the configuration does not read, the cache cannot be opened, or a
/// step or recipe fails: with what failed.
pub(crate) fn built(
    place: &Place,
    (cache, fresh): (Option<&PathBuf>, bool),
    output: &Output,
) -> Result<(), Error> {
    let registry = atomos_modules::registry().context("building the module registry")?;
    let route = output.route(format!("Recipes of {}", place.file().display()));
    // What the steps sign is signed by the signer beside the command, by a
    // key of the run's own it makes and holds (roadmap M15.155): no key is
    // made or held in this process.
    let signing = route.step(
        "Start the signer of the run",
        crate::signer::beside_a_test_run,
    )?;
    let (display, prebuilt) = made(
        place,
        (cache, fresh),
        (&registry, &opened, &signing),
        &route,
    )?;
    output.summary(&said(&display, &prebuilt));
    Ok(())
}

/// What opens the build sandbox in a cache, by its root: the same for a
/// fresh build, whose packages are held to their pins as every build's are
/// (Q-307).
type Opening<'a> = &'a dyn Fn(&Path) -> Result<Box<dyn Sandbox>, Error>;

/// The build sandbox in the cache at `root`, as a build opens it.
fn opened(root: &Path) -> Result<Box<dyn Sandbox>, Error> {
    Ok(Box::new(crate::build::sandbox_for(root)?))
}

/// [`built`], by the modules of `registry` in the sandbox `opening` opens,
/// what they sign signed through `signing`, its steps said on `route`: the
/// configuration as it is said, and what was found of its recipes.
fn made(
    place: &Place,
    (cache, fresh): (Option<&PathBuf>, bool),
    (registry, opening, signing): (&Registry, Opening<'_>, &atomos_engine::signing::Signing),
    route: &Route,
) -> Result<(String, Prebuilt), Error> {
    // The project's lock list, as its build takes it by default; nothing
    // here writes it back, as no image is made.
    let taking = crate::lock::taken(place, crate::lock::Taken::Kept, false)?;
    let reading = Reading::on(route);
    let (display, mut read) = reading::checked(place, route, &reading)?;
    // Bound as a build binds it, from beside the project; a public half the
    // project has not made yet bound as one made for the run, which no
    // recipe reads and nothing ships.
    let given = place.shared_keys();
    let absent = reading::Absent::MadeForTheRun(NothingShipped(()));
    // A recipe's build ships nothing: what is said of the root is the
    // machine's validation's and build's.
    reading::trusting(&mut read.config, &[&given])?;
    crate::authorities::for_the_run(&mut read.config, NothingShipped(()))?;
    reading::linking(&display, &mut read.config, &[&given], absent)?;
    reading::backing_up(&display, &mut read.config, &[&given], absent)?;
    crate::ssh_hosts::bound(&mut read.config, &[&given], &place.keys())?;
    let config = &read.config;
    let sources = crate::program::sources_beside(place.file());
    let root = crate::program::cache_root(cache)?;
    let (store, sandbox) = route.step(format!("Open build cache in {}", root.display()), || {
        let store = atomos_engine::store::Cache::at(&root).context("opening the cache")?;
        let store = if fresh { store.fresh() } else { store };
        Ok::<_, atomos_error::Error>((store, opening(&root)?))
    })?;
    let fetcher = crate::fetching::shared()?;
    let prepared = route.step("Derive build plan", || {
        let wanted = atomos_engine::material::Material::wanted(config);
        let material = atomos_engine::material::Material::produced(
            &wanted,
            &atomos_engine::material::Given::new(),
            signing,
        )
        .context("making the material the plan is keyed with")?;
        // A command of its own for this machine: no proof made before.
        let proofs = atomos_modulekit::proofs::Kept::new();
        atomos_engine::build::prepare(
            &atomos_modulekit::module::Asking::new(config, &proofs),
            registry,
            &sources,
            material,
            None,
            fetcher,
        )
        .with_context(|| format!("{display}: working out what to build"))
    })?;
    let prepared = prepared.reaching(crate::fetching::reaching()?);
    // Each step through the last that builds from source a step on the
    // route as a build says it -- taken from the cache, the time its result
    // took to be laid into the tree, or run -- and so in the command's
    // timeline (`ATOMOS_TIMINGS`).
    let Some(prepared) = prepared.up_to_its_recipes(registry) else {
        return Ok((display, Prebuilt::default()));
    };
    let leg = crate::build::Leg::from(
        route,
        crate::build::staged(route, &prepared.stages(config).through_the_steps()),
    );
    let prebuilt = atomos_engine::build::recipes(
        (config, registry, &sources),
        (sandbox.as_ref(), signing),
        &store,
        prepared.locked(crate::lock::locking(
            taking.as_ref(),
            &config.name.value.to_string(),
        )),
        &leg,
    )
    .with_context(|| format!("{display}: building its recipes"));
    if prebuilt.is_err() {
        leg.failed();
    }
    Ok((display, prebuilt?))
}

/// What `prebuilt` found of the recipes of the configuration `display`
/// names, in plain words, a row each: a recipe, in the cache or built, and a
/// step whose whole result was in the cache.
fn said(display: &str, prebuilt: &Prebuilt) -> Summary {
    let mut summary = Summary::new("Recipes");
    summary.row(["File", display]);
    if prebuilt.steps == 0 {
        summary.row(["Recipes", "none: no step of its plan builds from source"]);
        return summary;
    }
    summary.row(["Steps run", &prebuilt.steps.to_string()]);
    if !prebuilt.asked.is_empty() {
        let mut table = summary.table(["Recipe", "Where it came from", "Key"]);
        for asked in &prebuilt.asked {
            let key = atomos_hexadecimal::encode(asked.digest);
            let made = match asked.found.made() {
                Made::Kept => "in the cache",
                Made::Built => "built, and kept in the cache",
            };
            table.row([asked.what.as_str(), made, key.get(..12).unwrap_or(&key)]);
        }
    }
    if !prebuilt.kept.is_empty() {
        summary.section("Steps kept whole");
        for (module, step) in &prebuilt.kept {
            summary.row([
                format!("{module}: {step}"),
                "in the cache, its step's whole result with its recipes".to_owned(),
            ]);
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use atomos_engine::build::Prebuilt;
    use atomos_engine::facility::{Asked, Found};
    use atomos_engine::store::Unserved;
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::{Error as ModuleError, Legacy, Module, ModuleId};
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_modulekit::sandbox::Refusal;
    use atomos_modulekit::step::Step;

    use super::{made, said};
    use crate::reading::Place;

    /// A step that writes into the image, and builds nothing from source.
    struct Marking;

    impl Module for Marking {
        fn id(&self) -> ModuleId {
            ModuleId::new("marking")
        }

        fn legacy(&self) -> Option<&dyn Legacy> {
            Some(self)
        }
    }

    impl Legacy for Marking {
        fn steps(
            &self,
            _: &atomos_config::schema::Config,
            _: &atomos_modulekit::material::Generated,
        ) -> Result<Vec<Step>, ModuleError> {
            Ok(vec![
                Step::new(
                    ModuleId::new("marking"),
                    "Mark the image",
                    atomos_modulekit::limit::Limit::minutes(1),
                )
                .reads_nothing()
                .writes(atomos_modulekit::effects::Place::path("/etc/marked")),
            ])
        }

        fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), ModuleError> {
            (build.image.write("/etc/marked", b"yes", 0o644))
                .map_err(|source| ModuleError::tree(ModuleId::new("marking"), "marking", source))
        }
    }

    /// A step that builds one recipe from source in the facility -- or
    /// fails to.
    struct Compiling {
        fails: bool,
    }

    impl Compiling {
        /// Its recipe's key: one of its own for the build that fails.
        const fn key(&self) -> u8 {
            if self.fails { 8 } else { 9 }
        }
    }

    impl Module for Compiling {
        fn id(&self) -> ModuleId {
            ModuleId::new("recipe")
        }
        fn signs_kernel_modules(&self) -> bool {
            true
        }

        fn legacy(&self) -> Option<&dyn Legacy> {
            Some(self)
        }
    }

    impl Legacy for Compiling {
        fn steps(
            &self,
            _: &atomos_config::schema::Config,
            _: &atomos_modulekit::material::Generated,
        ) -> Result<Vec<Step>, ModuleError> {
            Ok(vec![
                Step::new(
                    ModuleId::new("recipe"),
                    "Build from source",
                    atomos_modulekit::limit::Limit::minutes(1),
                )
                .reads_nothing()
                .writes(atomos_modulekit::effects::Place::path("/usr/lib/built"))
                .bounded(atomos_modulekit::room::Room::mebibytes(64, 4096))
                .with("fails", if self.fails { "yes" } else { "no" }),
            ])
        }

        fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), ModuleError> {
            let refused = |doing: &str, why: &str| {
                ModuleError::sandboxed(ModuleId::new("recipe"), doing, Refusal(why.to_owned()))
            };
            let facility = (build.sandbox.facility()).ok_or_else(|| refused("building", "none"))?;
            let (result, _) =
                facility.recipe(("the test's recipe", &[self.key(); 32]), &mut || {
                    if self.fails {
                        return Err(refused("compiling", "make: *** [all] Error 2"));
                    }
                    let mut result = Rootfs::new();
                    result
                        .write("/usr/lib/built", b"built", 0o644)
                        .expect("written");
                    Ok(result)
                })?;
            let laid = result.read("/usr/lib/built").unwrap_or_default().to_vec();
            (build.image.write("/usr/lib/built", &laid, 0o644))
                .map_err(|source| ModuleError::tree(ModuleId::new("recipe"), "laying", source))
        }
    }

    /// The steps of a recipe's build: a mark, then the recipe, which fails
    /// where `fails`.
    fn compiling(fails: bool) -> Vec<Box<dyn Module>> {
        vec![Box::new(Marking), Box::new(Compiling { fails })]
    }

    /// A module that cannot make its steps.
    struct Unplanned;

    impl Module for Unplanned {
        fn id(&self) -> ModuleId {
            ModuleId::new("unplanned")
        }

        fn legacy(&self) -> Option<&dyn Legacy> {
            Some(self)
        }
    }

    impl Legacy for Unplanned {
        fn steps(
            &self,
            _: &atomos_config::schema::Config,
            _: &atomos_modulekit::material::Generated,
        ) -> Result<Vec<Step>, ModuleError> {
            Err(ModuleError::sandboxed(
                ModuleId::new("unplanned"),
                "planning",
                Refusal("no plan".to_owned()),
            ))
        }

        fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), ModuleError> {
            panic!("a module without steps ran")
        }
    }

    /// A project of one machine, `gw`, in a directory of the test's own:
    /// its file, every choice written as recommended.
    fn project() -> (tempfile::TempDir, std::path::PathBuf) {
        let directory = tempfile::Builder::new()
            .prefix("atomos-recipes-")
            .tempdir()
            .expect("a directory of the test's own");
        let file = directory.path().join("gw.atomos.yaml");
        std::fs::write(&file, "target: vm\n").expect("a configuration");
        atomos_config::recommended::write(&file).expect("its choices written");
        (directory, file)
    }

    #[test]
    fn a_configuration_s_recipe_is_built_then_found_built_again_fresh_and_a_failed_one_said() {
        // Technique: state transitions of the cache -- empty, holding the
        // recipe, told to be fresh -- and a recipe whose build fails, through
        // the whole of `--recipes-only` but the modules and the sandbox.
        // Oracle: the manual's "What a build delivers", "Its recipes alone",
        // and `said`'s rows; the command's timeline as a build's says its
        // steps.
        let (directory, file) = project();
        let cache = directory.path().join("cache");
        let timeline = directory.path().join("timeline.json");
        let place = Place::File(file);
        let ran = |modules: Vec<Box<dyn Module>>, fresh| {
            let registry = atomos_modulekit::registry::Registry::new(modules, |_| {
                atomos_modulekit::registry::Derived::new([1; 32], false)
            })
            .expect("registers");
            let opening = |_: &std::path::Path| -> Result<
                Box<dyn atomos_modulekit::sandbox::Sandbox>,
                atomos_error::Error,
            > { Ok(Box::new(atomos_modulekit::sandbox::Refusing)) };
            let output = atomos_output::Output::new(false);
            output.timed_into(&timeline).expect("a timeline");
            let route = output.route("Recipes of gw");
            let keys = atomos_build_signer::Keys::of_a_test_run().expect("a test run's keys");
            let signing =
                atomos_engine::signing::Signing::new(keys.on_a_thread().expect("a signer"));
            made(
                &place,
                (Some(&cache), fresh),
                (&registry, &opening, &signing),
                &route,
            )
            .map(|(display, prebuilt)| (said(&display, &prebuilt), display))
            .map_err(|error| atomos_error::said(error.as_ref()))
        };
        let rows = |(said, display): (atomos_output::Summary, String), made: &str| {
            let mut summary = atomos_output::Summary::new("Recipes");
            summary
                .row(["File", display.as_str()])
                .row(["Steps run", "2"]);
            summary.table(["Recipe", "Where it came from", "Key"]).row([
                "the test's recipe",
                made,
                "090909090909",
            ]);
            assert_eq!(said, summary);
        };
        rows(
            ran(compiling(false), false).expect("built"),
            "built, and kept in the cache",
        );
        // Each step through the recipe's in the timeline, as a build's: by
        // its phase and module, and how it ended.
        let timed = std::fs::read_to_string(&timeline).expect("the timeline");
        for (step, module) in [
            ("Mark the image", "marking"),
            ("Build from source", "recipe"),
        ] {
            assert!(
                timed.lines().any(|event| {
                    event.contains(&format!("\"name\":\"{step}\""))
                        && event.contains("\"cat\":\"step\"")
                        && event.contains(&format!("\"module\":\"{module}\""))
                        && event.contains("\"outcome\":\"ran\"")
                }),
                "{step}:\n{timed}"
            );
        }
        // Every run's db key its own: the step runs again, and its recipe,
        // keyed by its inputs alone, is found.
        rows(ran(compiling(false), false).expect("found"), "in the cache");
        rows(
            ran(compiling(false), true).expect("built again"),
            "built, and kept in the cache",
        );
        let why = ran(compiling(true), false).expect_err("failed");
        assert!(
            why.contains(": building its recipes")
                && why.contains("compiling: make: *** [all] Error 2"),
            "{why}"
        );
        // A plan its modules cannot make: said, and nothing run.
        let why = ran(vec![Box::new(Unplanned)], false).expect_err("no plan");
        assert!(
            why.contains(": working out what to build") && why.contains("planning: no plan"),
            "{why}"
        );
    }

    /// Verifies: REQ-BUILD-710. Technique: error guessing -- a machine of a
    /// project whose lock list is no lock list. Oracle: decision 0082 -- a
    /// build of a project's machine takes its lock list, and one that does
    /// not read is refused, named, before anything runs; the recipes take
    /// it as the build does, and never write it. That a list that reads is
    /// what the recipes are planned on asks the archive, and is the QEMU
    /// test `reproduced`'s, served-only: red without it.
    #[test]
    fn a_project_s_lock_list_that_does_not_read_refuses_its_recipes_and_stays_as_it_was() {
        let directory = tempfile::Builder::new()
            .prefix("atomos-recipes-")
            .tempdir()
            .expect("a directory of the test's own");
        let project = directory.path().join("atomos.project.yaml");
        let file = directory.path().join("gw.atomos.yaml");
        std::fs::write(&project, atomos_config::recommended::project_of("")).expect("the project");
        std::fs::write(&file, "target: vm\n").expect("the machine");
        atomos_config::recommended::write(directory.path()).expect("its choices written");
        let lock = directory.path().join("atomos.project.lock");
        std::fs::write(&lock, "no lock list\n").expect("written");
        let place = Place::Machine {
            project: crate::reading::resolution(&project).expect("the project reads"),
            name: "gw".to_owned(),
            file,
            whole: false,
        };
        let registry = atomos_modulekit::registry::Registry::new(compiling(false), |_| {
            atomos_modulekit::registry::Derived::new([1; 32], false)
        })
        .expect("registers");
        let opening = |_: &std::path::Path| -> Result<
            Box<dyn atomos_modulekit::sandbox::Sandbox>,
            atomos_error::Error,
        > { Ok(Box::new(atomos_modulekit::sandbox::Refusing)) };
        let route = atomos_output::Output::new(false).route("Recipes of gw");
        let cache = directory.path().join("cache");
        let keys = atomos_build_signer::Keys::of_a_test_run().expect("a test run's keys");
        let signing = atomos_engine::signing::Signing::new(keys.on_a_thread().expect("a signer"));
        let why = made(
            &place,
            (Some(&cache), false),
            (&registry, &opening, &signing),
            &route,
        )
        .map(|_| ())
        .map_err(|error| atomos_error::said(error.as_ref()))
        .expect_err("no lock list");
        assert!(
            why.contains(&format!("reading the lock list {}", lock.display()))
                && why.contains("it is not as this atomos writes one"),
            "{why}"
        );
        assert!(!cache.exists(), "nothing run before it");
        // Read, never written back.
        assert_eq!(
            std::fs::read_to_string(&lock).expect("the list"),
            "no lock list\n"
        );
    }

    #[test]
    fn a_recipe_is_said_in_the_cache_or_built_with_its_key_and_a_kept_step_by_its_summary() {
        let asked = |what: &str, found| Asked {
            what: what.to_owned(),
            digest: [0xab; 32],
            found,
        };
        let prebuilt = Prebuilt {
            steps: 7,
            asked: vec![
                asked(
                    "OpenZFS 2.4.5 for 6.12.57+deb13-amd64",
                    Found::Built(Unserved::Absent),
                ),
                asked("the XDP ingress program", Found::Served),
            ],
            kept: vec![(ModuleId::new("zfs"), "Build OpenZFS".to_owned())],
        };
        let mut expected = atomos_output::Summary::new("Recipes");
        expected
            .row(["File", "gw.atomos.yaml"])
            .row(["Steps run", "7"]);
        expected
            .table(["Recipe", "Where it came from", "Key"])
            .row([
                "OpenZFS 2.4.5 for 6.12.57+deb13-amd64",
                "built, and kept in the cache",
                "abababababab",
            ])
            .row(["the XDP ingress program", "in the cache", "abababababab"]);
        expected.section("Steps kept whole").row([
            "zfs: Build OpenZFS",
            "in the cache, its step's whole result with its recipes",
        ]);
        assert_eq!(said("gw.atomos.yaml", &prebuilt), expected);
        let mut none = atomos_output::Summary::new("Recipes");
        none.row(["File", "kiosk.atomos.yaml"])
            .row(["Recipes", "none: no step of its plan builds from source"]);
        assert_eq!(said("kiosk.atomos.yaml", &Prebuilt::default()), none);
    }
}
