// SPDX-License-Identifier: Apache-2.0

//! Somewhere a module may run somebody else's program.
//!
//! What a sandbox *is* belongs to the engine -- namespaces, mounts, the ids
//! they map -- and a module has no business knowing any of it. What a
//! module needs is the sentence in §15.5: *give it the image, run this, and
//! make the image what the programs made of it.*
//!
//! So this is the interface and the engine has the implementation, for the same
//! reason this crate knows no concrete module (§5): a module written against a
//! trait can be tested against a sandbox that refuses, and the one that builds
//! namespaces is not something a unit test should need.
//!
//! **The package module and the build facility use this, and nothing
//! else**: §15.5 grants the one, §15.11 the other ([decision 0056]) -- a
//! recipe's fixed commands over a verified source, in an environment of its
//! own ([`crate::facility`]). A third module that wanted to run a program
//! would be a third exception, argued on its own. The two run in sandboxes
//! of two shapes: [`Sandbox::run`] in the package path's, which maps a range
//! of subordinate ids for dpkg and leaves with it (the Debian exit's stage
//! B5, roadmap M24.29), and [`Sandbox::build`] in the recipe's, which maps the person
//! building alone.
//!
//! [decision 0056]: ../../../docs/decisions/0056-the-build-sandbox-a-central-facility.md

use std::collections::BTreeMap;

use crate::download::Downloads;
use crate::facility::{Facility, Recipe};
use crate::packages::Packages;
use crate::rootfs::Rootfs;

/// What a sandbox could not do, in the words it said it in.
///
/// One variant, because a module's answer to all of them is the same: the step
/// failed, and this is what to tell the person.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Refusal(pub String);

/// A file the programs are about to install from, as they name it: where it
/// is, the name it is kept under, and how large it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    /// Its address.
    pub url: String,
    /// The name the programs look for it under where downloads are kept.
    pub file: String,
    /// Its size in bytes.
    pub size: u64,
}

/// A place to run a program against the image.
pub trait Sandbox: Sync {
    /// Run some programs in order, and make the image what they left behind.
    ///
    /// A list rather than one, because the work is usually a sequence — update
    /// the index, then install — and carrying the tree in and out once for
    /// each of them would cost more than the work does. The first one that
    /// fails is the answer; the rest do not run, and the image is as it was.
    ///
    /// What comes back is what the programs changed, as the filesystem they
    /// ran on recorded it (Q-117) — the kernel's account of their work, not
    /// the sandbox's opinion of it — and the image
    /// [undergoes](Rootfs::undergo) it.
    ///
    /// # Errors
    ///
    /// [`Refusal`], which says whether the sandbox could not be made, a
    /// program refused, or the tree could not be carried across.
    fn run(
        &self,
        image: &mut Rootfs,
        commands: &[Vec<String>],
        environment: &BTreeMap<String, String>,
    ) -> Result<(), Refusal>;

    /// Whether this sandbox could run anything at all, asked before a build
    /// that needs one starts.
    ///
    /// A sandbox that cannot be made is otherwise found at the first step that
    /// installs packages — after the archive was asked and its indexes read —
    /// and a build that is going to fail should say so before
    /// it does work it will throw away (§13: both paths). What it cannot tell
    /// without running something, it does not claim: ready is not a promise.
    ///
    /// # Errors
    ///
    /// [`Refusal`], saying what is missing and how to get it.
    fn ready(&self) -> Result<(), Refusal> {
        Ok(())
    }

    /// Where the packages its programs install are kept from one run to the
    /// next -- `pool/`, the files by their hash -- since the programs reach
    /// no network (§15.5). None for a sandbox that runs no such program.
    fn kept_packages(&self) -> Option<std::path::PathBuf> {
        None
    }

    /// Where its programs find the files they install from: a directory of
    /// this build's alone, which the build fills from the pool in
    /// [`Sandbox::kept_packages`] before they run. None for a sandbox that
    /// runs no such program.
    fn archives(&self) -> Option<std::path::PathBuf> {
        None
    }

    /// Run one program and answer what it wrote on its standard output: a
    /// question asked of the image, such as which files an install would
    /// fetch. What it changed of the image is kept, as for [`Sandbox::run`].
    ///
    /// A sandbox that cannot hear what a program says answers nothing --
    /// which, asked what an install would fetch, is nothing to fetch.
    ///
    /// # Errors
    ///
    /// As [`Sandbox::run`].
    fn ask(
        &self,
        _: &mut Rootfs,
        _: &[String],
        _: &BTreeMap<String, String>,
    ) -> Result<Vec<u8>, Refusal> {
        Ok(Vec::new())
    }

    /// Fetch for the programs, which reach no network, the files they are
    /// about to install from: each into the pool in
    /// [`Sandbox::kept_packages`], held to what the indexes the build
    /// verified say of it (§15.5), and handed to them in
    /// [`Sandbox::archives`].
    ///
    /// # Errors
    ///
    /// [`Refusal`], naming a file no verified index names, one that could not
    /// be fetched, or one that is not the file named.
    fn fetch(&self, _: &[Wanted]) -> Result<(), Refusal> {
        Ok(())
    }

    /// What other builds left beside this sandbox that it could not take
    /// away, each a warning of the catalogue (decision 0042) the build says
    /// with its own; none for a sandbox that keeps nothing on disk.
    fn left_behind(&self) -> Vec<atomos_config::warnings::Warning> {
        Vec::new()
    }

    /// Hand `with` the processes its runs in progress started, and its
    /// siblings' -- by their ids as this process sees them, none of which
    /// ends and is forgotten until `with` returns, so that an id it is handed
    /// is never another process's by then. What a step past its limit ends
    /// (decision 0051); none for a sandbox that starts none.
    fn running(&self, with: &mut dyn FnMut(&[u32])) {
        with(&[]);
    }

    /// Build a recipe ([`crate::facility::Facility::build`]): what the
    /// engine's sandbox does in a namespace of the builder's own id. A
    /// sandbox that builds nothing refuses, naming the first program.
    ///
    /// # Errors
    ///
    /// [`Refusal`], as [`crate::facility::Facility::build`] says.
    fn build(&self, recipe: &Recipe<'_>) -> Result<Rootfs, Refusal> {
        Err(Refusal(format!(
            "this sandbox builds no recipe, so {} cannot be run",
            first_program(recipe.commands)
        )))
    }

    /// The build facility a recipe is built with ([`crate::facility`]):
    /// none for a sandbox that a build gives nothing more than itself.
    fn facility(&self) -> Option<&dyn Facility> {
        None
    }

    /// The extractor ([`crate::packages`]): which packages, in which order,
    /// and the essential ones' files laid out. None for a sandbox a build
    /// gave no verified index, which has nothing to choose a package from.
    fn packages(&self) -> Option<&dyn Packages> {
        None
    }

    /// The downloads of the step being run ([`crate::download`]): none for
    /// a sandbox a build gives no step a download through.
    fn downloads(&self) -> Option<&dyn Downloads> {
        None
    }

    /// The moment the build stamps for now, in seconds since 1970: the
    /// date of the archive's state it installs from (Q-277), which its
    /// programs are handed as `SOURCE_DATE_EPOCH` -- the image's date, for
    /// a module that writes it into the image. None for a sandbox a build
    /// gave no state.
    fn moment(&self) -> Option<u64> {
        None
    }
}

/// The first program of `commands`, as a refusal names it: `a program` for
/// none.
fn first_program(commands: &[Vec<String>]) -> &str {
    commands
        .first()
        .and_then(|command| command.first())
        .map_or("a program", String::as_str)
}

/// The sandbox a build has when it has none.
///
/// Every module that does not run programs is unaffected, and the one that
/// does gets a sentence saying so rather than a step that quietly did nothing
/// (§6a).
#[derive(Debug, Default)]
pub struct Refusing;

impl Sandbox for Refusing {
    fn run(
        &self,
        _: &mut Rootfs,
        commands: &[Vec<String>],
        _: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        Err(Refusal(format!(
            "this build has no sandbox, so {} cannot be run. A build that installs packages \
             needs one; one that does not, does not",
            first_program(commands)
        )))
    }

    fn ready(&self) -> Result<(), Refusal> {
        Err(Refusal(
            "this build has no sandbox, and a step installs packages: a build that installs \
             packages needs one"
                .to_owned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{Refusal, Refusing, Sandbox};
    use crate::rootfs::Rootfs;

    /// A sandbox that runs everything it is given, and says nothing more of
    /// itself than a sandbox has to.
    struct Willing;

    impl Sandbox for Willing {
        fn run(
            &self,
            _: &mut Rootfs,
            _: &[Vec<String>],
            _: &BTreeMap<String, String>,
        ) -> Result<(), Refusal> {
            Ok(())
        }
    }

    #[test]
    fn a_sandbox_that_says_nothing_more_is_ready_and_fetches_nothing() {
        assert!(Willing.ready().is_ok());
        assert!(Willing.fetch(&[]).is_ok());
        assert_eq!(Willing.archives(), None);
        assert!(Willing.facility().is_none(), "nothing more than a sandbox");
        assert!(Willing.packages().is_none(), "no index to choose from");
        assert!(Willing.downloads().is_none(), "no download to give");
        assert_eq!(Willing.moment(), None, "no state of the archive to date");
        let mut started = None;
        Willing.running(&mut |ids| started = Some(ids.to_vec()));
        assert_eq!(started, Some(Vec::new()));
        // The one a build has when it has none refuses even to be ready.
        assert!(Refusing.ready().is_err());
    }

    /// A sandbox that is not the engine's builds no recipe, and says which
    /// program it did not run (requirement M24.6; technique: example per
    /// equivalence class, a program and none; oracle: the trait's contract,
    /// a refusal naming the program).
    #[test]
    fn a_sandbox_that_builds_no_recipe_refuses_naming_its_first_program() {
        let (root, variables, declared) = (Rootfs::new(), BTreeMap::new(), BTreeMap::new());
        let refused = |commands: &[Vec<String>]| {
            let recipe = crate::facility::Recipe {
                root: &root,
                sources: &[],
                commands,
                variables: &variables,
                declared: &declared,
            };
            let Err(Refusal(why)) = Willing.build(&recipe) else {
                panic!("a sandbox that builds nothing built {commands:?}");
            };
            why
        };
        let why = refused(&[vec!["make".to_owned()]]);
        assert_eq!(why, "this sandbox builds no recipe, so make cannot be run");
        let why = refused(&[]);
        assert!(why.ends_with("so a program cannot be run"), "{why}");
    }

    #[test]
    fn the_sandbox_a_build_has_when_it_has_none_names_what_it_was_asked_to_run() {
        let refused = |commands: &[Vec<String>]| {
            let Err(Refusal(why)) = Refusing.run(&mut Rootfs::new(), commands, &BTreeMap::new())
            else {
                panic!("a build with no sandbox ran {commands:?}");
            };
            why
        };
        let why = refused(&[vec!["/usr/bin/dpkg".to_owned(), "--audit".to_owned()]]);
        assert!(why.contains("so /usr/bin/dpkg cannot be run"), "{why}");
        let why = refused(&[]);
        assert!(why.contains("so a program cannot be run"), "{why}");
    }
}
