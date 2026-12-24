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
//! else**: §15.5 grants the one dpkg, §15.11 the other a recipe's fixed
//! commands over a verified source, in an environment of its own
//! ([`crate::facility`], [decision 0056]). A third module that wanted to
//! run a program would be a third exception, argued on its own. The two
//! run in sandboxes of two shapes: [`Sandbox::run`] and [`Sandbox::ask`] in
//! the package path's, which maps a range of subordinate ids for dpkg and
//! leaves with it (the Debian exit's stage B5, roadmap M24.29), and
//! [`Sandbox::build`] in the recipe's, which maps the person building alone
//! (roadmap M24.6).
//!
//! What a grant runs is held by construction, not by a list:
//! [`Sandbox::run`], [`Sandbox::ask`] and [`Sandbox::build`] take nothing of
//! what to run but a [`Grant`], which holds the commands and their
//! variables, which only this crate makes, and only at the two doors that
//! are the grants -- [`dpkg`](trait.Sandbox.html#method.dpkg), the image's
//! own `dpkg` with one of the closed set of [`Dpkg`]'s and no other program,
//! and the facility's [`run`](../facility/trait.Facility.html#method.run),
//! [`ask`](../facility/trait.Facility.html#method.ask) and
//! [`build`](../facility/trait.Facility.html#method.build), the commands
//! they are given in the tree they are given. A recipe is the tree a build
//! runs in, never what it runs ([`crate::facility::Recipe`]). No crate makes
//! a grant of commands of its own, and a sandbox that passes a grant on
//! passes on what it was made for. *Who* calls a door the type does not
//! hold yet: both are public, so any module could install any package
//! through `dpkg`, or run any commands on any tree, the image's too,
//! through the facility's door. Until the compiler closes the doors to
//! their two holders (the grantdoors block), that is the review's, and the
//! facility's check of what an environment holds.
//!
//! [decision 0056]: ../../../docs/decisions/0056-the-build-sandbox-a-central-facility.md

use std::collections::BTreeMap;
use std::fmt;

use crate::download::Downloads;
use crate::facility::{Facility, Recipe};
use crate::packages::Packages;
use crate::rootfs::Rootfs;

/// dpkg, the image's own, by its path: the one program of the package
/// module's grant (§15.5) -- never the build machine's, and never from a
/// `PATH`.
pub const DPKG: &str = "/usr/bin/dpkg";

/// The variable a program reads the moment to stamp what it makes with, as
/// the reproducible-builds specification names it.
pub const SOURCE_DATE_EPOCH: &str = "SOURCE_DATE_EPOCH";

/// Who may run a program in the build sandbox (§15): the one granted it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holder {
    /// The package module, which runs dpkg (§15.5).
    PackageModule,
    /// The build facility, which runs a recipe's fixed commands in an
    /// environment of its own (§15.11).
    BuildFacility,
}

/// What the package module asks of [`DPKG`]: the closed set of its grant
/// (§15.5), each with the options the package module fixes, so that no
/// argument a caller passes is an option of dpkg's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dpkg {
    /// `dpkg --install --force-confold` of `archives`, each by its absolute
    /// path -- with `--force-depends` where `depends_forced`, for the
    /// essential packages, which depend on each other in a circle: keeping
    /// a configuration file this project wrote before the package arrived,
    /// which dpkg does anyway when nobody can be asked, said so that it is
    /// a decision and not a default nobody wrote down.
    Install {
        /// The packages' files, where the sandbox hands them over.
        archives: Vec<String>,
        /// Whether a package is installed before what it depends on.
        depends_forced: bool,
    },
    /// `dpkg --audit`: that no package is half installed.
    Audit,
}

impl Dpkg {
    /// The command line, [`DPKG`] first.
    ///
    /// # Errors
    ///
    /// An archive not named by its absolute path, which dpkg could take for
    /// an option.
    fn command(&self) -> Result<Vec<String>, Refusal> {
        let mut command = vec![DPKG.to_owned()];
        match self {
            Self::Install {
                archives,
                depends_forced,
            } => {
                command.extend(["--install".to_owned(), "--force-confold".to_owned()]);
                if *depends_forced {
                    command.push("--force-depends".to_owned());
                }
                for archive in archives {
                    if !archive.starts_with('/') {
                        return Err(Refusal(format!(
                            "dpkg is given a package by its absolute path, and {archive:?} is \
                             none"
                        )));
                    }
                    command.push(archive.clone());
                }
            }
            Self::Audit => command.push("--audit".to_owned()),
        }
        Ok(command)
    }
}

/// The grant a program runs under in the build sandbox: what
/// [`Sandbox::run`], [`Sandbox::ask`] and [`Sandbox::build`] take, and all
/// they take of what to run -- the commands and their variables are the
/// grant's, made by this crate alone at the door each holder's grant is:
/// [`dpkg`](trait.Sandbox.html#method.dpkg) for the package module, the
/// image's dpkg with one of the closed set of [`Dpkg`]'s; the facility's
/// [`run`](../facility/trait.Facility.html#method.run),
/// [`ask`](../facility/trait.Facility.html#method.ask) and
/// [`build`](../facility/trait.Facility.html#method.build) for the build
/// facility, in the environment or over the recipe it gives. A sandbox that
/// passes on the grant it is given passes on those commands and no others,
/// and keeps none: it is lent, never handed over.
///
/// Another crate names it, and reads it:
///
/// ```
/// use atomos_modulekit::sandbox::{Grant, Holder};
///
/// fn dpkg_s(grant: &Grant) -> bool {
///     grant.holder() == Holder::PackageModule
///         && grant
///             .commands()
///             .iter()
///             .all(|command| command.first().map(String::as_str) == Some("/usr/bin/dpkg"))
/// }
/// ```
///
/// but cannot make one, of its own commands or of a holder's -- a grant for
/// a program of a crate's own choosing does not compile (which door it may
/// call is not held here: see the module's documentation):
///
/// ```compile_fail,E0451
/// use std::collections::BTreeMap;
/// use atomos_modulekit::sandbox::{Grant, Holder};
///
/// let _ = Grant {
///     holder: Holder::PackageModule,
///     commands: vec![vec!["/bin/sh".to_owned()]],
///     variables: BTreeMap::new(),
/// };
/// ```
///
/// nor take the facility's maker for its own, to hand a sandbox a recipe's
/// commands past the facility's door:
///
/// ```compile_fail,E0624
/// use std::collections::BTreeMap;
/// use atomos_modulekit::facility::Recipe;
/// use atomos_modulekit::rootfs::Rootfs;
/// use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox};
///
/// fn built(sandbox: &dyn Sandbox, recipe: &Recipe<'_>) -> Result<Rootfs, Refusal> {
///     let grant = Grant::build_facility(vec![vec!["/bin/sh".to_owned()]], &BTreeMap::new());
///     sandbox.build(recipe, &grant)
/// }
/// ```
///
/// where a sandbox that passes on the grant it was lent does:
///
/// ```
/// use atomos_modulekit::facility::Recipe;
/// use atomos_modulekit::rootfs::Rootfs;
/// use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox};
///
/// fn built(sandbox: &dyn Sandbox, recipe: &Recipe<'_>, grant: &Grant) -> Result<Rootfs, Refusal> {
///     sandbox.build(recipe, grant)
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct Grant {
    /// Whose it is.
    holder: Holder,
    /// What it runs, in order, each a program by its path and its
    /// arguments.
    commands: Vec<Vec<String>>,
    /// The variables they run with, and no others.
    variables: BTreeMap<String, String>,
}

impl Grant {
    /// The build facility's, for `commands` with `variables`: for
    /// [`crate::facility`]'s door alone.
    pub(crate) fn build_facility(
        commands: Vec<Vec<String>>,
        variables: &BTreeMap<String, String>,
    ) -> Self {
        Self {
            holder: Holder::BuildFacility,
            commands,
            variables: variables.clone(),
        }
    }

    /// Whose grant it is.
    #[must_use]
    pub fn holder(&self) -> Holder {
        self.holder
    }

    /// The programs it runs, in order, each by its path and its arguments.
    #[must_use]
    pub fn commands(&self) -> &[Vec<String>] {
        &self.commands
    }

    /// The one program a question is asked of, by its path and its
    /// arguments ([`Sandbox::ask`]): the first of [`Grant::commands`], the
    /// only one the doors that ask give.
    #[must_use]
    pub fn asked(&self) -> &[String] {
        self.commands.first().map_or(&[], Vec::as_slice)
    }

    /// The variables the programs run with.
    #[must_use]
    pub fn variables(&self) -> &BTreeMap<String, String> {
        &self.variables
    }

    /// This grant, its programs given the moment to stamp what they make
    /// with, [`SOURCE_DATE_EPOCH`], at `epoch` -- where they were given none
    /// of their own: the one thing a sandbox that passes a grant on adds to
    /// it, a number, which no program runs.
    #[must_use]
    pub fn dated(&self, epoch: u64) -> Self {
        let mut variables = self.variables.clone();
        variables
            .entry(SOURCE_DATE_EPOCH.to_owned())
            .or_insert_with(|| epoch.to_string());
        Self {
            holder: self.holder,
            commands: self.commands.clone(),
            variables,
        }
    }
}

impl fmt::Display for Grant {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self.holder {
            Holder::PackageModule => "the package module's grant (CONTRIBUTING §15.5)",
            Holder::BuildFacility => "the build facility's grant (CONTRIBUTING §15.11)",
        })
    }
}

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
    /// Run the programs `grant` holds, in order, with its variables, and
    /// make the image what they left behind.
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
    /// What runs is the grant's, which no caller makes but at its door
    /// ([`Grant`]).
    ///
    /// # Errors
    ///
    /// [`Refusal`], which says whether the sandbox could not be made, a
    /// program refused, or the tree could not be carried across.
    fn run(&self, image: &mut Rootfs, grant: &Grant) -> Result<(), Refusal>;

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

    /// Run the one program `grant` asks ([`Grant::asked`]), with its
    /// variables, and answer what it wrote on its standard output: a
    /// question asked of the image, such as which files an install would
    /// fetch. What it changed of the image is kept, as for [`Sandbox::run`].
    ///
    /// A sandbox that cannot hear what a program says answers nothing --
    /// which, asked what an install would fetch, is nothing to fetch.
    ///
    /// # Errors
    ///
    /// As [`Sandbox::run`].
    fn ask(&self, _: &mut Rootfs, _: &Grant) -> Result<Vec<u8>, Refusal> {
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

    /// Build `recipe` by the programs `grant` holds, in order, with its
    /// variables: the facility's
    /// [`build`](../facility/trait.Facility.html#method.build), what the
    /// engine's sandbox does in a namespace of the builder's own id over the
    /// recipe's root, read-only, answering what
    /// [`OUTPUT_DIRECTORY`](crate::facility::OUTPUT_DIRECTORY) holds
    /// afterwards. A sandbox that builds nothing refuses, naming the first
    /// program.
    ///
    /// What runs is the grant's, which no caller makes but at its door
    /// ([`Grant`]); the recipe holds what the programs run over, never a
    /// program.
    ///
    /// # Errors
    ///
    /// [`Refusal`], as the facility's
    /// [`build`](../facility/trait.Facility.html#method.build) says.
    fn build(&self, _: &Recipe<'_>, grant: &Grant) -> Result<Rootfs, Refusal> {
        Err(Refusal(format!(
            "this sandbox builds no recipe, so {} cannot be run",
            first_program(grant.commands())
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

impl dyn Sandbox + '_ {
    /// Run [`DPKG`] in the image, once for each of `asked`, with
    /// `variables`: the package module's door, and the one program, with
    /// the closed set of what is asked of it, its grant is for (§15.5). The
    /// image is what dpkg left, as for [`Sandbox::run`].
    ///
    /// # Errors
    ///
    /// As [`Sandbox::run`]; and, before anything runs, an archive not named
    /// by its absolute path.
    pub fn dpkg(
        &self,
        image: &mut Rootfs,
        asked: &[Dpkg],
        variables: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        let grant = Grant {
            holder: Holder::PackageModule,
            commands: asked.iter().map(Dpkg::command).collect::<Result<_, _>>()?,
            variables: variables.clone(),
        };
        self.run(image, &grant)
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
    fn run(&self, _: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
        let commands = grant.commands();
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
    use std::sync::Mutex;

    use super::{DPKG, Dpkg, Grant, Holder, Refusal, Refusing, SOURCE_DATE_EPOCH, Sandbox};
    use crate::rootfs::Rootfs;

    /// A sandbox that runs everything it is given, and says nothing more of
    /// itself than a sandbox has to -- but what it ran, with which
    /// variables, and under whose grant.
    #[derive(Default)]
    struct Willing {
        ran: Mutex<Vec<Ran>>,
    }

    /// What a sandbox ran: under whose grant, the commands, the variables.
    type Ran = (Holder, Vec<Vec<String>>, BTreeMap<String, String>);

    impl Sandbox for Willing {
        fn run(&self, _: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
            self.ran.lock().expect("nothing else holds it").push((
                grant.holder(),
                grant.commands().to_vec(),
                grant.variables().clone(),
            ));
            Ok(())
        }
    }

    #[test]
    fn a_sandbox_that_says_nothing_more_is_ready_and_fetches_nothing() {
        let willing = Willing::default();
        assert!(willing.ready().is_ok());
        assert!(willing.fetch(&[]).is_ok());
        assert_eq!(willing.archives(), None);
        assert!(willing.facility().is_none(), "nothing more than a sandbox");
        assert!(willing.packages().is_none(), "no index to choose from");
        assert!(willing.downloads().is_none(), "no download to give");
        assert_eq!(willing.moment(), None, "no state of the archive to date");
        let mut started = None;
        willing.running(&mut |ids| started = Some(ids.to_vec()));
        assert_eq!(started, Some(Vec::new()));
        // Asked, it hears nothing: there is nothing to fetch.
        let asked = Grant::build_facility(vec![vec!["/usr/bin/true".to_owned()]], &BTreeMap::new());
        let answered = willing.ask(&mut Rootfs::new(), &asked);
        assert_eq!(answered.ok(), Some(Vec::new()));
        // The one a build has when it has none refuses even to be ready.
        assert!(Refusing.ready().is_err());
    }

    /// Verifies: the package module's door runs the image's dpkg, with
    /// each of the closed set of what is asked of it and the variables
    /// given, and nothing else, under its grant. Technique:
    /// specification-based, an equivalence class per action. Oracle:
    /// CONTRIBUTING §15.5 -- dpkg, from the image, by its path.
    #[test]
    fn the_package_module_s_door_runs_the_image_s_dpkg_with_each_action_under_its_grant() {
        let willing = Willing::default();
        let sandbox: &dyn Sandbox = &willing;
        let variables = BTreeMap::from([("LC_ALL".to_owned(), "C.UTF-8".to_owned())]);
        sandbox
            .dpkg(
                &mut Rootfs::new(),
                &[
                    Dpkg::Install {
                        archives: vec!["/handed/a.deb".to_owned(), "/handed/b.deb".to_owned()],
                        depends_forced: true,
                    },
                    Dpkg::Install {
                        archives: vec!["/handed/c.deb".to_owned()],
                        depends_forced: false,
                    },
                    Dpkg::Audit,
                ],
                &variables,
            )
            .expect("ran");
        let words = |line: &str| line.split(' ').map(str::to_owned).collect::<Vec<_>>();
        assert_eq!(
            willing.ran.into_inner().expect("nothing else holds it"),
            [(
                Holder::PackageModule,
                vec![
                    words(
                        "/usr/bin/dpkg --install --force-confold --force-depends /handed/a.deb \
                         /handed/b.deb"
                    ),
                    words("/usr/bin/dpkg --install --force-confold /handed/c.deb"),
                    words("/usr/bin/dpkg --audit"),
                ],
                variables,
            )]
        );
        assert_eq!(DPKG, "/usr/bin/dpkg");
    }

    /// Verifies: an archive dpkg could take for an option is refused, and
    /// nothing runs. Technique: error guessing -- an option given as a
    /// package's file. Oracle: dpkg's command line, on which an argument
    /// that begins with `-` is an option.
    #[test]
    fn an_archive_not_named_by_its_absolute_path_is_refused_before_anything_runs() {
        let willing = Willing::default();
        let sandbox: &dyn Sandbox = &willing;
        let Err(Refusal(why)) = sandbox.dpkg(
            &mut Rootfs::new(),
            &[
                Dpkg::Audit,
                Dpkg::Install {
                    archives: vec!["--pre-invoke=/bin/sh".to_owned()],
                    depends_forced: false,
                },
            ],
            &BTreeMap::new(),
        ) else {
            panic!("an option ran as a package");
        };
        assert_eq!(
            why,
            "dpkg is given a package by its absolute path, and \"--pre-invoke=/bin/sh\" is none"
        );
        assert_eq!(
            willing.ran.into_inner().expect("nothing else holds it"),
            Vec::<Ran>::new()
        );
    }

    /// Verifies: each grant says whose it is, in the build's words, and
    /// what it asks. Technique: equivalence classes, one per holder, and
    /// the boundary of a grant of no command.
    #[test]
    fn a_grant_says_whose_it_is_the_exception_that_grants_it_and_what_it_asks() {
        let facility = Grant::build_facility(
            vec![vec!["date".to_owned()], vec!["true".to_owned()]],
            &BTreeMap::new(),
        );
        assert_eq!(
            facility.to_string(),
            "the build facility's grant (CONTRIBUTING §15.11)"
        );
        assert_eq!(facility.holder(), Holder::BuildFacility);
        assert_eq!(facility.asked(), ["date"]);
        let package = Grant {
            holder: Holder::PackageModule,
            commands: Vec::new(),
            variables: BTreeMap::new(),
        };
        assert_eq!(
            package.to_string(),
            "the package module's grant (CONTRIBUTING §15.5)"
        );
        assert_eq!(package.asked(), [] as [String; 0]);
    }

    /// Verifies: a grant dated keeps its holder and commands, gains the
    /// moment where it had none, and keeps its own where it had one.
    /// Technique: equivalence classes. Oracle: the reproducible-builds
    /// specification, whose variable a step may set itself.
    #[test]
    fn a_grant_dated_gains_the_moment_where_its_programs_were_given_none() {
        let undated = Grant::build_facility(vec![vec!["true".to_owned()]], &BTreeMap::new());
        let dated = undated.dated(1_796_774_400);
        assert_eq!(dated.holder(), Holder::BuildFacility);
        assert_eq!(dated.commands(), undated.commands());
        assert_eq!(
            dated.variables(),
            &BTreeMap::from([(SOURCE_DATE_EPOCH.to_owned(), "1796774400".to_owned())])
        );
        let own = BTreeMap::from([(SOURCE_DATE_EPOCH.to_owned(), "0".to_owned())]);
        let kept = Grant::build_facility(Vec::new(), &own).dated(1_796_774_400);
        assert_eq!(kept.variables(), &own);
    }

    /// A sandbox that is not the engine's builds no recipe, and says which
    /// program of the grant it did not run, running none (requirement
    /// M24.6; technique: example per equivalence class, a program and none;
    /// oracle: the trait's contract, a refusal naming the program).
    #[test]
    fn a_sandbox_that_builds_no_recipe_refuses_naming_its_first_program() {
        let (root, declared) = (Rootfs::new(), BTreeMap::new());
        let recipe = crate::facility::Recipe {
            root: &root,
            sources: &[],
            declared: &declared,
        };
        let willing = Willing::default();
        let refused = |commands: Vec<Vec<String>>| {
            let grant = Grant::build_facility(commands, &BTreeMap::new());
            let Err(Refusal(why)) = willing.build(&recipe, &grant) else {
                panic!("a sandbox that builds nothing built {:?}", grant.commands());
            };
            why
        };
        let why = refused(vec![vec!["make".to_owned()]]);
        assert_eq!(why, "this sandbox builds no recipe, so make cannot be run");
        let why = refused(Vec::new());
        assert!(why.ends_with("so a program cannot be run"), "{why}");
        assert_eq!(
            willing.ran.into_inner().expect("nothing else holds it"),
            Vec::<Ran>::new()
        );
    }

    #[test]
    fn the_sandbox_a_build_has_when_it_has_none_names_what_it_was_asked_to_run() {
        let refused = |asked: &[Dpkg]| {
            let sandbox: &dyn Sandbox = &Refusing;
            let Err(Refusal(why)) = sandbox.dpkg(&mut Rootfs::new(), asked, &BTreeMap::new())
            else {
                panic!("a build with no sandbox ran {asked:?}");
            };
            why
        };
        let why = refused(&[Dpkg::Audit]);
        assert!(why.contains("so /usr/bin/dpkg cannot be run"), "{why}");
        let why = refused(&[]);
        assert!(why.contains("so a program cannot be run"), "{why}");
    }
}
