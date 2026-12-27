// SPDX-License-Identifier: Apache-2.0

//! The build facility ([decision 0056]): what a module that builds from
//! source is given besides the sandbox it runs the build in.
//!
//! A recipe -- the OpenZFS module first ([decision 0054]) -- needs six things
//! no other module does, and each is the engine's to give, because each
//! reaches what a module may not:
//!
//! - **an environment** to build in: never the image being built, so that
//!   nothing an earlier step put there reaches the result unkeyed, but a
//!   root of its own laid as every image's is -- Debian's essential and
//!   required packages -- with the recipe's packages installed into it, every
//!   one by version and checksum from the indexes the build verified: what
//!   the result's key is made of (Q-400), and what it is kept under in the
//!   one store, so that recipes of the same packages lay it once
//!   ([`Facility::kept_environment`]);
//! - **a pinned source**, fetched and held to its SHA-256 and to the
//!   signature its project puts on it, by a key atomos carries by
//!   fingerprint;
//! - **a place to keep the result** under the hash of everything it depends
//!   on, in the step store ([`Facility::recipe`]), so that a second build
//!   against the same kernel builds nothing;
//! - **a signature** made outside the sandbox with the operator's Secure Boot
//!   db key, which never enters it;
//! - **a sandbox for the environment**, which fetches for its programs what
//!   the verified indexes name, as the image's does;
//! - **the build itself** ([`build`](trait.Facility.html#method.build), under
//!   the build facility's grant): the recipe's commands over
//!   the environment, read-only, in a user namespace that maps the person
//!   building alone -- no set-user-ID helper, so it builds under
//!   `no_new_privs` too -- writing one output directory, whose owners and
//!   modes are data the recipe declares ([`Recipe`], roadmap M24.6).
//!
//! What a recipe runs is not the module's to say: the build facility runs
//! the recipes of one closed list, [`crate::recipes`], each its commands
//! written there -- a build over a [`Recipe`]'s root, read-only, and what
//! runs or asks in one only in an [`Environment`], a type the image is not:
//! that stops a mistake, not a swap of the two trees, which a granted file
//! could make and review holds. The doors that make the
//! facility's grant are this crate's, the recipes alone call them, and the
//! owner table holds each recipe's `run` or `build` to the files of the module whose
//! recipe it is (CONTRIBUTING §7a rule 17).
//!
//! What a module builds is a function of these and of its own code: the key
//! it keeps a result under is its own to work out from them, and a result
//! kept under a key that missed one would be served for an input it was not
//! made from. A key that names more than the result depends on only costs a
//! build.
//!
//! [decision 0054]: ../../../docs/decisions/0054-zfs-the-one-filesystem.md
//! [decision 0056]: ../../../docs/decisions/0056-the-build-sandbox-a-central-facility.md

use std::collections::BTreeMap;

use crate::build::Build;
use crate::packages::Variant;
use crate::rootfs::{Owner, Rootfs};
use crate::sandbox::{Grant, Refusal, Sandbox};

/// The variant every environment of the facility is laid of: a root laid as
/// every image's is, so that a recipe builds against what an image runs.
/// What [`Facility::packages`] names and what a module lays the environment
/// of are both this.
pub const VARIANT: Variant = Variant::Required;

/// Laying an environment into the tree `build` holds, which has nothing yet:
/// Debian's root of the variant, and the packages named installed into it --
/// `atomos_modules::apt::lay_environment`, the one place a Debian package is
/// installed (§5a), which neither this kit nor the engine can name.
pub type Lay<'a> =
    dyn Fn(&mut Build<'_>, Variant, &[String]) -> Result<(), crate::module::Error> + Sync + 'a;

/// Where a recipe's result came from ([`Facility::recipe`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Made {
    /// Kept by an earlier build under the same key.
    Kept,
    /// Built by this one, and kept for the next.
    Built,
}

/// Where a recipe's programs find its sources, and where they build: a
/// directory of the build's own, writable, and gone once they are done --
/// the executor's name for where a release is unpacked
/// (`atomos_recipe::plan::SOURCE`), so that a recipe's build has one
/// layout whichever way it runs (roadmap M24.72).
pub const SOURCE_DIRECTORY: &str = "/source";

/// The one directory a recipe's programs write what they built to -- `make
/// install DESTDIR=/destination` -- and the one whose contents come back:
/// the result, with every path where the image has it; the executor's name
/// for it (`atomos_recipe::plan::DESTINATION`).
pub const DESTINATION_DIRECTORY: &str = "/destination";

/// Who owns a path of a recipe's output, and its mode, as the recipe says
/// it: the one way an owner other than root enters a result (roadmap M24.6).
/// No file is declared set-user-ID or set-group-ID, and no file
/// capability is declared at all -- there is no field for one: no file of
/// an image raises a privilege (decision 0325), and what needs the
/// privilege is given a service of its own whose manifest grants the
/// capability it needs. A directory may be declared set-group-ID, which
/// hands its group on to what is made in it and raises nothing.
///
/// A recipe's programs cannot give a file away themselves: the user
/// namespace they run in maps the person building, as root, and no other id,
/// so the kernel refuses a `chown` to any other with `EINVAL`
/// (`user_namespaces(7)`). What they make is root's; what a recipe declares
/// here is what the result says instead, as Buildroot's `_PERMISSIONS`
/// tables and Nix's normalised outputs say it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Declared {
    /// Its owner.
    pub owner: Owner,
    /// Its mode, the permission bits and the set-ID and sticky bits.
    pub mode: u32,
}

/// A file a recipe's programs find in [`SOURCE_DIRECTORY`] as they start: a
/// release's archive, or a program's own sources. Data, read and written by
/// them, never run from there as it was laid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Source<'a> {
    /// Its name in the directory: one name, no slash.
    pub name: &'a str,
    /// What it holds.
    pub contents: &'a [u8],
}

/// What a recipe's build runs over, as the facility's
/// [`build`](trait.Facility.html#method.build) is given it: the recipe's
/// own data, and no program. The programs and their variables are the
/// grant's, made at that door ([`crate::sandbox::Grant`]), so that a
/// recipe's commands are commands like any other the build sandbox runs,
/// under a holder the build's transcript names.
///
/// A recipe that carries a program of its own past the door does not
/// compile:
///
/// ```compile_fail,E0560
/// use std::collections::BTreeMap;
/// use atomos_modulekit::facility::Recipe;
/// use atomos_modulekit::rootfs::Rootfs;
///
/// let root = Rootfs::new();
/// let _ = Recipe {
///     root: &root,
///     sources: &[],
///     commands: &[vec!["/bin/sh".to_owned()]],
///     declared: &BTreeMap::new(),
/// };
/// ```
///
/// where the same recipe, its commands left to the door -- which the
/// recipes of [`crate::recipes`] alone open, each with its own -- does:
///
/// ```
/// use std::collections::BTreeMap;
/// use atomos_modulekit::facility::Recipe;
/// use atomos_modulekit::rootfs::Rootfs;
///
/// let root = Rootfs::new();
/// let _ = Recipe {
///     root: &root,
///     sources: &[],
///     declared: &BTreeMap::new(),
/// };
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Recipe<'a> {
    /// The root its programs run in: the toolchain and what it needs. Read
    /// only to them -- nothing they do changes it.
    pub root: &'a Rootfs,
    /// What [`SOURCE_DIRECTORY`] holds when they start: the source, each
    /// file by its name there.
    pub sources: &'a [Source<'a>],
    /// The owners and modes the result has besides root's, by path in it.
    pub declared: &'a BTreeMap<String, Declared>,
}

/// A package as the verified indexes name it: what an environment is made of,
/// and so what a result built in it is keyed by.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Package {
    /// Its name.
    pub name: String,
    /// Its version, as Debian writes it.
    pub version: String,
    /// The architecture it is built for, or `all`.
    pub architecture: String,
    /// The SHA-256 of its `.deb` the index names, in hex.
    pub sha256: String,
}

impl Package {
    /// The package as one line of a key: its name, version, architecture
    /// and checksum, apart by spaces, none of which a field can hold.
    #[must_use]
    pub fn line(&self) -> String {
        format!(
            "{} {} {} {}",
            self.name, self.version, self.architecture, self.sha256
        )
    }
}

/// A source taken from upstream, pinned by atomos: where it is, what it
/// hashes to, and the signature its project puts on that hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pinned<'a> {
    /// Where the release is: an HTTPS address.
    pub url: &'a str,
    /// The SHA-256 atomos pins it to, in hex.
    pub sha256: &'a str,
    /// Its size in bytes.
    pub size: u64,
    /// Where its project's clear-signed list of checksums is, which names
    /// [`Pinned::sha256`] beside the file's name.
    pub checksums: &'a str,
    /// The key that signs that list, as its project publishes it: an
    /// OpenPGP public key, armoured or not.
    pub key: &'a [u8],
    /// That key's pin, sixty-four hexadecimal digits: the SHA-256 of its
    /// primary key packet as a version-4 fingerprint frames it -- what atomos
    /// trusts, rather than whatever key arrives in the file, and never the
    /// fingerprint, SHA-1, which names a key without vouching for it (the
    /// cryptography standard of 2026-12-13).
    pub key_sha256: &'a str,
}

/// The tree a recipe is built in: never the image, but a root of its own,
/// laid as every image's is with the recipe's packages installed into it
/// ([`Facility::environment`]), and given what the recipe builds from.
///
/// A type of its own so that what the facility runs is not pointed at the
/// image by mistake: a build's image is a [`Rootfs`], and an environment is
/// made only empty, by [`Environment::new`]. It stops a mistake, not a
/// swap: [`Environment::tree_mut`] hands the tree out, so what a granted
/// file lays in it -- the image's own tree, exchanged by `std::mem::swap`,
/// among what it could -- is that file's, and review's --
///
/// ```compile_fail,E0308
/// use atomos_modulekit::facility::{Environment, Facility};
/// use atomos_modulekit::recipes::Question;
/// use atomos_modulekit::rootfs::Rootfs;
///
/// fn asked(facility: &dyn Facility, image: &mut Rootfs) {
///     let _ = Question::UserIds.asked(facility, image);
/// }
/// ```
#[derive(Debug, Default)]
pub struct Environment(Rootfs);

impl Environment {
    /// An environment with nothing in it yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The tree, as it is.
    #[must_use]
    pub fn tree(&self) -> &Rootfs {
        &self.0
    }

    /// The tree, to lay what the recipe builds in and from: its root and
    /// packages, its source.
    pub fn tree_mut(&mut self) -> &mut Rootfs {
        &mut self.0
    }
}

/// What a step of a recipe gave: its tree, the content address the
/// facility keeps it under ([`Facility::recipe`]'s key), and whether it was
/// built now or kept from an earlier build. An image's build installs the
/// tree; atomos's sysroot lays the headers, libraries and pkg-config files
/// of the same tree.
#[derive(Debug)]
pub struct Kept {
    /// What the step left, at the paths an image takes it at.
    pub tree: Rootfs,
    /// The content address it is kept under: its key in the store.
    pub address: [u8; 32],
    /// Whether it was built now or kept from an earlier build.
    pub made: Made,
}

impl Kept {
    /// How a log says where it came from: `built`, or `kept`.
    #[must_use]
    pub fn origin(&self) -> &'static str {
        match self.made {
            Made::Built => "built",
            Made::Kept => "kept",
        }
    }
}

/// What the engine gives a module that builds from source ([decision 0056]).
///
/// What it runs it runs through the recipes of [`crate::recipes`], whose
/// door into its sandbox is this crate's: a module that would run commands
/// of its own in an environment does not compile --
///
/// ```compile_fail,E0624
/// use std::collections::BTreeMap;
/// use atomos_modulekit::facility::{Environment, Facility};
///
/// fn ran(facility: &dyn Facility, environment: &mut Environment) {
///     let commands = [vec!["/usr/sbin/update-ca-certificates".to_owned()]];
///     let _ = facility.run(environment, &commands, &BTreeMap::new());
/// }
/// ```
///
/// -- nor a question of its own:
///
/// ```compile_fail,E0624
/// use std::collections::BTreeMap;
/// use atomos_modulekit::facility::{Environment, Facility};
///
/// fn asked(facility: &dyn Facility, environment: &mut Environment) {
///     let command = ["/usr/bin/id".to_owned()];
///     let _ = facility.ask(environment, &command, &BTreeMap::new());
/// }
/// ```
///
/// -- and nor does a build of its own, over a recipe's root:
///
/// ```compile_fail,E0624
/// use std::collections::BTreeMap;
/// use atomos_modulekit::facility::{Facility, Recipe};
/// use atomos_modulekit::rootfs::Rootfs;
///
/// fn built(facility: &dyn Facility, root: &Rootfs) {
///     let recipe = Recipe {
///         root,
///         sources: &[],
///         declared: &BTreeMap::new(),
///     };
///     let _ = facility.build(&recipe, &[vec!["/usr/bin/make".to_owned()]], &BTreeMap::new());
/// }
/// ```
///
/// [decision 0056]: ../../../docs/decisions/0056-the-build-sandbox-a-central-facility.md
pub trait Facility: Sync {
    /// Every package of an environment: a root as every image's is laid
    /// ([`crate::packages::Packages::root`]) with `names` installed into it,
    /// as the indexes this build verified name each. In the order of their
    /// names.
    ///
    /// # Errors
    ///
    /// [`Refusal`], naming a package no verified index names.
    fn packages(&self, names: &[String]) -> Result<Vec<Package>, Refusal>;

    /// The environment a recipe builds in, `(named, laying)`: a root of
    /// [`VARIANT`] with `named` installed into it, every package as [`Facility::packages`]
    /// names it -- the one store's copy, where an earlier build kept one of
    /// the same packages, or laid by `lay` into an empty tree, held to its
    /// packages and kept for the next. `laying` names the modules whose code
    /// `lay` is, each by its id and epoch: with the packages and the date of
    /// the archive's state, what it is kept under (a Debian environment,
    /// D-20261224-0205).
    ///
    /// # Errors
    ///
    /// What `lay` said; or a name no verified index names, or an
    /// environment that holds a package beyond its list or lacks one of it.
    fn kept_environment(
        &self,
        environment: (&[String], &[(crate::module::ModuleId, [u8; 32])]),
        lay: &Lay<'_>,
    ) -> Result<(Rootfs, Made), crate::module::Error>;

    /// The source `pinned` names: fetched, or taken from where an earlier
    /// build kept it, and held to its hash and its project's signature.
    ///
    /// # Errors
    ///
    /// [`Refusal`], saying what could not be fetched or did not hold.
    fn source(&self, pinned: &Pinned<'_>) -> Result<Vec<u8>, Refusal>;

    /// The result of a recipe, `(what, key)` -- what it makes in a person's
    /// words, and its key: what an earlier build kept under the key, or what
    /// `build` makes, kept then for the next build. The key is held from the look until the result is kept, so that two
    /// builds that ask for it at once build it once: the second waits, and
    /// finds it kept. A holder that is killed leaves nobody waiting. Never
    /// fatal where the store fails: a result that cannot be kept is built
    /// again next time.
    ///
    /// # Errors
    ///
    /// What `build` said, where it built nothing.
    fn recipe(
        &self,
        recipe: (&str, &[u8; 32]),
        build: &mut dyn FnMut() -> Result<Rootfs, crate::module::Error>,
    ) -> Result<(Rootfs, Made), crate::module::Error>;

    /// `module`, a kernel module, signed as the kernel's own `sign-file`
    /// signs one, with the operator's Secure Boot db key -- outside the
    /// sandbox, which the key never enters. Every build has the key: no
    /// machine starts without Secure Boot (Q-405).
    ///
    /// # Errors
    ///
    /// [`Refusal`], where the key cannot sign.
    fn sign_module(&self, module: &[u8]) -> Result<Vec<u8>, Refusal>;

    /// The sandbox an environment is laid and built in: the image's, its
    /// programs fetched for from the verified indexes as the image's are --
    /// Debian's package path, which leaves with the exit's stage B5 (roadmap
    /// M24.29). What a recipe runs there it runs under the facility's
    /// grant, through [`crate::recipes`]; what lays the environment is the
    /// package module's, through the dpkg step
    /// ([`crate::packages::Installation`]).
    fn environment(&self) -> &dyn Sandbox;
}

impl dyn Facility + '_ {
    /// Run `commands` in `environment`, with `variables`, in
    /// [`Facility::environment`]: the build facility's door, under its
    /// grant (§15.11). The environment is what they left, as
    /// [`Sandbox::run`] leaves an image. This crate's alone: the recipes of
    /// [`crate::recipes`] call it, each with its own commands.
    ///
    /// # Errors
    ///
    /// As [`Sandbox::run`].
    pub(crate) fn run(
        &self,
        environment: &mut Environment,
        commands: &[Vec<String>],
        variables: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        self.environment().run(
            environment.tree_mut(),
            &Grant::build_facility(commands.to_vec(), variables),
        )
    }

    /// Run `command` in `environment` and answer what it wrote on its
    /// standard output, as [`Sandbox::ask`] does: the build facility's
    /// door for a question asked of an environment, under its grant
    /// (§15.11). This crate's alone: the questions of [`crate::recipes`]
    /// call it.
    ///
    /// # Errors
    ///
    /// As [`Sandbox::ask`].
    pub(crate) fn ask(
        &self,
        environment: &mut Environment,
        command: &[String],
        variables: &BTreeMap<String, String>,
    ) -> Result<Vec<u8>, Refusal> {
        self.environment().ask(
            environment.tree_mut(),
            &Grant::build_facility(vec![command.to_vec()], variables),
        )
    }

    /// Build `recipe` by its fixed `commands`, with `variables`, in
    /// [`Facility::environment`]'s sandbox: the build facility's door for a
    /// recipe, under its grant (§15.11), as [`Sandbox::build`] runs one --
    /// the commands over the recipe's root, read-only, with its sources in
    /// [`SOURCE_DIRECTORY`] and [`DESTINATION_DIRECTORY`] empty; what that
    /// directory holds afterwards is the answer, every path root's but what
    /// the recipe declares. Nothing of the image is touched: the step that
    /// asks places the answer.
    ///
    /// # Errors
    ///
    /// [`Refusal`], saying whether the sandbox could not be made, a program
    /// refused, or a declaration cannot hold: a file declared set-ID, or a
    /// path the programs did not make. A set-ID bit or a file capability a
    /// program set is taken off the result, said path by path. This
    /// crate's alone: the recipes of [`crate::recipes`] that build call it,
    /// each with its own commands.
    pub(crate) fn build(
        &self,
        recipe: &Recipe<'_>,
        commands: &[Vec<String>],
        variables: &BTreeMap<String, String>,
    ) -> Result<Rootfs, Refusal> {
        self.environment()
            .build(recipe, &Grant::build_facility(commands.to_vec(), variables))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use super::{Environment, Facility, Kept, Lay, Made, Package, Pinned, Recipe};
    use crate::rootfs::Rootfs;
    use crate::sandbox::{Grant, Holder, Refusal, Sandbox};

    /// An environment's sandbox that runs what it is given and answers what
    /// it was asked, recording under whose grant.
    #[derive(Default)]
    struct Recording {
        ran: Mutex<Vec<(Holder, Vec<String>)>>,
        /// The variables each build was given.
        variables: Mutex<Vec<BTreeMap<String, String>>>,
    }

    impl Sandbox for Recording {
        fn run(&self, _: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
            let commands = grant.commands();
            let mut ran = self.ran.lock().expect("nothing else holds it");
            ran.extend(
                commands
                    .iter()
                    .map(|command| (grant.holder(), command.clone())),
            );
            Ok(())
        }

        fn ask(&self, _: &mut Rootfs, grant: &Grant) -> Result<Vec<u8>, Refusal> {
            let command = grant.asked();
            let mut ran = self.ran.lock().expect("nothing else holds it");
            ran.push((grant.holder(), command.to_vec()));
            Ok(b"answered".to_vec())
        }

        /// The recipe's root handed back as its output, so that the test
        /// sees the recipe it was given reach it.
        #[expect(
            clippy::disallowed_methods,
            reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
        )]
        fn build(&self, recipe: &Recipe<'_>, grant: &Grant) -> Result<Rootfs, Refusal> {
            let mut ran = self.ran.lock().expect("nothing else holds it");
            ran.extend(
                grant
                    .commands()
                    .iter()
                    .map(|command| (grant.holder(), command.clone())),
            );
            let mut said = self.variables.lock().expect("nothing else holds it");
            said.push(grant.variables().clone());
            Ok(Rootfs::seeded(recipe.root.entries().clone()).expect("a tree the image held"))
        }
    }

    /// A facility whose environment is that sandbox, and which gives
    /// nothing else.
    struct Giving(Recording);

    impl Facility for Giving {
        fn packages(&self, _: &[String]) -> Result<Vec<Package>, Refusal> {
            Err(Refusal("no index".to_owned()))
        }

        fn kept_environment(
            &self,
            _: (&[String], &[(crate::module::ModuleId, [u8; 32])]),
            _: &Lay<'_>,
        ) -> Result<(Rootfs, Made), crate::module::Error> {
            Err(crate::module::Error::sandboxed(
                crate::module::ModuleId::new("apt"),
                "laying an environment",
                Refusal("no index".to_owned()),
            ))
        }

        fn source(&self, _: &Pinned<'_>) -> Result<Vec<u8>, Refusal> {
            Err(Refusal("no source".to_owned()))
        }

        fn recipe(
            &self,
            _: (&str, &[u8; 32]),
            build: &mut dyn FnMut() -> Result<Rootfs, crate::module::Error>,
        ) -> Result<(Rootfs, Made), crate::module::Error> {
            build().map(|result| (result, Made::Built))
        }

        fn sign_module(&self, _: &[u8]) -> Result<Vec<u8>, Refusal> {
            Err(Refusal("no key".to_owned()))
        }

        fn environment(&self) -> &dyn Sandbox {
            &self.0
        }
    }

    /// Verifies: the facility's door runs and asks in its environment,
    /// under its grant, and the environment is a tree of its own.
    /// Technique: specification-based. Oracle:
    /// CONTRIBUTING §15.11 -- a recipe's commands, in the environment the
    /// facility gives.
    #[test]
    fn the_facility_s_door_runs_and_asks_in_its_environment_under_its_grant() {
        let giving = Giving(Recording::default());
        let facility: &dyn Facility = &giving;
        let mut environment = Environment::new();
        let command = vec!["/usr/bin/make".to_owned(), "-j1".to_owned()];
        facility
            .run(
                &mut environment,
                std::slice::from_ref(&command),
                &BTreeMap::new(),
            )
            .expect("ran");
        let asked = ["/usr/bin/cat".to_owned(), "/proc/self/uid_map".to_owned()];
        assert_eq!(
            facility
                .ask(&mut environment, &asked, &BTreeMap::new())
                .expect("answered"),
            b"answered"
        );
        assert_eq!(
            giving.0.ran.into_inner().expect("nothing else holds it"),
            [
                (Holder::BuildFacility, command),
                (Holder::BuildFacility, asked.to_vec())
            ]
        );
        // What is laid in it stays its own tree's.
        environment
            .tree_mut()
            .write("/usr/src/release.tar.gz", b"release", 0o644)
            .expect("laid");
        assert_eq!(
            environment.tree().read("/usr/src/release.tar.gz"),
            Some(&b"release"[..])
        );
        assert_eq!(Environment::new().tree().len(), Rootfs::new().len());
    }

    /// Verifies: the facility's door builds a recipe in its environment's
    /// sandbox under its grant -- every command the build runs the
    /// facility's, with the variables given and no others -- over the
    /// recipe it was given (requirement M24.6; CONTRIBUTING §15.11).
    /// Technique: specification-based, a recipe of two commands. Oracle:
    /// what the sandbox was handed, and the answer it gave back.
    #[test]
    fn the_facility_s_door_builds_a_recipe_under_its_grant() {
        let giving = Giving(Recording::default());
        let facility: &dyn Facility = &giving;
        let mut root = Rootfs::new();
        root.write("/usr/bin/make", b"\x7fELF", 0o755)
            .expect("a tree the image can hold");
        let declared = BTreeMap::new();
        let recipe = Recipe {
            root: &root,
            sources: &[],
            declared: &declared,
        };
        let commands = [
            vec!["/usr/bin/make".to_owned()],
            vec!["/usr/bin/make".to_owned(), "install".to_owned()],
        ];
        let variables = BTreeMap::from([("LC_ALL".to_owned(), "C.UTF-8".to_owned())]);
        let built = facility
            .build(&recipe, &commands, &variables)
            .expect("built");
        assert_eq!(built.entries(), root.entries());
        assert_eq!(
            giving.0.ran.into_inner().expect("nothing else holds it"),
            commands.map(|command| (Holder::BuildFacility, command))
        );
        assert_eq!(
            giving
                .0
                .variables
                .into_inner()
                .expect("nothing else holds it"),
            [variables]
        );
    }

    #[test]
    fn a_kept_result_says_where_it_came_from_in_the_word_a_log_gives_it() {
        // Technique: partition, each value of `Made`. Oracle: the words
        // `built` and `kept`, which the sysroot's and the image's build
        // lines say.
        let said = |made| {
            Kept {
                tree: Rootfs::new(),
                address: [0; 32],
                made,
            }
            .origin()
        };
        assert_eq!((said(Made::Built), said(Made::Kept)), ("built", "kept"));
    }

    #[test]
    fn a_package_is_one_line_of_its_four_fields() {
        let package = Package {
            name: "gcc-14".to_owned(),
            version: "14.2.0-19".to_owned(),
            architecture: "amd64".to_owned(),
            sha256: "ab".to_owned(),
        };
        assert_eq!(package.line(), "gcc-14 14.2.0-19 amd64 ab");
    }
}
