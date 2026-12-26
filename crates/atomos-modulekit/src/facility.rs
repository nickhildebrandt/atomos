// SPDX-License-Identifier: Apache-2.0

//! The build facility ([decision 0056]): what a module that builds from
//! source is given besides the sandbox it runs the build in.
//!
//! A recipe -- the OpenZFS module first ([decision 0054]) -- needs five things
//! no other module does, and each is the engine's to give, because each
//! reaches what a module may not:
//!
//! - **an environment** to build in: never the image being built, so that
//!   nothing an earlier step put there reaches the result unkeyed, but a
//!   root of its own laid as every image's is -- Debian's essential and
//!   required packages -- with the recipe's packages installed into it, every
//!   one by version and checksum from the indexes the build verified: what
//!   the result's key is made of (Q-400);
//! - **a pinned source**, fetched and held to its SHA-256 and to the
//!   signature its project puts on it, by a key atomos carries by
//!   fingerprint;
//! - **a place to keep the result** under the hash of everything it depends
//!   on, in the step store ([`Facility::recipe`]), so that a second build
//!   against the same kernel builds nothing;
//! - **a signature** made outside the sandbox with the operator's Secure Boot
//!   db key, which never enters it;
//! - **a sandbox for the environment**, which fetches for its programs what
//!   the verified indexes name, as the image's does.
//!
//! What a recipe runs is not the module's to say: the build facility runs
//! the recipes of one closed list, [`crate::recipes`], each its commands
//! written there, and only in an [`Environment`], a type the image is not:
//! that stops a mistake, not a swap of the two trees, which a granted file
//! could make and review holds. The doors that make the
//! facility's grant are this crate's, the recipes alone call them, and the
//! owner table holds each recipe's `run` to the files of the module whose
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

use crate::rootfs::Rootfs;
use crate::sandbox::{Grant, Refusal, Sandbox};

/// Where a recipe's result came from ([`Facility::recipe`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Made {
    /// Kept by an earlier build under the same key.
    Kept,
    /// Built by this one, and kept for the next.
    Built,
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
/// -- and nor does a question of its own:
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

    /// Whether `environment` holds only what [`Facility::packages`] said it
    /// would: a package at another version, or one it did not name, is a
    /// result whose key leaves out what it was built with.
    ///
    /// # Errors
    ///
    /// [`Refusal`], naming the first package it did not name.
    fn holds_only(&self, environment: &Rootfs, named: &[Package]) -> Result<(), Refusal>;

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

    /// The sandbox an environment is built and used in: the image's, its
    /// programs fetched for from the verified indexes as the image's are.
    /// What a recipe runs there it runs under the facility's grant, through
    /// [`crate::recipes`]; what lays the environment is the package
    /// module's, through the dpkg step ([`crate::packages::Installation`]).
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
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use super::{Environment, Facility, Made, Package, Pinned};
    use crate::rootfs::Rootfs;
    use crate::sandbox::{Grant, Holder, Refusal, Sandbox};

    /// An environment's sandbox that runs what it is given and answers what
    /// it was asked, recording under whose grant.
    #[derive(Default)]
    struct Recording {
        ran: Mutex<Vec<(Holder, Vec<String>)>>,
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
    }

    /// A facility whose environment is that sandbox, and which gives
    /// nothing else.
    struct Giving(Recording);

    impl Facility for Giving {
        fn packages(&self, _: &[String]) -> Result<Vec<Package>, Refusal> {
            Err(Refusal("no index".to_owned()))
        }

        fn holds_only(&self, _: &Rootfs, _: &[Package]) -> Result<(), Refusal> {
            Err(Refusal("no index".to_owned()))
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
