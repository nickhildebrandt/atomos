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
//!   the verified indexes name, as the image's does.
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
use crate::rootfs::Rootfs;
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

/// What the engine gives a module that builds from source ([decision 0056]).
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
        environment: (&[String], &[(crate::module::ModuleId, u64)]),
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

    /// The sandbox an environment is built and used in: the image's, its
    /// programs fetched for from the verified indexes as the image's are.
    /// What a recipe runs there it runs through [`run`](trait.Facility.html#method.run) and
    /// [`ask`](trait.Facility.html#method.ask), under the facility's grant; what lays the
    /// environment is the package module's.
    fn environment(&self) -> &dyn Sandbox;
}

impl dyn Facility + '_ {
    /// Run a recipe's fixed `commands` in `environment`, with `variables`,
    /// in [`Facility::environment`]: the build facility's door, under its
    /// grant (§15.11). The environment is what they left, as
    /// [`Sandbox::run`] leaves an image.
    ///
    /// # Errors
    ///
    /// As [`Sandbox::run`].
    pub fn run(
        &self,
        environment: &mut Rootfs,
        commands: &[Vec<String>],
        variables: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        self.environment().run(
            environment,
            &Grant::build_facility(commands.to_vec(), variables),
        )
    }

    /// Run `command` in `environment` and answer what it wrote on its
    /// standard output, as [`Sandbox::ask`] does: the build facility's
    /// door for a question asked of an environment, under its grant
    /// (§15.11).
    ///
    /// # Errors
    ///
    /// As [`Sandbox::ask`].
    pub fn ask(
        &self,
        environment: &mut Rootfs,
        command: &[String],
        variables: &BTreeMap<String, String>,
    ) -> Result<Vec<u8>, Refusal> {
        self.environment().ask(
            environment,
            &Grant::build_facility(vec![command.to_vec()], variables),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use super::{Facility, Lay, Made, Package, Pinned};
    use crate::rootfs::Rootfs;
    use crate::sandbox::{Grant, Holder, Refusal, Sandbox};

    /// An environment's sandbox that runs what it is given and answers what
    /// it was asked, recording under whose grant.
    #[derive(Default)]
    struct Environment {
        ran: Mutex<Vec<(Holder, Vec<String>)>>,
    }

    impl Sandbox for Environment {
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
    struct Giving(Environment);

    impl Facility for Giving {
        fn packages(&self, _: &[String]) -> Result<Vec<Package>, Refusal> {
            Err(Refusal("no index".to_owned()))
        }

        fn kept_environment(
            &self,
            _: (&[String], &[(crate::module::ModuleId, u64)]),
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
    /// under its grant. Technique: specification-based. Oracle:
    /// CONTRIBUTING §15.11 -- a recipe's commands, in the environment the
    /// facility gives.
    #[test]
    fn the_facility_s_door_runs_and_asks_in_its_environment_under_its_grant() {
        let giving = Giving(Environment::default());
        let facility: &dyn Facility = &giving;
        let mut environment = Rootfs::new();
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
