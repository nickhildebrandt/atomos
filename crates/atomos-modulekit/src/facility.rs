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
//!   on, in the step store ([`Facility::built`]), so that a second build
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

use crate::rootfs::Rootfs;
use crate::sandbox::{Refusal, Sandbox};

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

    /// What an earlier build kept under `key`, if anything. A module asks
    /// through [`recipe`], which times it.
    fn built(&self, key: &[u8; 32]) -> Option<Rootfs>;

    /// Keep `result` under `key`, for the next build. Never fatal: a result
    /// that could not be kept is built again. A module keeps through
    /// [`recipe`], which times it.
    fn keep(&self, key: &[u8; 32], result: &Rootfs);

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
    fn environment(&self) -> &dyn Sandbox;
}

/// Where a recipe's result came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Made {
    /// An earlier build kept it under the key.
    Kept,
    /// This build made it, and kept it for the next.
    Built,
}

/// A recipe's result: what an earlier build kept under `key`, or else what
/// `build` makes, kept under `key` for the next build. The one way a module
/// builds from source or takes what was built, so that every recipe is
/// timed alike: the whole of it is the `recipe` span of a command's
/// timeline (`ATOMOS_TIMINGS`, roadmap M15.49), whatever module asks.
///
/// # Errors
///
/// `build`'s, where nothing was kept and it failed.
pub fn recipe<E>(
    facility: &dyn Facility,
    key: &[u8; 32],
    build: impl FnOnce() -> Result<Rootfs, E>,
) -> Result<(Rootfs, Made), E> {
    let _recipe = tracing::info_span!("recipe").entered();
    if let Some(kept) = facility.built(key) {
        return Ok((kept, Made::Kept));
    }
    let made = build()?;
    facility.keep(key, &made);
    Ok((made, Made::Built))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex, PoisonError};

    use super::{Facility, Made, Package, Pinned, recipe};
    use crate::rootfs::Rootfs;
    use crate::sandbox::{Refusal, Sandbox};

    /// What happened, in order: the spans entered and left, and what the
    /// facility and the build were asked.
    #[derive(Default)]
    struct Said(Mutex<Vec<String>>);

    impl Said {
        fn push(&self, what: impl Into<String>) {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(what.into());
        }

        fn taken(&self) -> Vec<String> {
            std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
        }
    }

    /// A facility that keeps the keys it is given, and says what it was
    /// asked.
    struct Kept {
        /// The keys kept.
        kept: Mutex<Vec<[u8; 32]>>,
        /// Where it says what it was asked.
        said: Arc<Said>,
    }

    impl Sandbox for Kept {
        fn run(
            &self,
            _: &mut Rootfs,
            _: &[Vec<String>],
            _: &BTreeMap<String, String>,
        ) -> Result<(), Refusal> {
            Err(Refusal("no recipe here runs anything".to_owned()))
        }
    }

    impl Facility for Kept {
        fn packages(&self, _: &[String]) -> Result<Vec<Package>, Refusal> {
            Ok(Vec::new())
        }

        fn holds_only(&self, _: &Rootfs, _: &[Package]) -> Result<(), Refusal> {
            Ok(())
        }

        fn source(&self, _: &Pinned<'_>) -> Result<Vec<u8>, Refusal> {
            Ok(Vec::new())
        }

        fn built(&self, key: &[u8; 32]) -> Option<Rootfs> {
            self.said.push("built");
            self.kept
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains(key)
                .then(Rootfs::new)
        }

        fn keep(&self, key: &[u8; 32], _: &Rootfs) {
            self.said.push("keep");
            self.kept
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(*key);
        }

        fn sign_module(&self, module: &[u8]) -> Result<Vec<u8>, Refusal> {
            Ok(module.to_vec())
        }

        fn environment(&self) -> &dyn Sandbox {
            self
        }
    }

    /// Spans as a timeline is made of them: each entered and left, by
    /// name.
    struct Spans {
        /// The spans' names, by their identifiers less one.
        names: Mutex<Vec<&'static str>>,
        /// Where it says them.
        said: Arc<Said>,
    }

    impl Spans {
        fn named(&self, id: &tracing::span::Id) -> &'static str {
            let names = self.names.lock().unwrap_or_else(PoisonError::into_inner);
            usize::try_from(id.into_u64() - 1)
                .ok()
                .and_then(|index| names.get(index).copied())
                .unwrap_or("unknown")
        }
    }

    impl tracing::Subscriber for Spans {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            let mut names = self.names.lock().unwrap_or_else(PoisonError::into_inner);
            names.push(span.metadata().name());
            tracing::span::Id::from_u64(u64::try_from(names.len()).unwrap_or(u64::MAX))
        }

        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

        fn event(&self, _: &tracing::Event<'_>) {}

        fn enter(&self, id: &tracing::span::Id) {
            self.said.push(format!("enter {}", self.named(id)));
        }

        fn exit(&self, id: &tracing::span::Id) {
            self.said.push(format!("exit {}", self.named(id)));
        }
    }

    #[test]
    fn a_recipe_is_built_once_kept_and_taken_and_timed_whole_either_way() {
        // Technique: state transition -- nothing kept, then kept -- and a
        // build that fails where nothing is kept. Oracle: decision 0056's
        // place to keep a result (built once, taken after; a failure kept
        // nowhere), and the timeline's `recipe` span around the whole of
        // each, whatever module asks (roadmap M15.49).
        let said = Arc::new(Said::default());
        let facility = Kept {
            kept: Mutex::new(Vec::new()),
            said: Arc::clone(&said),
        };
        let spans = Spans {
            names: Mutex::new(Vec::new()),
            said: Arc::clone(&said),
        };
        tracing::subscriber::with_default(spans, || {
            let built = recipe::<Refusal>(&facility, &[1; 32], || {
                said.push("build");
                Ok(Rootfs::new())
            });
            assert_eq!(
                built.map(|(_, made)| made).map_err(|refusal| refusal.0),
                Ok(Made::Built)
            );
            assert_eq!(
                said.taken(),
                ["enter recipe", "built", "build", "keep", "exit recipe"]
            );
            let taken = recipe::<Refusal>(&facility, &[1; 32], || {
                said.push("build");
                Ok(Rootfs::new())
            });
            assert_eq!(
                taken.map(|(_, made)| made).map_err(|refusal| refusal.0),
                Ok(Made::Kept)
            );
            assert_eq!(said.taken(), ["enter recipe", "built", "exit recipe"]);
            let failed = recipe(&facility, &[2; 32], || {
                said.push("build");
                Err(Refusal("the compiler failed".to_owned()))
            });
            assert_eq!(
                failed.map(|(_, made)| made).map_err(|refusal| refusal.0),
                Err("the compiler failed".to_owned())
            );
            assert_eq!(
                said.taken(),
                ["enter recipe", "built", "build", "exit recipe"]
            );
        });
        assert_eq!(
            *facility.kept.lock().unwrap_or_else(PoisonError::into_inner),
            [[1; 32]],
            "a failed build keeps nothing"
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
