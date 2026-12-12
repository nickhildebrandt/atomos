// SPDX-License-Identifier: Apache-2.0

//! The build facility ([decision 0056]): what a module that builds from
//! source is given besides the sandbox it runs the build in.
//!
//! A recipe -- the OpenZFS module first ([decision 0054]) -- needs five things
//! no other module does, and each is the engine's to give, because each
//! reaches what a module may not:
//!
//! - **an environment** to build in: the base image the build started from,
//!   never the image being built, so that nothing an earlier step put there
//!   reaches the result unkeyed; and what installing the build's own
//!   packages into it brings, by version and checksum, from the indexes the
//!   build verified -- what the result's key is made of;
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
    /// The SHA-256 of its `.deb` the index names, in hex; empty for a
    /// package of the base image that no index names any more.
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
    /// That key's fingerprint, forty hexadecimal digits: what atomos trusts,
    /// rather than whatever key arrives in the file.
    pub fingerprint: &'a str,
}

/// What the engine gives a module that builds from source ([decision 0056]).
///
/// [decision 0056]: ../../../docs/decisions/0056-the-build-sandbox-a-central-facility.md
pub trait Facility: Sync {
    /// The base image the build started from, before any step: what an
    /// environment is made from.
    ///
    /// # Errors
    ///
    /// [`Refusal`], where this build kept none.
    fn base(&self) -> Result<Rootfs, Refusal>;

    /// Every package of an environment that is `base` with `names`
    /// installed into it, as the indexes this build verified name each: the
    /// base's own at their versions, and what installing `names` brings at
    /// the version apt would choose. In the order of their names.
    ///
    /// # Errors
    ///
    /// [`Refusal`], naming a package no verified index names.
    fn packages(&self, base: &Rootfs, names: &[String]) -> Result<Vec<Package>, Refusal>;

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

    /// What an earlier build kept under `key`, if anything.
    fn built(&self, key: &[u8; 32]) -> Option<Rootfs>;

    /// Keep `result` under `key`, for the next build. Never fatal: a result
    /// that could not be kept is built again.
    fn keep(&self, key: &[u8; 32], result: &Rootfs);

    /// `module`, a kernel module, signed as the kernel's own `sign-file`
    /// signs one, with the operator's Secure Boot db key -- outside the
    /// sandbox, which the key never enters. `None` for a build without a db
    /// key: its UKI is not signed either (Q-164), and without Secure Boot
    /// Debian's kernel loads a module that is not, so the module stays as it
    /// was built.
    ///
    /// # Errors
    ///
    /// [`Refusal`], where the key cannot sign.
    fn sign_module(&self, module: &[u8]) -> Result<Option<Vec<u8>>, Refusal>;

    /// The sandbox an environment is built and used in: the image's, its
    /// programs fetched for from the verified indexes as the image's are.
    fn environment(&self) -> &dyn Sandbox;
}

#[cfg(test)]
mod tests {
    use super::Package;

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
