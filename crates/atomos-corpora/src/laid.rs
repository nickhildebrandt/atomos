// SPDX-License-Identifier: Apache-2.0

//! The corpora as the stage's preparation laid them, read offline: nothing
//! here fetches, so that a test that reads them asks no host, and runs in
//! a network of its own without a way out (CONTRIBUTING §5d rule 33). A
//! file not there is a failure that names the lay ([`Error::Unlaid`]), one
//! that is not the pinned file a failure that names its place to remove
//! ([`Error::Damaged`]) -- never a fetch and never a skip.

use std::ffi::OsString;
use std::path::Path;

use atomos_suites::Suites;

use crate::store::{Error, Pinned, Store};

/// The store as it was laid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Laid {
    store: Store,
}

impl Laid {
    /// The store laid in `root`.
    #[must_use]
    pub fn at(root: &Path) -> Self {
        Self {
            store: Store::at(root),
        }
    }

    /// The store `named` names: [`atomos_suites::VARIABLE`]'s value, as
    /// `std::env::var_os` reads it.
    ///
    /// # Errors
    ///
    /// [`Error::Unnamed`]: the variable is not set, or empty.
    pub fn named(named: Option<OsString>) -> Result<Self, Error> {
        named
            .filter(|named| !named.is_empty())
            .map(|named| Self::at(Path::new(&named)))
            .ok_or(Error::Unnamed)
    }

    /// The store the stage names its tests in [`atomos_suites::VARIABLE`],
    /// as this process's environment holds it ([`Laid::named`]).
    ///
    /// # Errors
    ///
    /// [`Error::Unnamed`]: the variable is not set, or empty.
    pub fn from_environment() -> Result<Self, Error> {
        Self::named(std::env::var_os(atomos_suites::VARIABLE))
    }

    /// Where it is.
    #[must_use]
    pub fn root(&self) -> &Path {
        self.store.root()
    }

    /// `pinned`'s bytes as they were laid, held to its size and digest.
    ///
    /// # Errors
    ///
    /// [`Error::Unlaid`] where its place holds nothing, which names the
    /// lay; [`Error::Damaged`] where what it holds is not the pinned file,
    /// which names the place to remove; [`Error::File`] where its place
    /// cannot be read.
    pub fn read(&self, pinned: &Pinned) -> Result<Vec<u8>, Error> {
        self.store.read(pinned).map_err(|error| match error {
            Error::File { source, .. } if source.kind() == std::io::ErrorKind::NotFound => {
                Error::Unlaid {
                    name: pinned.name.clone(),
                    store: self.root().to_owned(),
                }
            }
            Error::Mismatch {
                name,
                size,
                found,
                expected_size,
                expected,
            } => Error::Damaged {
                name,
                place: self.store.place(&pinned.sha256),
                size,
                found,
                expected_size,
                expected,
            },
            other => other,
        })
    }

    /// The archive of the collection `name` at the version `suites` pins,
    /// as laid.
    ///
    /// # Errors
    ///
    /// [`Error::Unpinned`] where `suites` has no row of that name; else as
    /// [`Laid::read`].
    pub fn suite(&self, suites: &Suites, name: &str) -> Result<Vec<u8>, Error> {
        let suite = suites
            .named(name)
            .ok_or_else(|| Error::Unpinned(name.to_owned()))?;
        self.read(&Pinned::from(suite))
    }
}

/// The archive of the collection `name` at the version the crate's table
/// pins, from the store `named` names -- [`atomos_suites::VARIABLE`]'s value, as
/// `std::env::var_os` reads it: what a test of a collection reads.
///
/// # Errors
///
/// [`Error::Table`] where the table cannot be read, [`Error::Unnamed`]
/// where no store is named; else as [`Laid::suite`].
pub fn pinned(name: &str, named: Option<OsString>) -> Result<Vec<u8>, Error> {
    let suites = Suites::pinned().map_err(Error::Table)?;
    Laid::named(named)?.suite(&suites, name)
}
