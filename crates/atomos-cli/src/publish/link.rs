// SPDX-License-Identifier: Apache-2.0

//! The way `atomos publish` reaches a machine (decision 0098): two
//! conversations, one with its report and one with its free slot's writer,
//! each admitted as an administrator's for this machine alone. What carries
//! them is the machine's receiver, over mutual TLS ([`super::receiver`]);
//! the tests stand a machine of their own behind this seam.

use std::io::Read;

use anyhow::{Context as _, Error};
use atomos_update::manifest::Part;
use atomos_update::push::{Files, OnQuorum, Verdict};

use super::store::Store;

/// A machine, reached.
pub(crate) trait Link {
    /// What the machine says of itself: its report, as it wrote it.
    ///
    /// # Errors
    ///
    /// The machine could not be reached, or said nothing.
    fn report(&self) -> Result<Vec<u8>, Error>;

    /// `files` handed to the machine's writer of its free slot, as it asks
    /// for each, until it says what it did.
    ///
    /// # Errors
    ///
    /// The machine could not be reached, or the connection ended before the
    /// writer said what it did.
    fn push(&self, files: &dyn Files) -> Result<Verdict, Error>;
}

/// A version kept in a [`Store`], under the manifest signed for this push,
/// and the approvals of the velocity brake kept beside (decision 0097).
pub(crate) struct Kept<'a> {
    /// The store.
    pub(crate) store: &'a Store,
    /// The version.
    pub(crate) version: &'a str,
    /// Its manifest, as signed.
    pub(crate) signed: Vec<u8>,
    /// The administrator's word on a cluster's quorum (roadmap M5.244).
    pub(crate) on_quorum: OnQuorum,
}

impl Files for Kept<'_> {
    fn version(&self) -> &str {
        self.version
    }

    fn manifest(&self) -> &[u8] {
        &self.signed
    }

    fn part(&self, part: Part) -> Result<Box<dyn Read>, std::io::Error> {
        let file = std::fs::File::open(self.store.part(self.version, part))?;
        Ok(Box::new(file))
    }

    fn approval(&self, statement: &[u8; 32]) -> Option<Vec<u8>> {
        let file = atomos_update::source::Request::Approval {
            statement: *statement,
        }
        .file();
        std::fs::read(self.store.root().join(file)).ok()
    }

    fn on_quorum(&self) -> OnQuorum {
        self.on_quorum
    }
}

/// The report the machine at `link` says, read.
///
/// # Errors
///
/// The machine could not be reached, or what it said is no report.
pub(crate) fn reported(link: &dyn Link) -> Result<atomos_update::report::Report, Error> {
    let said = link.report()?;
    atomos_update::report::read(&said).context("reading the machine's report")
}
