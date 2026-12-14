// SPDX-License-Identifier: Apache-2.0

//! A scan, from the bills of materials to its report, in the steps a
//! command shows: the bills read ([`Scanned::read`]), the feeds taken of
//! the source packages they hold ([`packages`],
//! [`crate::fetch::Keeper::feeds`]), what affects each image matched
//! ([`matched`]), NVD's assessments of what was found taken
//! ([`wanted`], [`crate::fetch::Keeper::assessments`]), and the report
//! made of all of it ([`reported`]).

use std::collections::{BTreeMap, BTreeSet};

use crate::bill::{self, Bill};
use crate::feeds::nvd::Assessment;
use crate::fetch::{Feeds, Taken};
use crate::finding::Vulnerability;
use crate::matching::{self, Subjects};
use crate::report::{Counts, Described, Image, Report};

/// OSV's ecosystem of the Debian atomos builds on: whose records a scan
/// takes where no bill names a release, there being nothing of Debian's in
/// any to match.
pub const ECOSYSTEM: &str = "Debian:13";

/// An image's bill of materials, read, and what it gives a scan to match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scanned {
    /// The bill, as it was named.
    pub named: String,
    /// The bill.
    pub bill: Bill,
    /// What it gives a scan to match.
    pub subjects: Subjects,
}

/// Why a bill of materials cannot be scanned.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It does not read.
    #[error("{named} is no bill of materials a scan reads")]
    Bill {
        /// The bill, as it was named.
        named: String,
        /// Its reader's error.
        #[source]
        error: bill::Error,
    },
    /// Its packages cannot be matched.
    #[error("{named} cannot be scanned")]
    Matching {
        /// The bill, as it was named.
        named: String,
        /// Why.
        #[source]
        error: matching::Error,
    },
}

impl Scanned {
    /// The bill `input`, named `named`, read and its subjects found.
    ///
    /// # Errors
    ///
    /// [`Error`], for a document that is no bill of materials, or one of
    /// packages that cannot be matched.
    pub fn read(named: &str, input: &[u8]) -> Result<Self, Error> {
        let bill = bill::read(input).map_err(|error| Error::Bill {
            named: named.to_owned(),
            error,
        })?;
        let subjects = matching::subjects(&bill).map_err(|error| Error::Matching {
            named: named.to_owned(),
            error,
        })?;
        Ok(Self {
            named: named.to_owned(),
            bill,
            subjects,
        })
    }
}

/// The ecosystem whose OSV records a scan of `scanned` takes: the release
/// its bills name, or [`ECOSYSTEM`] where none names one.
#[must_use]
pub fn ecosystem(scanned: &[Scanned]) -> String {
    scanned
        .iter()
        .find_map(|one| one.subjects.release.as_ref())
        .map_or_else(|| ECOSYSTEM.to_owned(), |(_, ecosystem)| ecosystem.clone())
}

/// Every source package `scanned` hold, by name: what is read of the
/// tracker's export and OSV's archive.
#[must_use]
pub fn packages(scanned: &[Scanned]) -> BTreeSet<String> {
    scanned
        .iter()
        .flat_map(|one| &one.subjects.subjects)
        .map(|subject| subject.name.clone())
        .collect()
}

/// What affects each of `scanned`, by the tracker's and OSV's records of
/// `feeds`: one list for each, in its order.
#[must_use]
pub fn matched(scanned: &[Scanned], feeds: &Feeds) -> Vec<Vec<Vulnerability>> {
    scanned
        .iter()
        .map(|one| match &one.subjects.release {
            Some((codename, ecosystem)) => matching::affected(
                &one.subjects.subjects,
                (codename, ecosystem),
                &feeds.tracker,
                &feeds.records,
            ),
            None => Vec::new(),
        })
        .collect()
}

/// The CVEs among `found`, and the years of NVD's feeds that assess them.
#[must_use]
pub fn wanted(found: &[Vec<Vulnerability>]) -> (BTreeSet<String>, BTreeSet<u16>) {
    let every: Vec<Vulnerability> = found.iter().flatten().cloned().collect();
    let ids = every
        .iter()
        .map(|vulnerability| vulnerability.id.clone())
        .filter(|id| id.starts_with("CVE-"))
        .collect();
    (ids, matching::years(&every))
}

/// The report of `scanned`, each with what was `found` of it -- told what
/// NVD's `assessments` and the rest of `feeds` say of it -- naming every
/// feed taken: `feeds`' and NVD's `assessing`.
#[must_use]
pub fn reported(
    scanned: &[Scanned],
    found: Vec<Vec<Vulnerability>>,
    (assessments, assessing): (&BTreeMap<String, Vec<Assessment>>, &[Taken]),
    feeds: &Feeds,
) -> Report {
    let images = scanned
        .iter()
        .zip(found)
        .map(|(one, mut vulnerabilities)| {
            matching::enrich(
                &mut vulnerabilities,
                assessments,
                &feeds.catalogue,
                &feeds.scores,
            );
            Image {
                bill_of_materials: one.named.clone(),
                image: one.bill.subject.as_ref().map(|subject| Described {
                    name: subject.name.clone(),
                    sha256: subject.sha256.clone(),
                }),
                release: one
                    .subjects
                    .release
                    .as_ref()
                    .map(|(codename, _)| codename.clone()),
                assessed: one.subjects.subjects.len(),
                counts: Counts::of(&vulnerabilities),
                vulnerabilities,
                unassessed: one.subjects.unassessed.clone(),
            }
        })
        .collect();
    Report {
        feeds: feeds
            .taken
            .iter()
            .chain(assessing)
            .map(|taken| taken.kept.clone())
            .collect(),
        images,
    }
}
