// SPDX-License-Identifier: Apache-2.0

//! A scan, from the bills of materials to its report, in the steps a
//! command shows: the bills read ([`Scanned::read`]) -- each as atomos's
//! where the record of the build that wrote it names its digest, and else
//! as a third party's -- with what the suppliers of their copies declare
//! and state joined ([`Scanned::supplied`]), the feeds taken of the source
//! packages, the crates and the modules of Go's they hold ([`packages`],
//! [`crates`], [`modules`], [`crate::fetch::Keeper::feeds`]), what affects
//! each image matched ([`matched`]), NVD's assessments of what was found
//! taken ([`wanted`], [`crate::fetch::Keeper::assessments`]), Google's
//! releases of Chromium taken where an image holds a browser
//! ([`holds_a_browser`], [`crate::fetch::Keeper::releases`]), and the
//! report made of all of it ([`reported`]).

use std::collections::{BTreeMap, BTreeSet};

use atomos_security_documents::cyclonedx::{self, Document};
use atomos_security_documents::evidence::{Digest, Writer};

use crate::browser;
use crate::feeds::nvd::Assessment;
use crate::fetch::{Feeds, Releases, Taken};
use crate::finding::{Findings, Vulnerability};
use crate::matching::{self, Reason, Subjects, Unassessed};
use crate::report::{Assessed, Counts, Described, Image, Report};
use crate::supplied::{self, Found, Joined, Subject};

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
    pub bill: Document,
    /// What it gives a scan to match: what atomos measured, and the crates
    /// the suppliers of its copies declare.
    pub subjects: Subjects,
    /// What the suppliers of its copies declare and state, joined
    /// ([`Self::supplied`]).
    pub supplied: Joined,
}

atomos_error::error! {
    /// Why a bill of materials cannot be scanned.
    #[derive(Debug)]
    pub enum Error {
        /// It does not read: none of it counts, its statements on
        /// vulnerabilities neither, and its reader's error names why -- a
        /// member CycloneDX requires that it lacks among them (decision 0281,
        /// R2 as amended).
        #[error("{named} is no bill of materials a scan reads, and none of its statements counted")]
        Bill {
            /// The bill, as it was named.
            named: String,
            /// Its reader's error.
            #[source]
            error: cyclonedx::Error,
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
}

impl Scanned {
    /// The bill `input`, named `named`, read and its subjects found: as
    /// atomos's where its digest is among `written`, the bills the record
    /// of the build beside it names as written by that build, and else as a
    /// third party's, atomos's namespace stripped from it -- no longer on
    /// the word of whoever hands it over (decision 0281, R2; roadmap
    /// M4.105). The pair a build left is checked as a pair; who wrote it is
    /// a signature's to prove (roadmap M4.111).
    ///
    /// # Errors
    ///
    /// [`Error`], for a document that is no bill of materials, or one of
    /// packages that cannot be matched.
    pub fn read(named: &str, input: &[u8], written: &BTreeSet<Digest>) -> Result<Self, Error> {
        let bill = cyclonedx::read(input)
            .and_then(|read| {
                let writer = if written.contains(&read.sha256()) {
                    Writer::Atomos
                } else {
                    Writer::ThirdParty
                };
                read.attributed(writer)
            })
            .map_err(|error| Error::Bill {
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
            supplied: Joined::default(),
        })
    }

    /// The copies its bill refers to documents from ([`Subject::of`]).
    #[must_use]
    pub fn copies(&self) -> Vec<Subject> {
        Subject::of(&self.bill)
    }

    /// The same, with what the suppliers of its copies declare and state
    /// joined, each document as `found` holds it by its digest: the crates
    /// they declare among those it matches, each declared by its copy's
    /// document -- one the image's programs are built from too is one crate,
    /// measured and declared, each origin named apart.
    #[must_use]
    pub fn supplied(mut self, found: &BTreeMap<Digest, Found>) -> Self {
        let joined = supplied::joined(&self.copies(), found);
        for declared in &joined.crates {
            match self
                .subjects
                .crates
                .iter_mut()
                .find(|held| (&held.name, &held.version) == (&declared.name, &declared.version))
            {
                // One crate, measured and declared: both origins named,
                // each apart.
                Some(held) => held.declared_by.extend(declared.declared_by.clone()),
                None => self.subjects.crates.push(declared.clone()),
            }
        }
        self.subjects.crates.sort();
        self.supplied = joined;
        self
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
/// tracker's export and OSV's archive of the release.
#[must_use]
pub fn packages(scanned: &[Scanned]) -> BTreeSet<String> {
    scanned
        .iter()
        .flat_map(|one| &one.subjects.subjects)
        .map(|subject| subject.name.clone())
        .collect()
}

/// Every crate `scanned` hold, by name: what is read of OSV's archive of
/// `crates.io`.
#[must_use]
pub fn crates(scanned: &[Scanned]) -> BTreeSet<String> {
    scanned
        .iter()
        .flat_map(|one| &one.subjects.crates)
        .map(|held| held.name.clone())
        .collect()
}

/// Every module of Go's `scanned` hold, by its path as OSV's records name
/// it -- a fork's upstream's: what is read of OSV's archive of `Go`.
#[must_use]
pub fn modules(scanned: &[Scanned]) -> BTreeSet<String> {
    scanned
        .iter()
        .flat_map(|one| &one.subjects.modules)
        .map(|held| held.path.clone())
        .collect()
}

/// Whether any of `scanned` holds a browser ([`browser::held`]): what Google's
/// listing of releases is taken for. A scan of images that hold none names
/// no listing, and a scan made again from its report takes none.
#[must_use]
pub fn holds_a_browser(scanned: &[Scanned]) -> bool {
    scanned
        .iter()
        .any(|one| !browser::held(&one.subjects.subjects).is_empty())
}

/// What affects each of `scanned`, by the tracker's and OSV's records of
/// `feeds`: the findings of each, in its order -- its Debian packages'
/// vulnerabilities, then its crates', then its modules of Go's, and its
/// crates' advisories of maintenance.
#[must_use]
pub fn matched(scanned: &[Scanned], feeds: &Feeds) -> Vec<Findings> {
    scanned
        .iter()
        .map(|one| {
            let mut vulnerabilities = match &one.subjects.release {
                Some((codename, ecosystem)) => matching::affected(
                    &one.subjects.subjects,
                    (codename, ecosystem),
                    &feeds.tracker,
                    &feeds.records,
                ),
                None => Vec::new(),
            };
            let crates = matching::crates(&one.subjects.crates, &feeds.crates);
            vulnerabilities.extend(crates.vulnerabilities);
            vulnerabilities.extend(matching::modules(&one.subjects.modules, &feeds.modules));
            Findings {
                vulnerabilities,
                maintenance: crates.maintenance,
            }
        })
        .collect()
}

/// The CVEs among the vulnerabilities `found`, and the years of NVD's feeds
/// that assess them: an advisory of maintenance is rated by nothing.
#[must_use]
pub fn wanted(found: &[Findings]) -> (BTreeSet<String>, BTreeSet<u16>) {
    let every: Vec<Vulnerability> = found
        .iter()
        .flat_map(|findings| &findings.vulnerabilities)
        .cloned()
        .collect();
    let ids = every
        .iter()
        .map(|vulnerability| vulnerability.id.clone())
        .filter(|id| id.starts_with("CVE-"))
        .collect();
    (ids, matching::years(&every))
}

/// The report of `scanned`, each with what was `found` of it -- told what
/// NVD's `assessments` and the rest of `feeds` say of it, and how far each
/// browser it holds is behind Google's `releases`, where they were taken --
/// naming every feed taken: `feeds`', NVD's `assessing` and the releases'.
/// A browser with no releases taken to hold it to is not assessed.
#[must_use]
pub fn reported(
    scanned: &[Scanned],
    found: Vec<Findings>,
    (assessments, assessing): (&BTreeMap<String, Vec<Assessment>>, &[Taken]),
    feeds: &Feeds,
    releases: Option<&Releases>,
) -> Report {
    let images = scanned
        .iter()
        .zip(found)
        .map(|(one, found)| {
            let Findings {
                mut vulnerabilities,
                maintenance,
            } = found;
            matching::enrich(
                &mut vulnerabilities,
                assessments,
                &feeds.catalogue,
                &feeds.scores,
            );
            supplied::stated(&mut vulnerabilities, &one.supplied.statements);
            let mut unassessed = one.subjects.unassessed.clone();
            let mut browsers = Vec::new();
            for (held, subject) in browser::held(&one.subjects.subjects) {
                let lag = match releases {
                    Some(releases) => fetched_on(&releases.taken)
                        .ok_or_else(|| {
                            not_held(subject, "the day its listing was fetched is unsaid")
                        })
                        .and_then(|day| {
                            browser::lag(held, subject, &releases.listed, &vulnerabilities, day)
                        }),
                    None => Err(not_held(subject, "its maker's releases were not taken")),
                };
                match lag {
                    Ok(lag) => browsers.push(lag),
                    Err(not) => unassessed.push(not),
                }
            }
            Image {
                bill_of_materials: one.named.clone(),
                image: one.bill.subject.as_ref().map(|subject| Described {
                    name: subject.name.clone(),
                    sha256: subject.sha256().map(str::to_owned),
                }),
                release: one
                    .subjects
                    .release
                    .as_ref()
                    .map(|(codename, _)| codename.clone()),
                assessed: Assessed {
                    source_packages: one.subjects.subjects.len(),
                    crates: one.subjects.crates.len(),
                    go_modules: one.subjects.modules.len(),
                },
                counts: Counts::of(&vulnerabilities),
                vulnerabilities,
                maintenance,
                unassessed,
                supplied: one.supplied.unassessed.clone(),
                analysed: one.supplied.analysed.clone(),
                browsers,
            }
        })
        .collect();
    Report {
        feeds: feeds
            .taken
            .iter()
            .chain(assessing)
            .chain(releases.map(|releases| &releases.taken))
            .map(|taken| taken.kept.clone())
            .collect(),
        images,
    }
}

/// The day, in UTC, `taken` was fetched on: what a browser's lag is of.
fn fetched_on(taken: &Taken) -> Option<jiff::civil::Date> {
    let moment = crate::feeds::instant(&taken.kept.fetched)?;
    let at = jiff::Timestamp::try_from(moment).ok()?;
    Some(at.to_zoned_datetime(jiff::tz::TimeZone::UTC).date())
}

/// That the browser `subject` holds could not be held to its maker's
/// releases, and `why`.
fn not_held(subject: &matching::Subject, why: &str) -> Unassessed {
    Unassessed {
        component: subject.name.clone(),
        reason: Reason::NoFeed,
        why: format!("a browser whose maker's releases it is held to: {why}"),
    }
}
