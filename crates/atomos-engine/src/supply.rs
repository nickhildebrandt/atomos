// SPDX-License-Identifier: Apache-2.0

//! What packages are installed from: the one supply chain, for a build and
//! for a root laid outside one ([`crate::environment`]).
//!
//! Debian's archive heard as an earlier build's record names it, as the
//! lock list names it, or as it is now ([`crate::lock::heard`]); the
//! indexes its verified release files name read, each held to its hash,
//! into a catalogue of every package ([`crate::index::read`]); and every
//! name asked for looked up in it before anything is installed, a typo
//! refused with every other one (Q-090). Everything after this --
//! choosing, fetching, laying, installing -- takes the catalogue and where
//! the files come from, and nothing else.

use std::time::SystemTime;

use atomos_config::warnings::Warning;
use atomos_modulekit::registry::Registry;

use crate::build::Error;
use crate::index::Catalogue;
use crate::lock::Locking;
use crate::plan::Plan;
use crate::progress::{self, Progress};
use crate::recorded::{Origin, Recorded};
use crate::store::{Cache, Unstored};
use crate::upstream::{self, Asked, Fetch};

/// The most a file fetched from the archive may be: the main suite's package
/// index is ten megabytes compressed.
const FETCHED_AT_MOST: u64 = 64 << 20;

/// What is installed: by a build's plan, or by name.
#[derive(Debug, Clone, Copy)]
pub enum Wanted<'a> {
    /// Every package each step of the plan names; nothing is asked of the
    /// archive where no step installs any.
    Plan(&'a Plan),
    /// These packages, into a root of Debian's essential and required ones,
    /// for what `asked` says.
    Named {
        /// The packages, by name.
        names: &'a [String],
        /// What asks for them, as a refusal names it: `the tools root of
        /// atomos journal verify`.
        asked: &'a str,
    },
}

impl Wanted<'_> {
    /// Whether anything is installed at all.
    fn installs(&self) -> bool {
        match self {
            Self::Plan(plan) => plan.installs(),
            Self::Named { .. } => true,
        }
    }

    /// The names `catalogue` does not have, each with where it was asked
    /// for.
    fn unknown(&self, catalogue: &Catalogue) -> Vec<crate::index::Unknown> {
        match self {
            Self::Plan(plan) => catalogue.unknown(plan.steps.iter().map(|planned| &planned.step)),
            Self::Named { names, asked } => {
                catalogue.unknown_named(names.iter().map(String::as_str), asked)
            }
        }
    }
}

/// What packages are installed from.
#[derive(Debug)]
pub struct Supply {
    /// What was heard of the archive: its answer and the state it is in.
    pub upstream: Asked,
    /// Where its indexes and packages are taken from.
    pub origin: Origin,
    /// What the verified indexes say of each package.
    pub catalogue: Catalogue,
    /// That the lock list is behind the archive (Q-372), where it is.
    pub behind: Option<Warning>,
    /// That the indexes could not be read, for what installs nothing.
    pub unread: Option<Warning>,
    /// What the store could not keep of the answer and of the indexes.
    pub unkept: Vec<Unstored>,
}

/// Where each stage of [`supplied`] is among its caller's stages.
#[derive(Debug, Clone, Copy)]
pub struct Stages {
    /// The archive's release files asked.
    pub release: usize,
    /// Its indexes read.
    pub indexes: usize,
}

/// What `wanted` is installed from: the archive heard as `taken` -- an
/// earlier build's record, the lock list -- says, or as it is now, from
/// `fetch`, and its indexes read; each a stage `progress` hears of, at
/// `at`.
///
/// # Errors
///
/// [`Error`]: an archive that cannot be had as the record or a lock list
/// held to names it, indexes that cannot be read where anything is
/// installed, and [`Error::Unknown`] for every name no index names.
pub fn supplied(
    taken: (Option<&Recorded>, Option<&Locking>),
    (registry, cache): (&Registry, &Cache),
    wanted: Wanted<'_>,
    fetch: Fetch<'_>,
    (progress, at): (&dyn Progress, Stages),
) -> Result<Supply, Error> {
    let (heard, origin, behind) = progress::stage(progress, at.release, || {
        crate::lock::heard(
            taken,
            (registry, cache),
            wanted.installs(),
            fetch,
            SystemTime::now(),
        )
    })?;
    // From where this takes what it installs: the archive, or the imports
    // of snapshot.debian.org a record's or a lock list's state is in.
    let taken = |url: &str| origin.fetch(url, fetch);
    let mut unkept: Vec<Unstored> = heard.unkept.into_iter().collect();
    let (catalogue, unread, index_unkept) = progress::stage(progress, at.indexes, || {
        catalogue((&heard.indexes, &heard.asked), cache, &taken, wanted)
    })?;
    unkept.extend(index_unkept);
    Ok(Supply {
        upstream: heard.asked,
        origin,
        catalogue,
        behind,
        unread,
        unkept,
    })
}

/// The archive's other files -- its release files, its indexes -- fetched
/// from `archive` up to a generous size: what is fetched is held to its
/// exact size afterwards, a release file to what one is, an index to what
/// its release file says.
pub(crate) fn files_from(
    archive: &atomos_oci::archive::Archive,
) -> impl Fn(&str) -> Result<Vec<u8>, upstream::Unfetched> + '_ {
    move |url: &str| {
        archive
            .fetch(url, FETCHED_AT_MOST)
            .map_err(upstream::Unfetched::from)
    }
}

/// What the programs get in place of a network (§15.5): each package a
/// verified index names, fetched for them from `archive` as a package of
/// its size: a large one over a connection of its own.
pub(crate) fn packages_from(
    archive: &atomos_oci::archive::Archive,
) -> impl Fn(&str, u64) -> Result<Vec<u8>, upstream::Unfetched> + Sync + '_ {
    move |url: &str, size: u64| {
        archive
            .fetch_package(url, size)
            .map_err(upstream::Unfetched::from)
    }
}

/// What the archive's indexes say of each package -- `indexes`, of the
/// archive as it was asked -- and whether every package `wanted` names is
/// one of them.
fn catalogue(
    (indexes, asked): (&[crate::index::Index], &Asked),
    cache: &Cache,
    fetch: Fetch<'_>,
    wanted: Wanted<'_>,
) -> Result<(Catalogue, Option<Warning>, Vec<Unstored>), Error> {
    let (catalogue, unkept) = match crate::index::read(indexes, cache, fetch) {
        Ok(read) => read,
        Err(error) => return unread(error.to_string(), wanted),
    };
    if catalogue.is_empty() {
        // Nothing to install from is the same end for what installs, by
        // whichever way it came about.
        if wanted.installs() {
            let unasked = match asked {
                Asked::Unknown { why, .. } => Some(why.as_str()),
                _ => None,
            };
            return unread(nothing_named(indexes.is_empty(), unasked), wanted);
        }
        return Ok((catalogue, None, unkept));
    }
    let unknown = wanted.unknown(&catalogue);
    if unknown.is_empty() {
        Ok((catalogue, None, unkept))
    } else {
        Err(Error::Unknown(unknown))
    }
}

/// Why indexes that were read named no package: there were none, because
/// the archive could not be asked or no module names one, or they named
/// none.
fn nothing_named(no_indexes: bool, unasked: Option<&str>) -> String {
    match (no_indexes, unasked) {
        (false, _) => "they name no package".to_owned(),
        (true, Some(why)) => {
            format!("the archive could not be asked, and no earlier build's answer is kept: {why}")
        }
        (true, None) => "no module names an archive to read them from".to_owned(),
    }
}

/// What indexes that could not be read come to: for what installs
/// packages, the end, since it could install none of them (§15.5) -- said
/// of a build, or of the root laid by name; for a plan that installs none,
/// a record without checksums and no rescue shell, said as a warning.
fn unread(
    why: String,
    wanted: Wanted<'_>,
) -> Result<(Catalogue, Option<Warning>, Vec<Unstored>), Error> {
    if let Wanted::Named { asked, .. } = wanted {
        return Err(Error::IndexesUnreadFor {
            asked: asked.to_owned(),
            why,
        });
    }
    if wanted.installs() {
        return Err(Error::IndexesUnread(why));
    }
    Ok((
        Catalogue::default(),
        Some(Warning::new(
            &atomos_config::warnings::INDEXES_UNREAD,
            format!(
                "the archive's package indexes could not be read ({why}): the record names no \
                 package's checksum, and no rescue shell was found in them"
            ),
        )),
        Vec::new(),
    ))
}

#[cfg(test)]
mod tests {
    use super::{Wanted, catalogue, nothing_named, unread};
    use crate::index::{Catalogue, Index};
    use crate::store::Cache;
    use crate::upstream::{Asked, Unfetched};

    #[test]
    fn indexes_not_read_end_what_installs_and_are_said_of_a_plan_that_does_not() {
        let installs = crate::plan::Plan { steps: Vec::new() };
        let Err(error) = unread(
            "the mirror timed out".to_owned(),
            Wanted::Named {
                names: &[],
                asked: "journalctl's root",
            },
        ) else {
            panic!("a root was laid without its indexes");
        };
        let said = error.to_string();
        assert!(
            said.contains("the mirror timed out")
                && said.contains("journalctl's root is laid only of packages")
                && !said.contains("a step"),
            "{said}"
        );
        let (catalogue, warning, unkept) =
            unread("the mirror timed out".to_owned(), Wanted::Plan(&installs)).expect("a warning");
        assert!(catalogue.is_empty() && unkept.is_empty());
        let warning = warning.expect("said");
        assert_eq!(warning.id(), "indexes-unread");
        assert!(
            warning.text.contains("the mirror timed out"),
            "{}",
            warning.text
        );
        // And why there was nothing to read, each way it comes about.
        assert_eq!(nothing_named(false, None), "they name no package");
        assert!(nothing_named(true, Some("refused")).ends_with("is kept: refused"));
        assert!(nothing_named(true, None).starts_with("no module names an archive"));
    }

    #[test]
    fn packages_named_always_install_and_each_unknown_one_says_what_asked_for_it() {
        let names = ["dash".to_owned(), "dahs".to_owned(), "dahs".to_owned()];
        let wanted = Wanted::Named {
            names: &names,
            asked: "the tools root",
        };
        assert!(wanted.installs());
        let index = format!(
            "Package: dash\nVersion: 1\nArchitecture: amd64\nFilename: pool/dash.deb\nSize: \
             1\nSHA256: {:064x}\n\n",
            0
        );
        let table = crate::index::derived(index.as_bytes()).expect("an index");
        let catalogue = Catalogue::of(std::str::from_utf8(&table).expect("text"), "http://archive")
            .expect("a catalogue");
        let unknown = wanted.unknown(&catalogue);
        assert_eq!(unknown.len(), 1, "each name once: {unknown:?}");
        assert_eq!(
            (unknown[0].name.as_str(), unknown[0].asked.as_str()),
            ("dahs", "the tools root")
        );
        assert_eq!(unknown[0].nearest, ["dash"]);
    }

    #[test]
    fn indexes_that_cannot_be_had_and_an_archive_that_named_none_end_what_installs() {
        let names = ["dash".to_owned()];
        let wanted = Wanted::Named {
            names: &names,
            asked: "the tools root",
        };
        let unserved = |url: &str| -> Result<Vec<u8>, Unfetched> {
            Err(Unfetched::Unrecorded {
                url: url.to_owned(),
            })
        };
        let index = Index {
            archive: "http://archive".to_owned(),
            dists: "http://archive/dists/trixie".to_owned(),
            path: "main/binary-amd64/Packages".to_owned(),
            sha256: format!("{:064x}", 1),
            size: 1,
            xz_sha256: format!("{:064x}", 2),
            xz_size: 1,
        };
        let Err(error) = catalogue(
            (std::slice::from_ref(&index), &Asked::Nothing),
            &Cache::none(),
            &unserved,
            wanted,
        ) else {
            panic!("a root was supplied without its index");
        };
        let said = error.to_string();
        assert!(
            said.contains("the tools root is laid only of packages"),
            "{said}"
        );
        // No index at all, and nothing said of why: no index names a package.
        let Err(error) = catalogue((&[], &Asked::Nothing), &Cache::none(), &unserved, wanted)
        else {
            panic!("a root was supplied from no index");
        };
        let said = error.to_string();
        assert!(said.contains("no module names an archive"), "{said}");
    }
}
