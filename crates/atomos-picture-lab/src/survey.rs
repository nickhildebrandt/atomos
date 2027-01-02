// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The survey: the corpus table written from the sources and the files
//! named one by one (roadmap M22.685; CONTRIBUTING section 5d rule 7, a
//! table of data a published source defines is generated from that
//! source). Each source is listed as its [`Listing`] says, at the version
//! it is pinned at, by the PDF lab's listings (`atomos_pdf_lab::survey`),
//! so that one fetcher reads every lab's sources; every file listed is
//! fetched and its SHA-256 and size taken from its bytes.
//!
//! - A tree or an archive gives its pictures and colour profiles, told by
//!   their names' ends ([`is_picture`]); a source of `files` gives every
//!   file it names.
//! - A file whose bytes were given already is one file: the first source in
//!   the table's order keeps it under its path, the purposes of every
//!   source that gave it are its purposes, and the copies are counted
//!   ([`Surveyed::repeated`]).
//! - A file that cannot be fetched is left out and said
//!   ([`Surveyed::unfetched`]); so is a file the corpus table cannot hold,
//!   with the reader's reason ([`Surveyed::refused`]).

use std::collections::BTreeMap;

use atomos_oci::fetch::Scheduler;
use atomos_pdf_lab::manifest::Digest;
use atomos_pdf_lab::survey::{Hosts, Listed, Published, archive_files, each_fetched, tree_files};
use atomos_tsv::Unwritable;

use crate::manifest::{Entry, Listing, Manifest, Source};

/// Why a survey stopped.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A source that could not be listed at all.
    #[error("a source could not be listed")]
    Listing(#[from] atomos_pdf_lab::survey::Error),
    /// A file the corpus table cannot be written with.
    #[error("a file the corpus table cannot hold")]
    Unwritable(#[from] Unwritable),
}

/// The ends of the names of the files a tree or an archive gives: the
/// picture formats of the picture library (the study imagelibrary section 4) and
/// the colour profiles.
pub const ENDS: [&str; 31] = [
    ".png", ".apng", ".jpg", ".jpeg", ".jfif", ".webp", ".gif", ".tif", ".tiff", ".jxl", ".avif",
    ".heic", ".heif", ".bmp", ".ico", ".cur", ".icc", ".icm", ".dng", ".cr2", ".cr3", ".nef",
    ".arw", ".orf", ".rw2", ".raf", ".pef", ".srw", ".exr", ".hdr", ".qoi",
];

/// What the survey found.
#[derive(Debug, Default)]
pub struct Surveyed {
    /// Every file, source by source in the table's order, each source's by
    /// name.
    pub entries: Vec<Entry>,
    /// The files that could not be fetched: where from, and why.
    pub unfetched: Vec<(String, String)>,
    /// The files the corpus table cannot hold: their paths, and why.
    pub refused: Vec<(String, String)>,
    /// How many files of each source were given already, by an earlier
    /// source or by itself.
    pub repeated: BTreeMap<String, usize>,
}

impl Surveyed {
    /// What the survey says of the files it left out and of those given
    /// already, a line each: each file that could not be had, with where
    /// from and why; each the table cannot hold, with why; and each
    /// source's count of files given already.
    #[must_use]
    pub fn said(&self) -> Vec<String> {
        let unfetched = self
            .unfetched
            .iter()
            .map(|(url, why)| format!("left out, as it could not be had: {url}: {why}"));
        let refused = self
            .refused
            .iter()
            .map(|(path, why)| format!("left out, as the table cannot hold it: {path}: {why}"));
        let repeated = self
            .repeated
            .iter()
            .map(|(source, count)| format!("{source}: {count} files given already, held once"));
        unfetched.chain(refused).chain(repeated).collect()
    }
}

/// Whether `name` is a picture's or a colour profile's, by its end, in any
/// case.
#[must_use]
pub fn is_picture(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    ENDS.iter().any(|end| lower.ends_with(end))
}

/// The files `source` lists, each fetched, and the files that could not
/// be.
fn listed(
    sources: &Manifest,
    source: &Source,
    scheduler: &Scheduler,
    hosts: &Hosts,
    unfetched: &mut Vec<(String, String)>,
) -> Result<Vec<Listed>, Error> {
    let fetcher = scheduler.fetcher();
    let published = Published {
        name: &source.name,
        home: &source.home,
        version: &source.version,
    };
    match &source.listing {
        Listing::Tree(path) => Ok(tree_files(published, path, &is_picture, &fetcher, hosts)?),
        Listing::Archive { url, beneath } => {
            let wanted = |name: &str| {
                is_picture(name)
                    && beneath
                        .as_ref()
                        .is_none_or(|path| name.starts_with(&format!("{path}/")))
            };
            Ok(archive_files(published, url, &wanted, &fetcher)?)
        }
        Listing::Files => {
            let files: Vec<(String, String)> = sources
                .named(&source.name)
                .map(|named| (named.name.clone(), named.origin.clone()))
                .collect();
            let taken = each_fetched((published, &files), &fetcher, None);
            unfetched.extend(taken.gone);
            Ok(taken.had)
        }
    }
}

/// Every source of `sources` listed through `scheduler` from `hosts`, each
/// file fetched and held once.
///
/// # Errors
///
/// [`Error`] for the first source that cannot be listed at all.
pub fn survey(sources: &Manifest, scheduler: &Scheduler, hosts: &Hosts) -> Result<Surveyed, Error> {
    let mut surveyed = Surveyed::default();
    let mut kept: BTreeMap<Digest, usize> = BTreeMap::new();
    for source in sources.sources() {
        let mut files = listed(sources, source, scheduler, hosts, &mut surveyed.unfetched)?;
        files.sort_by(|a, b| a.name.cmp(&b.name));
        for file in files {
            let digest = Digest::of(&file.bytes);
            if let Some(index) = kept.get(&digest) {
                surveyed.entries[*index]
                    .purposes
                    .extend(source.purposes.iter().copied());
                *surveyed.repeated.entry(source.name.clone()).or_default() += 1;
                continue;
            }
            let entry = Entry {
                path: format!("{}/{}", source.name, file.name),
                digest,
                size: u64::try_from(file.bytes.len()).unwrap_or(u64::MAX),
                origin: file.origin,
                member: file.member,
                purposes: source.purposes.clone(),
            };
            match sources.admits(&entry) {
                Ok(()) => {
                    kept.insert(digest, surveyed.entries.len());
                    surveyed.entries.push(entry);
                }
                Err(why) => surveyed.refused.push((entry.path, why.to_string())),
            }
        }
    }
    Ok(surveyed)
}

/// The corpus table of `entries`, as `corpus.tsv` holds it.
///
/// # Errors
///
/// [`Error::Unwritable`] where a column of an entry is empty or holds a
/// tab or a line's end, which [`Manifest::admits`] refuses before.
pub fn written(entries: &[Entry]) -> Result<String, Error> {
    let mut table = String::from(
        "# The picture corpus's files (roadmap M22.685), each by its SHA-256 and\n\
         # size, fetched from its origin by atomos_corpora::store.\n\
         # @generated by `cargo xtask picture-corpus update` (atomos_picture_lab::survey)\n\
         # from sources.tsv, files.tsv and the sources they name; never edited by hand.\n\
         # kind: data\n\
         # columns:\tpath\tsha256\tsize\torigin\tmember\tpurposes\n",
    );
    for entry in entries {
        table.push_str(&entry.row()?);
    }
    Ok(table)
}
