// SPDX-License-Identifier: Apache-2.0

//! The survey: the corpus table written from the sources table (decision
//! 0254 section 8, roadmap M22.193; CONTRIBUTING section 5d rule 7, a
//! table of data a published source defines is generated from that
//! source). Each source is listed as its [`Listing`] says, at the version
//! it is pinned at; every file listed is fetched and its SHA-256 and size
//! taken from its bytes, and where it is fetched from is written beside
//! them.
//!
//! - A file whose bytes were given already -- hayro copies pdf.js's,
//!   PDFBox's and PDFium's test files -- is one file: the first source in
//!   the table's order keeps it under its path, the gates of every source
//!   that gave it are its gates, and the copies are counted
//!   ([`Surveyed::repeated`]).
//! - A file a link or hayro's manifest names -- whose URL the source's
//!   pinned tree or manifest gives -- that the former table pinned under
//!   the same path and origin, and whose bytes the store holds at the
//!   SHA-256 and size it pinned, is taken over as it stands, its server not
//!   asked again ([`Kept`], [`Surveyed::kept`]): a survey asks only for
//!   what is new, missing or changed, and is no reason for a server's
//!   refusal (2026-12-30: the Internet Archive answered the build machines
//!   429 after a survey had asked it for every linked file again). A
//!   publisher's page, pinned by a date its URL does not carry, is asked
//!   again each time; so is a file a source gives that an earlier source
//!   gave first, which the table holds under the earlier path; and a laid
//!   file that is not the table's is said ([`Surveyed::damaged`]) and its
//!   file asked again.
//! - A file that cannot be fetched -- a `.link` whose server is gone -- is
//!   left out and said ([`Surveyed::unfetched`]); so is a file the corpus
//!   table cannot hold -- an empty one, a name with a tab -- with the
//!   reader's reason ([`Surveyed::refused`]).
//! - The fuzz targets' seeds ([`Gate::Seed`]) are the [`SEEDS`] files of
//!   at most [`SEED_MOST_BYTES`] bytes, of terms that let a file be
//!   committed, that [`SEED_SEED`] chooses: small, so that every seed is
//!   read within the replay's budget; and committable as they are -- a
//!   file the repository would read as a text with letters beyond ASCII
//!   (UTF-8 with no NUL byte, CONTRIBUTING section 1) is no seed, as a
//!   corpus file is never rewritten.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use atomos_archive_decoder::Decoder;
use atomos_archive_methods::Gzip;
use atomos_corpora::store::{ASKING, MOST_ARCHIVE_BYTES, Packing, Store, unpacking};
use atomos_oci::fetch::{Fetcher, Scheduler};
use atomos_uri::percent::{self, Bare};

use crate::manifest::{Digest, Entry, Gate, Listing, Manifest, Source, is_pdf_name, order_key};

/// How many files are the fuzz targets' seeds.
pub const SEEDS: usize = 32;

/// The largest a seed may be.
pub const SEED_MOST_BYTES: u64 = 16 << 10;

/// The seed the seeds are chosen by: the day the survey was made,
/// 2026-12-24, written as a number.
pub const SEED_SEED: u64 = 20_261_224;

/// The most bytes a file fetched by itself may have.
pub const MOST_FILE_BYTES: u64 = 1 << 30;

/// The hosts the survey asks: GitHub's archives and raw files, and hayro's
/// asset host -- another host's, in place of each, for a test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hosts {
    /// Where a GitHub repository's tree at a commit is had as a tar archive
    /// packed with gzip: `<codeload>/<owner>/<repository>/tar.gz/<commit>`.
    pub codeload: String,
    /// Where a file of it is had by itself:
    /// `<raw>/<owner>/<repository>/<commit>/<path>`.
    pub raw: String,
    /// Where hayro keeps the test files it does not carry:
    /// `<hayro>/<kind>/<name>.pdf`.
    pub hayro: String,
}

impl Hosts {
    /// The hosts the corpus is published on.
    #[must_use]
    pub fn published() -> Self {
        Self {
            codeload: "https://codeload.github.com".to_owned(),
            raw: "https://raw.githubusercontent.com".to_owned(),
            hayro: "https://hayro-assets.dev".to_owned(),
        }
    }
}

/// What the survey found.
#[derive(Debug, Default)]
pub struct Surveyed {
    /// Every file, source by source in the table's order, each source's by
    /// path.
    pub entries: Vec<Entry>,
    /// The files that could not be fetched: where from, and why.
    pub unfetched: Vec<(String, String)>,
    /// The files the corpus table cannot hold: their paths, and why.
    pub refused: Vec<(String, String)>,
    /// How many files of each source were given already, by an earlier
    /// source or by itself.
    pub repeated: BTreeMap<String, usize>,
    /// How many files were taken over from the former table, their bytes
    /// the store's ([`Kept`]).
    pub kept: usize,
    /// The files of the former table laid in the store that are not the
    /// table's, by path, and why: each asked again.
    pub damaged: Vec<(String, String)>,
}

/// The rows of a former table a survey takes over as they stand, where the
/// store holds their files whole: see the [module](self).
#[derive(Debug)]
pub struct Kept<'a> {
    /// The former table's rows, by path and origin.
    rows: BTreeMap<(&'a str, &'a str), &'a Entry>,
    /// Where their files are laid; none where nothing is kept.
    store: Option<&'a Store>,
}

impl<'a> Kept<'a> {
    /// The rows of `former` of files fetched by themselves, an archive's
    /// members none, their files looked for in `store`.
    #[must_use]
    pub fn of(former: &'a [Entry], store: &'a Store) -> Self {
        Self {
            rows: former
                .iter()
                .filter(|entry| entry.member.is_none())
                .map(|entry| ((entry.path.as_str(), entry.origin.as_str()), entry))
                .collect(),
            store: Some(store),
        }
    }

    /// No row kept: a survey that asks every file, as the first of a table
    /// does.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            rows: BTreeMap::new(),
            store: None,
        }
    }

    /// The bytes of the row of `path` fetched from `origin`, where the
    /// former table pinned one and the store holds a file of its size:
    /// held to the SHA-256 it pinned ([`Store::read`]), or why not.
    fn bytes(
        &self,
        path: &str,
        origin: &str,
    ) -> Option<Result<Vec<u8>, atomos_corpora::store::Error>> {
        let store = self.store?;
        let entry = self.rows.get(&(path, origin))?;
        let pinned = entry.pinned();
        store.holds(&pinned).then(|| store.read(&pinned))
    }
}

/// Why a source could not be listed at all.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Its home is not a GitHub repository, which its listing needs.
    #[error("{source_name}: {home} is no GitHub repository, which a {listing} listing needs")]
    NotGitHub {
        /// The source.
        source_name: String,
        /// Its home.
        home: String,
        /// The listing's kind.
        listing: &'static str,
    },
    /// What lists its files could not be fetched.
    #[error("{source_name}: {url} could not be had")]
    Fetched {
        /// The source.
        source_name: String,
        /// The URL.
        url: String,
        /// Why, as the scheduler says it.
        #[source]
        source: atomos_oci::fetch::Error,
    },
    /// The archive or the test manifest does not read.
    #[error("{source_name}: {url} does not read: {why}")]
    Unread {
        /// The source.
        source_name: String,
        /// Its URL.
        url: String,
        /// Why.
        why: String,
    },
}

/// A file listed: its name in the source, its bytes, and where it is
/// fetched from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// Its name in the source.
    pub name: String,
    /// Its bytes.
    pub bytes: Vec<u8>,
    /// The URL it, or the archive holding it, is fetched from.
    pub origin: String,
    /// Its path inside that archive; none where the origin is the file.
    pub member: Option<String>,
}

/// A source as it is published, whatever lab's table names it: what the
/// listings below ask of it -- the picture lab's survey lists its sources
/// by them too (roadmap M22.685), so that no lab has a fetcher of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Published<'a> {
    /// Its name.
    pub name: &'a str,
    /// Its URL.
    pub home: &'a str,
    /// The commit, release or date it is pinned at.
    pub version: &'a str,
}

impl<'a> From<&'a Source> for Published<'a> {
    fn from(source: &'a Source) -> Self {
        Self {
            name: &source.name,
            home: &source.home,
            version: &source.version,
        }
    }
}

/// The owner and repository of a GitHub home.
fn github(source: Published<'_>, listing: &'static str) -> Result<(String, String), Error> {
    source
        .home
        .strip_prefix("https://github.com/")
        .and_then(|rest| rest.split_once('/'))
        .filter(|(owner, repository)| {
            !owner.is_empty() && !repository.is_empty() && !repository.contains('/')
        })
        .map(|(owner, repository)| (owner.to_owned(), repository.to_owned()))
        .ok_or_else(|| Error::NotGitHub {
            source_name: source.name.to_owned(),
            home: source.home.to_owned(),
            listing,
        })
}

/// What a file's path leaves bare in a URL the survey fetches from: the
/// unreserved characters (RFC 3986 section 2.3) and `/`, which parts its
/// segments.
const URL_PATH: Bare = percent::UNRESERVED.with(b"/");

/// Where the file `inside` of `source`'s GitHub repository is had by
/// itself at the source's version, on `hosts`.
fn raw_url(source: Published<'_>, inside: &str, hosts: &Hosts) -> Result<String, Error> {
    let (owner, repository) = github(source, "tree")?;
    Ok(format!(
        "{}/{owner}/{repository}/{}/{}",
        hosts.raw,
        source.version,
        escaped(inside)
    ))
}

/// `path` as a URL's path holds it (RFC 3986 section 2): every byte but
/// [`URL_PATH`]'s written as `%` and its two hexadecimal digits, by the one
/// percent encoder -- a space in "Isartor test files" among them.
fn escaped(path: &str) -> String {
    percent::write(path.as_bytes(), URL_PATH)
}

/// The bytes at `url`, at most `most`, for `source`.
fn fetched(
    source: Published<'_>,
    url: &str,
    fetcher: &Fetcher,
    most: u64,
) -> Result<Vec<u8>, Error> {
    fetcher.bytes(url, most).map_err(|error| Error::Fetched {
        source_name: source.name.to_owned(),
        url: url.to_owned(),
        source: error,
    })
}

/// The members of the archive at `url`, packed as `packing`, each by its
/// path and bytes, that `wanted` takes.
fn members(
    source: Published<'_>,
    url: &str,
    packing: Packing,
    fetcher: &Fetcher,
    wanted: &dyn Fn(&str) -> bool,
) -> Result<Vec<(String, Vec<u8>)>, Error> {
    let archive = fetched(source, url, fetcher, MOST_ARCHIVE_BYTES)?;
    let unread = |why: String| Error::Unread {
        source_name: source.name.to_owned(),
        url: url.to_owned(),
        why,
    };
    let limits = atomos_archive_read::limits::Limits::default();
    let mut members = Vec::new();
    match packing {
        Packing::TarGz => {
            let mut reader = atomos_archive_read::tar::Reader::bounded(
                Decoder::new(Gzip::default(), Cursor::new(archive), unpacking(&limits)),
                limits,
            );
            while let Some(member) = reader
                .next_member()
                .map_err(|error| unread(atomos_error::said(&error)))?
            {
                let name = String::from_utf8_lossy(&member.name).into_owned();
                let file = matches!(
                    member.kind,
                    atomos_archive::tar::Kind::Regular | atomos_archive::tar::Kind::Contiguous
                );
                if file && wanted(&name) {
                    let bytes = reader
                        .contents(member.size)
                        .map_err(|error| unread(atomos_error::said(&error)))?;
                    members.push((name, bytes));
                }
            }
        }
        Packing::Zip => {
            let mut input = Cursor::new(archive);
            let read = atomos_archive_read::zip::read(&mut input, &limits)
                .map_err(|error| unread(atomos_error::said(&error)))?;
            for entry in read.entries {
                if entry.kind == atomos_archive::zip::Kind::File && wanted(&entry.name) {
                    let bytes = entry
                        .contents(&mut input)
                        .map_err(|error| unread(atomos_error::said(&error)))?;
                    members.push((entry.name, bytes));
                }
            }
        }
    }
    Ok(members)
}

/// The path of a member of a GitHub tree archive beneath `path`, without
/// the archive's first directory (`<repository>-<commit>/`) or `path`.
fn beneath<'a>(member: &'a str, path: &str) -> Option<&'a str> {
    let (_, inside) = member.split_once('/')?;
    if path == "." {
        return Some(inside);
    }
    inside.strip_prefix(path)?.strip_prefix('/')
}

/// The members of `source`'s GitHub tree at its version beneath `path` (`.`
/// for all of it) whose names `suffix` takes, each by its path beneath
/// `path` and its path in the repository, with its bytes.
fn tree(
    source: Published<'_>,
    path: &str,
    suffix: &dyn Fn(&str) -> bool,
    fetcher: &Fetcher,
    hosts: &Hosts,
) -> Result<Vec<(String, String, Vec<u8>)>, Error> {
    let (owner, repository) = github(source, "tree or links")?;
    let url = format!(
        "{}/{owner}/{repository}/tar.gz/{}",
        hosts.codeload, source.version
    );
    let members = members(source, &url, Packing::TarGz, fetcher, &|name| {
        suffix(name) && beneath(name, path).is_some()
    })?;
    Ok(members
        .into_iter()
        .filter_map(|(member, bytes)| {
            let inside = member
                .split_once('/')
                .map(|(_, inside)| inside.to_owned())?;
            Some((beneath(&member, path)?.to_owned(), inside, bytes))
        })
        .collect())
}

/// What [`each_fetched`] had: the files, the URLs that could not be had
/// with why, how many files were taken over, and the laid files that are
/// not the table's with why.
#[derive(Debug, Default)]
pub struct Fetched {
    /// The files had.
    pub had: Vec<Listed>,
    /// The URLs that could not be had, with why.
    pub gone: Vec<(String, String)>,
    /// How many files were taken over from a former table's store.
    pub kept: usize,
    /// The laid files that are not the table's, with why.
    pub damaged: Vec<(String, String)>,
}

/// The files of `source`'s GitHub tree at its version beneath `path` (`.`
/// for all of it) whose names `wanted` takes, each by its path beneath
/// `path`, fetched from the tree's archive and listed with the URL it is
/// had by itself from: the listing `tree` of every lab.
///
/// # Errors
///
/// [`Error::NotGitHub`] where the source's home is no GitHub repository,
/// [`Error::Fetched`] where the tree's archive cannot be had,
/// [`Error::Unread`] where it does not read.
pub fn tree_files(
    source: Published<'_>,
    path: &str,
    wanted: &dyn Fn(&str) -> bool,
    fetcher: &Fetcher,
    hosts: &Hosts,
) -> Result<Vec<Listed>, Error> {
    tree(source, path, wanted, fetcher, hosts)?
        .into_iter()
        .map(|(name, inside, bytes)| {
            Ok(Listed {
                name,
                bytes,
                origin: raw_url(source, &inside, hosts)?,
                member: None,
            })
        })
        .collect()
}

/// The members of the archive at `url` whose names `wanted` takes, each
/// listed as a member of it: the listing `archive` of every lab. An
/// archive whose URL names no packing is read as a tar archive packed with
/// gzip.
///
/// # Errors
///
/// [`Error::Fetched`] where the archive cannot be had, [`Error::Unread`]
/// where it does not read.
pub fn archive_files(
    source: Published<'_>,
    url: &str,
    wanted: &dyn Fn(&str) -> bool,
    fetcher: &Fetcher,
) -> Result<Vec<Listed>, Error> {
    let packing = Packing::of(url).unwrap_or(Packing::TarGz);
    Ok(members(source, url, packing, fetcher, wanted)?
        .into_iter()
        .map(|(member, bytes)| Listed {
            name: member.clone(),
            bytes,
            origin: url.to_owned(),
            member: Some(member),
        })
        .collect())
}

/// Each of `files` of `source` -- a name and the URL it is fetched from
/// -- fetched, [`ASKING`] at once, as the store fetches, but where `kept`
/// holds it; the URLs that could not be had and the laid files that are
/// not the table's in their order.
#[must_use]
pub fn each_fetched(
    (source, files): (Published<'_>, &[(String, String)]),
    fetcher: &Fetcher,
    kept: Option<&Kept<'_>>,
) -> Fetched {
    let next = AtomicUsize::new(0);
    let done = Mutex::new(Fetched::default());
    std::thread::scope(|scope| {
        for _ in 0..ASKING {
            scope.spawn(|| {
                // Ordering: Relaxed -- a counter that hands out distinct indices; the
                // read-modify-write alone makes them unique, `files` is shared read-only, and
                // what is fetched goes through its mutex, read once the scope has joined.
                while let Some((name, origin)) = files.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let path = format!("{}/{name}", source.name);
                    let held = kept.and_then(|kept| kept.bytes(&path, origin));
                    let answer = match held {
                        Some(Ok(bytes)) => {
                            done.lock().unwrap_or_else(PoisonError::into_inner).kept += 1;
                            Ok(bytes)
                        }
                        Some(Err(error)) => {
                            done.lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .damaged
                                .push((path, atomos_error::said(&error)));
                            fetcher.bytes(origin, MOST_FILE_BYTES)
                        }
                        None => fetcher.bytes(origin, MOST_FILE_BYTES),
                    };
                    let mut done = done.lock().unwrap_or_else(PoisonError::into_inner);
                    match answer {
                        Ok(bytes) => done.had.push(Listed {
                            name: name.clone(),
                            bytes,
                            origin: origin.clone(),
                            member: None,
                        }),
                        Err(error) => done.gone.push((origin.clone(), atomos_error::said(&error))),
                    }
                }
            });
        }
    });
    let mut ended = done.into_inner().unwrap_or_else(PoisonError::into_inner);
    ended.gone.sort();
    ended.damaged.sort();
    ended
}

/// The files `source` lists, each fetched but where `kept` holds it, and
/// the files that could not be.
fn listed(
    source: &Source,
    (fetcher, hosts, kept): (&Fetcher, &Hosts, &Kept<'_>),
    surveyed: &mut Surveyed,
) -> Result<Vec<Listed>, Error> {
    let published = Published::from(source);
    let fetch_each =
        |files: Vec<(String, String)>, kept: Option<&Kept<'_>>, surveyed: &mut Surveyed| {
            let ended = each_fetched((published, &files), fetcher, kept);
            surveyed.unfetched.extend(ended.gone);
            surveyed.damaged.extend(ended.damaged);
            surveyed.kept += ended.kept;
            ended.had
        };
    match &source.listing {
        Listing::Tree(path) => tree_files(published, path, &is_pdf_name, fetcher, hosts),
        Listing::Links(path) => {
            let links = tree(
                published,
                path,
                &|name| name.strip_suffix(".link").is_some(),
                fetcher,
                hosts,
            )?
            .into_iter()
            .map(|(name, _, written)| {
                (
                    name.trim_end_matches(".link").to_owned(),
                    String::from_utf8_lossy(&written).trim().to_owned(),
                )
            })
            .collect();
            Ok(fetch_each(links, Some(kept), surveyed))
        }
        Listing::Archive(url) => archive_files(published, url, &is_pdf_name, fetcher),
        Listing::Hayro(kind) => {
            let named = hayro(source, kind, fetcher, hosts)?;
            Ok(fetch_each(named, Some(kept), surveyed))
        }
        Listing::Files(files) => Ok(fetch_each(files.clone(), None, surveyed)),
    }
}

/// The files hayro's test manifest of `kind` names, each by its name and
/// the URL it is fetched from.
fn hayro(
    source: &Source,
    kind: &str,
    fetcher: &Fetcher,
    hosts: &Hosts,
) -> Result<Vec<(String, String)>, Error> {
    let (owner, repository) = github(Published::from(source), "hayro")?;
    let raw = format!(
        "{}/{owner}/{repository}/{}/tests",
        hosts.raw, source.version
    );
    let url = format!("{raw}/manifest_{kind}.json");
    let unread = |why: String| Error::Unread {
        source_name: source.name.clone(),
        url: url.clone(),
        why,
    };
    let written = fetched(Published::from(source), &url, fetcher, MOST_FILE_BYTES)?;
    let items: Vec<atomos_json::Value> =
        atomos_json::from_slice(&written).map_err(|error| unread(atomos_error::said(&error)))?;
    let mut named = Vec::new();
    for item in items {
        // An item is its name, or an object naming it with what hayro's
        // runner reads: `link` where a custom file is on the asset host,
        // `file` where it lies elsewhere in the repository.
        let (id, link, file) = match &item {
            atomos_json::Value::String(id) => (id.as_str(), false, None),
            atomos_json::Value::Object(fields) => (
                fields
                    .get("id")
                    .and_then(atomos_json::Value::as_str)
                    .ok_or_else(|| unread(format!("an item without an id: {item}")))?,
                fields.get("link").and_then(atomos_json::Value::as_bool) == Some(true),
                fields.get("file").and_then(atomos_json::Value::as_str),
            ),
            other => return Err(unread(format!("an item that is no name: {other}"))),
        };
        let origin = if kind != "custom" || link {
            format!("{}/{kind}/{}.pdf", hosts.hayro, escaped(id))
        } else {
            let file = file.map_or_else(|| format!("pdfs/custom/{id}.pdf"), str::to_owned);
            format!("{raw}/{}", escaped(&file))
        };
        named.push((format!("{id}.pdf"), origin));
    }
    Ok(named)
}

/// Every source of `sources` listed through `scheduler` from `hosts`, each
/// file fetched but where `kept` holds it -- none where it is
/// [`Kept::none`] --, held once, and the seeds chosen.
///
/// # Errors
///
/// [`Error`] for the first source that cannot be listed at all.
pub fn survey(
    sources: &Manifest,
    scheduler: &Scheduler,
    hosts: &Hosts,
    kept: &Kept<'_>,
) -> Result<Surveyed, Error> {
    let fetcher = scheduler.fetcher();
    let mut surveyed = Surveyed::default();
    let mut held: BTreeMap<Digest, usize> = BTreeMap::new();
    let mut uncommittable = BTreeSet::new();
    for source in sources.sources() {
        let mut files = listed(source, (&fetcher, hosts, kept), &mut surveyed)?;
        files.sort_by(|a, b| a.name.cmp(&b.name));
        for file in files {
            let digest = Digest::of(&file.bytes);
            if let Some(index) = held.get(&digest) {
                surveyed.entries[*index]
                    .gates
                    .extend(source.gates.iter().copied());
                *surveyed.repeated.entry(source.name.clone()).or_default() += 1;
                continue;
            }
            let entry = Entry {
                path: format!("{}/{}", source.name, file.name),
                digest,
                size: u64::try_from(file.bytes.len()).unwrap_or(u64::MAX),
                origin: file.origin,
                member: file.member,
                gates: source.gates.clone(),
            };
            match sources.admits(&entry) {
                Ok(()) => {
                    if !committable(&file.bytes) {
                        uncommittable.insert(surveyed.entries.len());
                    }
                    held.insert(digest, surveyed.entries.len());
                    surveyed.entries.push(entry);
                }
                Err(why) => surveyed.refused.push((entry.path, why.to_string())),
            }
        }
    }
    choose_seeds(sources, &mut surveyed.entries, &uncommittable);
    Ok(surveyed)
}

/// Whether `bytes` can be committed as they are, as a seed is: the
/// repository holds a file with no NUL byte that is UTF-8 as a text, whose
/// letters are ASCII (CONTRIBUTING section 1), and a corpus file is never
/// rewritten -- so a file with a NUL byte, one that is not UTF-8, or one
/// that is ASCII.
fn committable(bytes: &[u8]) -> bool {
    bytes.contains(&0) || std::str::from_utf8(bytes).is_err() || bytes.is_ascii()
}

/// The seeds chosen among `entries`: of terms that are redistributed, at
/// most [`SEED_MOST_BYTES`], committable as they are (their indices not
/// among `uncommittable`), the first [`SEEDS`] in [`SEED_SEED`]'s order
/// ([`order_key`]).
fn choose_seeds(sources: &Manifest, entries: &mut [Entry], uncommittable: &BTreeSet<usize>) {
    let mut candidates: Vec<([u8; 32], usize)> = entries
        .iter()
        .enumerate()
        .filter(|(index, entry)| {
            !uncommittable.contains(index)
                && entry.size <= SEED_MOST_BYTES
                && sources
                    .source(entry.source())
                    .and_then(|source| sources.terms(source))
                    .is_some_and(|terms| terms.redistributed)
        })
        .map(|(index, entry)| (order_key(SEED_SEED, &entry.path), index))
        .collect();
    candidates.sort_unstable();
    for (_, index) in candidates.into_iter().take(SEEDS) {
        entries[index].gates.insert(Gate::Seed);
    }
}

/// The corpus table of `entries`, as `corpus.tsv` holds it.
#[must_use]
pub fn written(entries: &[Entry]) -> String {
    let mut table = String::from(
        "# The corpus files (decision 0254 section 8, roadmap M22.193), each by its\n\
         # SHA-256 and size, fetched from its origin by atomos_corpora::store.\n\
         # @generated by `cargo xtask corpus update` (atomos_pdf_lab::survey)\n\
         # from sources.tsv and the sources it names; never edited by hand.\n\
         # kind: data\n\
         # columns:\tpath\tsha256\tsize\torigin\tmember\tgates\n",
    );
    table.extend(entries.iter().map(Entry::row));
    table
}
