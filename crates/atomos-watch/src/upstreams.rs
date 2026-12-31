// SPDX-License-Identifier: Apache-2.0

//! Where the watch reads upstreams from: what it asks of a source
//! ([`Upstreams`]), and the network's answer to it ([`Network`]) --
//! crates.io's sparse index and its downloads fetched with `curl`, as the
//! toolchain's snapshot fetches Rust's manifests, a repository kept as a
//! bare clone of Git's own between runs, and an archive read in memory by
//! atomos's own tar reader within its bounds and never unpacked
//! ([`super::archive`]); every file's SHA-256 atomos's one, taken in the
//! driver ([`atomos_ci::digest`]) of the bytes the archive held, in the form
//! `ci/adopted/` keeps them in, nothing of an archive written to disk.
//!
//! What a run fetched is kept for the next (the clarity round 54, A54-1
//! (3)): a `.crate`, whose bytes the index's checksum fixes, by that
//! checksum in [`ARCHIVES`], fetched again only where the kept file is not
//! the one its name says; and each crate's index entries in [`ANSWERS`]
//! with the validator the index answered them with (its `ETag`), asked
//! again by it (`If-None-Match`, RFC 9110 §13.1.2), so that an index that
//! did not change answers 304 and sends nothing. A run that read every
//! source keeps only what it asked ([`Network::pruned`]).
//!
//! The driver starts each program through its one module that starts
//! programs ([`atomos_ci::process`]) and links no network client of its own
//! (decision 0200): until a fetch of the product's own reaches the driver
//! (decision 0200's bridge, block cirust7), these are its fetches.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_ci::process::Program;
use atomos_syscall_process::temporary::TemporaryDirectory;

use super::archive::{self, Contents, Packing};
use super::comparison::{COMPARED, Comparisons};
use super::feeds::{self, Commit, Entry, Tag};

/// The client name the watch asks with: nothing of the person running it
/// goes out.
pub const AGENT: &str = "atomos-ci-upstream-watch";

/// crates.io's sparse index.
pub const CRATES_INDEX: &str = "https://index.crates.io";

/// The `.crate` files kept between runs, in the job's state, each named by
/// its SHA-256.
pub const ARCHIVES: &str = "archives";

/// The index's answers kept between runs, in the job's state: each
/// crate's entries, and the validator they were answered with beside them.
pub const ANSWERS: &str = "index";

/// What the file of a kept answer's validator ends in.
const VALIDATOR: &str = ".validator";

/// The longest validator kept.
const VALIDATOR_BYTES: usize = 256;

/// Where crates.io serves a release's `.crate`.
pub const CRATES_DOWNLOADS: &str = "https://static.crates.io/crates";

/// How long one fetch of a page or a file may take.
const FETCH: Duration = Duration::from_mins(3);

/// How long before a fetch's end curl is told to stop, so that it says why.
const HEADROOM: Duration = Duration::from_secs(30);

/// How long one fetch of a public test collection's archive may take: the
/// largest of them, some hundreds of megabytes, at a slow line.
const ARCHIVE: Duration = Duration::from_mins(30);

/// The most bytes a public test collection's archive may have: the
/// largest the table pins or considers is the web platform's tests, some
/// hundreds of megabytes packed.
pub const MOST_ARCHIVE: u64 = 1 << 30;

/// How long one fetch of a repository may take: a first clone of a large
/// one among them.
const CLONE: Duration = Duration::from_mins(30);

/// How long a program that reads what is here may take.
const LOCAL: Duration = Duration::from_mins(5);

/// A file of an upstream, as read at a release or a commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    /// Its SHA-256, in lower-case hexadecimal.
    pub digest: String,
    /// Its bytes.
    pub bytes: Vec<u8>,
}

/// Files by their paths from the upstream's root.
pub type Files = BTreeMap<String, File>;

/// Why a source could not be read: what was asked, and why, in words.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{what} could not be read: {why}")]
pub struct Unread {
    /// What was asked.
    pub what: String,
    /// Why.
    pub why: String,
}

impl Unread {
    /// `what` unread for `why`.
    pub(crate) fn new(what: impl Into<String>, why: impl Into<String>) -> Self {
        Self {
            what: what.into(),
            why: why.into(),
        }
    }
}

/// What the watch asks of the sources of upstreams.
pub trait Upstreams {
    /// The releases crates.io's index lists of `name`, or `None` where it
    /// lists none: no crate of that name, or one gone.
    ///
    /// # Errors
    ///
    /// [`Unread`]: the index could not be asked, or did not answer in its
    /// form.
    fn index(&self, name: &str) -> Result<Option<Vec<Entry>>, Unread>;

    /// The files of `name`'s release `version`, its `.crate` once its
    /// SHA-256 is `checksum`, by their paths inside the crate.
    ///
    /// # Errors
    ///
    /// [`Unread`]: it could not be fetched, is not the file of that
    /// checksum, or is no archive of regular files beneath one directory.
    fn release(&self, name: &str, version: &str, checksum: &str) -> Result<Files, Unread>;

    /// The tags of the repository at `url`.
    ///
    /// # Errors
    ///
    /// [`Unread`]: the repository could not be fetched or listed.
    fn tags(&self, url: &str) -> Result<Vec<Tag>, Unread>;

    /// The commits of the repository at `url` after `since` up to its
    /// default branch's newest, newest first, each with the paths it
    /// changed.
    ///
    /// # Errors
    ///
    /// [`Unread`]: the repository could not be fetched, or holds no commit
    /// `since`.
    fn commits(&self, url: &str, since: &str) -> Result<Vec<Commit>, Unread>;

    /// The files of the repository at `url` at `revision` -- a tag or a
    /// commit -- that `wanted` takes ([`wanted`]): those beneath a unit it
    /// names, and every file at the root.
    ///
    /// # Errors
    ///
    /// [`Unread`]: the repository could not be fetched, holds no such
    /// revision, or its files could not be read.
    fn tree(&self, url: &str, revision: &str, units: &[String]) -> Result<Files, Unread>;

    /// Where the repository or page at `url` answers from now, after every
    /// redirection.
    ///
    /// # Errors
    ///
    /// [`Unread`]: it did not answer.
    fn answers_at(&self, url: &str) -> Result<String, Unread>;

    /// The page at `url`, as text, its bytes that are no UTF-8 read as
    /// U+FFFD: where a public test collection lists its releases.
    ///
    /// # Errors
    ///
    /// [`Unread`]: it could not be fetched, or holds nothing there.
    fn page(&self, url: &str) -> Result<String, Unread>;

    /// The file at `url`, of at most [`MOST_ARCHIVE`] bytes, with its
    /// SHA-256: a public test collection's archive.
    ///
    /// # Errors
    ///
    /// [`Unread`]: it could not be fetched, holds nothing there, or is
    /// larger.
    fn file(&self, url: &str) -> Result<File, Unread>;

    /// The comparisons of adopted records the watch keeps between runs
    /// ([`super::comparison`]), where it keeps them: where none, each
    /// comparison is made.
    fn comparisons(&self) -> Option<&Comparisons> {
        None
    }

    /// The index of the packages of Debian's `suite` ([`super::debian`]),
    /// as text.
    ///
    /// # Errors
    ///
    /// [`Unread`]: it could not be fetched, the archive holds none, or it
    /// is no xz stream of text within [`DEBIAN_INDEX`].
    fn debian_index(&self, suite: &super::debian::Suite) -> Result<String, Unread>;
}

/// The bounds an index of a Debian suite is unpacked within: Debian 13's
/// main suite's for amd64 is 9.7 MB packed and 57 MB unpacked (read
/// 2026-12-30), and liblzma's memory is xz's largest preset's.
pub const DEBIAN_INDEX: atomos_archive_decoder::Bounds = atomos_archive_decoder::Bounds {
    expanded_bytes: 256 << 20,
    memory_bytes: atomos_archive_decoder::PRESET_MEMORY,
};

/// `packed`, an index of a Debian suite fetched from `url`, unpacked
/// within [`DEBIAN_INDEX`] and read as text.
///
/// # Errors
///
/// [`Unread`]: no xz stream within the bounds, or no UTF-8.
pub fn unpacked_index(url: &str, packed: &[u8]) -> Result<String, Unread> {
    let bytes =
        atomos_archive_decoder::decode(atomos_archive_methods::Xz::default(), packed, DEBIAN_INDEX)
            .map_err(unread_by(url))?;
    String::from_utf8(bytes).map_err(unread_by(url))
}

/// Whether the file `path` of an upstream is one `units` takes: beneath a
/// unit -- the file itself, or a directory ending in `/` above it -- or at
/// the root, where a project keeps its changelog.
#[must_use]
pub fn wanted(path: &str, units: &[String]) -> bool {
    !path.contains('/')
        || units
            .iter()
            .any(|unit| path == unit || (unit.ends_with('/') && path.starts_with(unit.as_str())))
}

/// The network as the watch reads it.
#[derive(Debug)]
pub struct Network {
    index: String,
    downloads: String,
    repositories: PathBuf,
    archives: PathBuf,
    answers: PathBuf,
    scratch: TemporaryDirectory,
    fetched: RefCell<BTreeSet<String>>,
    asked: RefCell<BTreeSet<PathBuf>>,
    made: Cell<usize>,
    compared: PathBuf,
    comparisons: Comparisons,
}

/// What a server answered a fetch.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Answered {
    /// What was asked, with the validator it came with, where it came with
    /// one to keep.
    Held(Option<String>),
    /// Nothing changed since the validator asked by.
    Unchanged,
    /// Nothing there (404, 410).
    Nothing,
}

/// Whether `text` is a SHA-256 as the index writes one: 64 lower-case
/// hexadecimal digits, and so a file's name and nothing else.
fn is_sha256(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Whether `text` is a validator to keep and ask by: an entity tag's
/// visible characters, at most [`VALIDATOR_BYTES`] of them -- nothing a
/// header could be ended or another begun by.
fn is_validator(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= VALIDATOR_BYTES
        && text.bytes().all(|byte| (0x20..0x7f).contains(&byte))
}

impl Network {
    /// The network, crates.io at `index` and `downloads`, what it keeps
    /// between runs in `state`: the bare clones of repositories in
    /// [`super::REPOSITORIES`], the `.crate` files in [`ARCHIVES`] and the
    /// index's answers in [`ANSWERS`].
    ///
    /// # Errors
    ///
    /// [`Unread`]: a place could not be made, or no scratch directory.
    pub fn new(index: &str, downloads: &str, state: &Path) -> Result<Self, Unread> {
        let repositories = state.join(super::REPOSITORIES);
        let (archives, answers) = (state.join(ARCHIVES), state.join(ANSWERS));
        let made = [&repositories, &archives, &answers]
            .into_iter()
            .try_for_each(std::fs::create_dir_all)
            .and_then(|()| TemporaryDirectory::new_in(&repositories, ".scratch-"));
        let scratch = made.map_err(|error| {
            Unread::new(
                format!("the place {}", state.display()),
                atomos_error::said(&error),
            )
        })?;
        let compared = state.join(COMPARED);
        let comparisons = match std::fs::read_to_string(&compared) {
            Ok(text) => Comparisons::read(&text),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Comparisons::default(),
            Err(error) => {
                return Err(Unread::new(
                    compared.display().to_string(),
                    atomos_error::said(&error),
                ));
            }
        };
        Ok(Self {
            index: index.trim_end_matches('/').to_owned(),
            downloads: downloads.trim_end_matches('/').to_owned(),
            repositories,
            archives,
            answers,
            scratch,
            fetched: RefCell::new(BTreeSet::new()),
            asked: RefCell::new(BTreeSet::new()),
            made: Cell::new(0),
            compared,
            comparisons,
        })
    }

    /// What the run leaves the next to ask by: the comparisons it found
    /// passed, and, after a run that read every source (`whole`), nothing
    /// it did not ask ([`Self::pruned`]).
    ///
    /// # Errors
    ///
    /// The file and why it could not be written or removed.
    pub fn ended(&self, whole: bool) -> Result<(), (PathBuf, std::io::Error)> {
        self.kept_comparisons()?;
        if whole { self.pruned() } else { Ok(()) }
    }

    /// The comparisons this run found passed kept for the next, beside the
    /// state's other files and as private as they are.
    fn kept_comparisons(&self) -> Result<(), (PathBuf, std::io::Error)> {
        use std::io::Write as _;
        atomos_syscall_process::replacement::replace(
            &self.compared,
            atomos_syscall_process::replacement::Attributes::mode(0o600),
            atomos_syscall_process::replacement::Existing::Replaced,
            |mut file| file.write_all(self.comparisons.written().as_bytes()),
        )
        .map_err(|error| (self.compared.clone(), error))
    }

    /// `url` fetched into `to`, asked by `validator` where one is kept:
    /// what the server answered.
    fn get(url: &str, to: &Path, validator: Option<&str>) -> Result<Answered, Unread> {
        let most = u64::try_from(super::feeds::MAX_FEED).unwrap_or(u64::MAX);
        Self::bounded(url, to, validator, (most, FETCH))
    }

    /// `url` fetched into `to`, of at most `most` bytes within `within`,
    /// asked by `validator` where one is kept: what the server answered.
    fn bounded(
        url: &str,
        to: &Path,
        validator: Option<&str>,
        (most, within): (u64, Duration),
    ) -> Result<Answered, Unread> {
        // An HTTPS URL is fetched over HTTPS to its last hop: a redirect to
        // plain HTTP is refused, so that what is vouched for by its origin
        // is never read unvouched.
        let held: &[&str] = if url.starts_with("https://") {
            &["--proto", "=https", "--proto-redir", "=https"]
        } else {
            &[]
        };
        let mut program = Program::new("curl")
            .args(held)
            .args(["--silent", "--show-error", "--location", "--max-time"])
            // Half a minute before the program's own end, so that curl
            // says why it stopped.
            .arg(within.saturating_sub(HEADROOM).as_secs().to_string())
            // No answer larger than its bound is read at all.
            .args(["--max-filesize", &most.to_string()])
            .args([
                "--user-agent",
                AGENT,
                "--write-out",
                "%{http_code}\\t%header{etag}",
                "--output",
            ])
            .arg(to);
        if let Some(validator) = validator {
            program = program.args(["--header", &format!("If-None-Match: {validator}")]);
        }
        let said = program.arg(url).output(within).map_err(unread_by(url))?;
        let written = String::from_utf8_lossy(&said.output);
        let (code, tag) = written.split_once('\t').unwrap_or((written.as_ref(), ""));
        match (said.exit.success(), code.trim()) {
            (true, "200") => Ok(Answered::Held(
                Some(tag.trim().to_owned()).filter(|tag| is_validator(tag)),
            )),
            (true, "304") => Ok(Answered::Unchanged),
            (true, "404" | "410") => Ok(Answered::Nothing),
            (true, other) => Err(Unread::new(url, format!("the server answered {other}"))),
            (false, _) => Err(Unread::new(url, last(&said.errors))),
        }
    }

    /// The kept file `path`, asked this run: kept by [`Network::pruned`].
    fn asked(&self, path: &Path) -> PathBuf {
        self.asked.borrow_mut().insert(path.to_owned());
        path.to_owned()
    }

    /// Every file kept in [`ARCHIVES`] and [`ANSWERS`] that this run did not
    /// ask, removed, each by its name: what a run that read every source
    /// no longer needs.
    ///
    /// # Errors
    ///
    /// The place, and why, where a place could not be listed or a file
    /// removed.
    pub fn pruned(&self) -> Result<(), (PathBuf, std::io::Error)> {
        let asked = self.asked.borrow();
        for place in [&self.archives, &self.answers] {
            let entries = std::fs::read_dir(place).map_err(|error| (place.clone(), error))?;
            for entry in entries {
                let path = entry.map_err(|error| (place.clone(), error))?.path();
                if !asked.contains(&path) {
                    std::fs::remove_file(&path).map_err(|error| (path.clone(), error))?;
                }
            }
        }
        Ok(())
    }

    /// A new place in the scratch directory, named after `name`: no two
    /// asked of one run are the same.
    fn scratch(&self, name: &str) -> PathBuf {
        let made = self.made.get();
        self.made.set(made + 1);
        self.scratch.path().join(format!("{made}-{name}"))
    }

    /// The bare clone of the repository at `url`, fetched once a run.
    fn repository(&self, url: &str) -> Result<PathBuf, Unread> {
        let place = self.repositories.join(clone_name(url));
        if self.fetched.borrow().contains(url) {
            return Ok(place);
        }
        if !place.join("HEAD").exists() {
            git(
                None,
                &["init", "--quiet", "--bare"],
                &[place.as_os_str()],
                LOCAL,
                url,
            )?;
            git(
                Some(&place),
                &["remote", "add", "origin", url],
                &[],
                LOCAL,
                url,
            )?;
        }
        // Files above a megabyte -- a project's test corpora -- are fetched
        // only where one is read; every source file is here.
        git(
            Some(&place),
            &[
                "fetch",
                "--quiet",
                "--filter=blob:limit=1m",
                "--tags",
                "--force",
                "--prune",
                "--prune-tags",
                "origin",
                "+refs/heads/*:refs/remotes/origin/*",
            ],
            &[],
            CLONE,
            url,
        )?;
        git(
            Some(&place),
            &["remote", "set-head", "origin", "--auto"],
            &[],
            CLONE,
            url,
        )?;
        self.fetched.borrow_mut().insert(url.to_owned());
        Ok(place)
    }
}

impl Upstreams for Network {
    fn debian_index(&self, suite: &super::debian::Suite) -> Result<String, Unread> {
        let url = suite.index();
        let to = self.scratch(&format!("debian-{}", suite.name));
        if Self::get(&url, &to, None)? == Answered::Nothing {
            return Err(Unread::new(&url, "the archive holds no such index"));
        }
        // No larger than a feed: what `curl` fetches no more of.
        let packed = held(&to, feeds::MAX_FEED as u64, &url)?;
        unpacked_index(&url, &packed)
    }

    fn index(&self, name: &str) -> Result<Option<Vec<Entry>>, Unread> {
        let url = format!("{}/{}", self.index, index_path(name));
        let to = self.scratch(&format!("index-{name}"));
        // Kept by the crate's name as the index writes it, which is a
        // file's name: letters, digits, `-` and `_`.
        let kept = name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
            .then(|| {
                let kept = self.answers.join(name.to_ascii_lowercase());
                let validator = self.asked(&kept.with_extension(&VALIDATOR[1..]));
                (self.asked(&kept), validator)
            });
        let validator = kept
            .as_ref()
            .filter(|(entries, _)| entries.is_file())
            .and_then(|(_, validator)| std::fs::read_to_string(validator).ok())
            .filter(|validator| is_validator(validator));
        let bytes = match Self::get(&url, &to, validator.as_deref())? {
            Answered::Nothing => return Ok(None),
            Answered::Unchanged => match (&kept, &validator) {
                (Some((entries, _)), Some(_)) => std::fs::read(entries).map_err(unread_by(&url))?,
                _ => {
                    return Err(Unread::new(
                        &url,
                        "the server answered 304 to a question without a validator",
                    ));
                }
            },
            Answered::Held(answered) => {
                let bytes = std::fs::read(&to).map_err(unread_by(&url))?;
                if let Some((entries, validator)) = &kept {
                    // The old validator goes first: a run stopped between
                    // the two writes leaves an answer asked whole next time,
                    // never a new answer beside an old validator.
                    std::fs::remove_file(validator)
                        .or_else(|error| {
                            if error.kind() == std::io::ErrorKind::NotFound {
                                Ok(())
                            } else {
                                Err(error)
                            }
                        })
                        .and_then(|()| keep(entries, &bytes))
                        .and_then(|()| {
                            answered.map_or(Ok(()), |answered| keep(validator, answered.as_bytes()))
                        })
                        .map_err(unread_by(&url))?;
                }
                bytes
            }
        };
        let entries = feeds::index(name, &bytes).map_err(unread_by(&url))?;
        Ok(Some(entries))
    }

    fn release(&self, name: &str, version: &str, checksum: &str) -> Result<Files, Unread> {
        let file = format!("{name}-{version}.crate");
        let url = format!("{}/{name}/{file}", self.downloads);
        if !is_sha256(checksum) {
            return Err(Unread::new(&url, format!("{checksum:?} is no SHA-256")));
        }
        let kept = self.asked(&self.archives.join(format!("{checksum}.crate")));
        // The kept file where it is the one its name says, no larger than a
        // feed; fetched again where it is not there, or not that file.
        let held_before = held(&kept, feeds::MAX_FEED as u64, &url)
            .ok()
            .filter(|bytes| atomos_ci::digest::of_bytes(bytes) == checksum);
        let packed = if let Some(packed) = held_before {
            packed
        } else {
            let to = self.scratch(&file);
            if Self::get(&url, &to, None)? == Answered::Nothing {
                return Err(Unread::new(&url, "the server holds no such file"));
            }
            // No larger than a feed: what `curl` fetches no more of.
            let packed = held(&to, feeds::MAX_FEED as u64, &url)?;
            if atomos_ci::digest::of_bytes(&packed) != checksum {
                return Err(Unread::new(
                    &url,
                    format!("it is not the file of SHA-256 {checksum}"),
                ));
            }
            keep(&kept, &packed).map_err(unread_by(&url))?;
            packed
        };
        let top = format!("{name}-{version}");
        let contents =
            archive::read(&packed, Packing::Crate { top: &top }).map_err(unread_by(&url))?;
        Ok(digested(contents))
    }

    fn page(&self, url: &str) -> Result<String, Unread> {
        let to = self.scratch("page");
        if Self::get(url, &to, None)? == Answered::Nothing {
            return Err(Unread::new(url, "the server holds no such page"));
        }
        let bytes = std::fs::read(&to).map_err(unread_by(url))?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn file(&self, url: &str) -> Result<File, Unread> {
        let to = self.scratch("archive");
        if Self::bounded(url, &to, None, (MOST_ARCHIVE, ARCHIVE))? == Answered::Nothing {
            return Err(Unread::new(url, "the server holds no such file"));
        }
        let bytes = std::fs::read(&to).map_err(unread_by(url))?;
        Ok(File {
            digest: atomos_ci::digest::of_bytes(&bytes),
            bytes,
        })
    }

    fn tags(&self, url: &str) -> Result<Vec<Tag>, Unread> {
        let place = self.repository(url)?;
        let listed = git(
            Some(&place),
            &[
                "for-each-ref",
                &format!("--format={}", feeds::TAG_FORMAT),
                "refs/tags",
            ],
            &[],
            LOCAL,
            url,
        )?;
        feeds::tags(&listed).map_err(unread_by(url))
    }

    fn commits(&self, url: &str, since: &str) -> Result<Vec<Commit>, Unread> {
        let place = self.repository(url)?;
        let listed = git(
            Some(&place),
            &[
                // A path as it is, not quoted where it is not ASCII
                // (`src/\303\244.rs`), or it matches no file followed.
                "-c",
                "core.quotePath=false",
                "log",
                &format!("--format={}", feeds::COMMIT_FORMAT),
                "--name-only",
                "--no-renames",
                &format!("{since}..refs/remotes/origin/HEAD"),
            ],
            &[],
            LOCAL,
            url,
        )?;
        feeds::commits(&listed).map_err(unread_by(url))
    }

    fn tree(&self, url: &str, revision: &str, units: &[String]) -> Result<Files, Unread> {
        let place = self.repository(url)?;
        let what = format!("{url} at {revision}");
        let listed = git(
            Some(&place),
            &["ls-tree", "-r", "-z", revision],
            &[],
            LOCAL,
            &what,
        )?;
        // Regular files alone, `<mode> <type> <object>\t<path>`: a link or
        // a submodule is no file of the upstream's to read, and a kept one
        // is said as a file not there.
        let paths: Vec<&str> = listed
            .split(|byte| *byte == 0)
            .filter_map(|entry| std::str::from_utf8(entry).ok())
            .filter_map(|entry| entry.split_once('\t'))
            .filter(|(head, _)| head.starts_with("100644 ") || head.starts_with("100755 "))
            .map(|(_, path)| path)
            .filter(|path| !path.is_empty() && wanted(path, units))
            .collect();
        // An archive of no path would be the whole tree.
        if paths.is_empty() {
            return Ok(Files::new());
        }
        let name = format!("tree-{}-{revision}", clone_name(url));
        let written = self.scratch(&format!("{name}.tar"));
        let mut arguments = vec![
            "archive".to_owned(),
            "--format=tar".to_owned(),
            "--output".to_owned(),
        ];
        arguments.push(written.display().to_string());
        arguments.push(revision.to_owned());
        arguments.push("--".to_owned());
        arguments.extend(paths.iter().map(|path| format!(":(literal){path}")));
        let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        git(Some(&place), &arguments, &[], CLONE, &what)?;
        let packed = held(&written, archive::EXPANDED_BYTES, &what)?;
        let contents = archive::read(&packed, Packing::Tree).map_err(unread_by(&what))?;
        Ok(digested(contents))
    }

    fn answers_at(&self, url: &str) -> Result<String, Unread> {
        let said = Program::new("curl")
            .args([
                "--silent",
                "--show-error",
                "--location",
                "--max-time",
                "150",
            ])
            .args([
                "--user-agent",
                AGENT,
                "--write-out",
                "%{url_effective}",
                // Where it answers from, not what: the page is read by no
                // one and kept nowhere, however long a host makes it.
                "--output",
                "/dev/null",
            ])
            .arg(url)
            .output(FETCH)
            .map_err(unread_by(url))?;
        let output = succeeded(said, url)?;
        Ok(String::from_utf8_lossy(&output).trim().to_owned())
    }

    fn comparisons(&self) -> Option<&Comparisons> {
        Some(&self.comparisons)
    }
}

/// `bytes` kept at `path`, whole or not at all.
fn keep(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    use std::io::Write as _;
    atomos_syscall_process::replacement::replace(
        path,
        atomos_syscall_process::replacement::Attributes::mode(0o644),
        atomos_syscall_process::replacement::Existing::Replaced,
        |mut file| file.write_all(bytes),
    )
}

/// Git run with `arguments` -- in the bare clone `place`, where one is
/// named -- and then `paths`: what it said, or why not, of `what`.
fn git(
    place: Option<&Path>,
    arguments: &[&str],
    paths: &[&std::ffi::OsStr],
    within: Duration,
    what: &str,
) -> Result<Vec<u8>, Unread> {
    let mut program = Program::new("git");
    if let Some(place) = place {
        program = program.arg("-C").arg(place);
    }
    let said = program
        .args(arguments)
        .args(paths)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output(within)
        .map_err(unread_by(what))?;
    succeeded(said, what)
}

/// What a program that ran said on its standard output, where it ended
/// well; otherwise why not, of `what`.
fn succeeded(
    said: atomos_syscall_process::supervision::Said,
    what: &str,
) -> Result<Vec<u8>, Unread> {
    if said.exit.success() {
        Ok(said.output)
    } else {
        Err(Unread::new(what, last(&said.errors)))
    }
}

/// An error made the reason `what` is unread, said whole: made where it is
/// asked for, so that the line that may fail is the line that is run.
pub(crate) fn unread_by<E: std::error::Error + 'static>(
    what: &str,
) -> impl FnOnce(E) -> Unread + '_ {
    move |error| Unread::new(what, atomos_error::said(&error))
}

/// The bytes of the file at `path`, read whole where it is no larger than
/// `most`, and refused before any of it is held where it is; what cannot be
/// read, unread as `what`.
fn held(path: &Path, most: u64, what: &str) -> Result<Vec<u8>, Unread> {
    let size = std::fs::metadata(path).map_err(unread_by(what))?.len();
    if size > most {
        return Err(Unread::new(
            what,
            format!("it is {size} bytes, more than the {most} it may be"),
        ));
    }
    std::fs::read(path).map_err(unread_by(what))
}

/// Each file of `contents` with the SHA-256 of its bytes, atomos's one
/// ([`atomos_ci::digest`]): taken in the driver's own process of the bytes the
/// archive held, so that nothing of an archive is written to disk and no
/// program is started for a file.
fn digested(contents: Contents) -> Files {
    contents
        .into_iter()
        .map(|(path, bytes)| {
            let digest = atomos_ci::digest::of_bytes(&bytes);
            (path, File { digest, bytes })
        })
        .collect()
}

/// The last lines a program said on its standard error, on one line.
fn last(said: &[u8]) -> String {
    let text = String::from_utf8_lossy(said);
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    lines[lines.len().saturating_sub(3)..].join(" / ")
}

/// The directory a repository's bare clone is kept in: its URL, every
/// character but a letter or a digit a `-`.
#[must_use]
pub fn clone_name(url: &str) -> String {
    let named: String = url
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() {
                character
            } else {
                '-'
            }
        })
        .collect();
    format!("{named}.git")
}

/// Where crates.io's sparse index keeps a crate's entries.
#[must_use]
pub fn index_path(name: &str) -> String {
    let name = name.to_ascii_lowercase();
    match name.len() {
        0..=2 => format!("{}/{name}", name.len()),
        3 => format!("3/{}/{name}", &name[..1]),
        _ => format!("{}/{}/{name}", &name[..2], &name[2..4]),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    //! The network as the watch reads it, against stand-ins of the test's
    //! own: crates.io's index and downloads served over HTTP on the
    //! loopback, and a Git repository by its `file://` URL -- the programs
    //! the watch starts (`curl`, Git) run for real, and nothing
    //! leaves the machine. A `.crate` is written by the
    //! workspace's tar writer and compressed by its one encoder, as Cargo
    //! packs one.

    use std::collections::BTreeMap;
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::net::TcpListener;
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    use atomos_archive::tar::Header;
    use atomos_ci::process::Program;

    use super::{
        ANSWERS, ARCHIVES, Files, Network, Upstreams, VALIDATOR_BYTES, clone_name, digested, held,
        index_path, is_validator, wanted,
    };
    use crate::archive::Contents;
    use crate::archive::tests::{file, gzip, tar};

    /// A program run to its end in `directory`, its output.
    fn ran(directory: &Path, program: &str, arguments: &[&str]) -> Vec<u8> {
        let said = Program::new(program)
            .args(arguments)
            .current_dir(directory)
            .env("GIT_AUTHOR_DATE", "2026-12-20T10:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-12-20T10:00:00Z")
            .output(atomos_testkit::timeout::Timeout::Start.duration())
            .expect("ran");
        assert!(
            said.exit.success(),
            "{program} {arguments:?}: {}",
            String::from_utf8_lossy(&said.errors)
        );
        said.output
    }

    /// What the stand-in server was asked: each path, and the validator it
    /// was asked by, where it was.
    pub(crate) type Asked = Arc<Mutex<Vec<(String, Option<String>)>>>;

    /// The stand-in server: what it answers, by path -- a status and a
    /// body, or a `Location` it moves the asker to; 404 for the rest.
    pub(crate) fn server(answers: BTreeMap<String, (u16, Vec<u8>)>) -> String {
        served(answers).0
    }

    /// [`server`], and what it was asked. Each body of 200 comes with its
    /// SHA-256 as its validator (`ETag`), but on a path that names itself
    /// `untagged`; asked by it again (`If-None-Match`), it answers 304 and
    /// sends nothing, as crates.io's index does.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    pub(crate) fn served(answers: BTreeMap<String, (u16, Vec<u8>)>) -> (String, Asked) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a socket");
        let address = format!("http://{}", listener.local_addr().expect("its address"));
        let asked: Asked = Arc::default();
        let kept = Arc::clone(&asked);
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut line = String::new();
                let mut reader = BufReader::new(stream.try_clone().expect("a stream"));
                let _ = reader.read_line(&mut line);
                let mut validator = None;
                loop {
                    let mut header = String::new();
                    if reader.read_line(&mut header).unwrap_or(0) <= 2 {
                        break;
                    }
                    if let Some((name, value)) = header.split_once(':')
                        && name.eq_ignore_ascii_case("if-none-match")
                    {
                        validator = Some(value.trim().to_owned());
                    }
                }
                let path = line.split(' ').nth(1).unwrap_or("").to_owned();
                kept.lock()
                    .expect("asked")
                    .push((path.clone(), validator.clone()));
                let (status, body) = answers.get(&path).cloned().unwrap_or((404, Vec::new()));
                let tag = format!("\"{}\"", atomos_ci::digest::of_bytes(&body));
                let (status, body, headers) = match status {
                    301 => (
                        status,
                        Vec::new(),
                        format!("Location: {}\r\n", String::from_utf8_lossy(&body)),
                    ),
                    200 if path.contains("untagged") => (status, body, String::new()),
                    200 if validator.as_ref() == Some(&tag) => (304, Vec::new(), String::new()),
                    200 => (status, body, format!("ETag: {tag}\r\n")),
                    _ => (status, body, String::new()),
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(&body);
            }
        });
        (address, asked)
    }

    /// A `.crate` of `members` as crates.io serves one -- a gzip of a tar
    /// of them, each a header and its data, by the workspace's writer and
    /// encoder -- and its SHA-256.
    pub(crate) fn packed(members: &[(Header<'_>, &[u8])]) -> (Vec<u8>, String) {
        let bytes = gzip(&tar(members));
        let digest = atomos_ci::digest::of_bytes(&bytes);
        (bytes, digest)
    }

    /// `text` packed as xz, as Debian's archive packs an index.
    fn xz(text: &str) -> Vec<u8> {
        atomos_archive_encoder::compressed(atomos_archive_methods::Xz::default(), text.as_bytes())
            .expect("packed")
    }

    /// Verifies: REQ-DEP-295.
    /// Technique: scenario -- a suite's index served packed as xz and read
    /// back as its text; a suite the archive holds no index of (404) and
    /// an index that is no xz stream: unread (the bounds are the decoder's
    /// own, tested there). Oracle: Debian's archive layout
    /// (`dists/<suite>/main/binary-amd64/Packages.xz`).
    #[test]
    fn a_debian_suite_s_index_is_fetched_and_unpacked() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let text = "Package: libepoxy0\nVersion: 1.5.10-2\n\n";
        let address = server(
            [
                (
                    "/dists/trixie/main/binary-amd64/Packages.xz".to_owned(),
                    (200, xz(text)),
                ),
                (
                    "/dists/broken/main/binary-amd64/Packages.xz".to_owned(),
                    (200, b"no xz".to_vec()),
                ),
            ]
            .into(),
        );
        let archive: &'static str = Box::leak(address.into_boxed_str());
        let suite = |name: &'static str| super::super::debian::Suite {
            archive,
            name,
            security: false,
        };
        let network = Network::new("http://unused", "http://unused", scratch.path()).expect("made");
        assert_eq!(network.debian_index(&suite("trixie")).expect("read"), text);
        for name in ["gone", "broken"] {
            let unread = network.debian_index(&suite(name)).expect_err("unread");
            assert_eq!(unread.what, suite(name).index());
        }
    }

    /// Verifies: REQ-DEP-269, REQ-DEP-274, REQ-DEP-289. Technique: partition. Oracle: specification.
    ///
    /// crates.io's index: an entry served, none
    /// (404), a server error, an entry out of its form; a `.crate` served
    /// and its files read beneath its one directory with their SHA-256 --
    /// FIPS 180-2's of "abc" (example B.1) -- one of another checksum, one
    /// not served, one with a file outside its directory, one that is no
    /// archive, one with a link to `/etc/hostname`, each unread with why.
    #[test]
    fn crates_io_is_read_through_its_index_and_its_downloads() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let (good, checksum) = packed(&[
            (Header::directory(b"lib-1.0.0/"), b""),
            file("lib-1.0.0/src/a.rs", b"fn a() {}\n"),
            file("lib-1.0.0/Cargo.toml", b"abc"),
        ]);
        let (stray, stray_checksum) = packed(&[file("other/a", b"a")]);
        let (linked, linked_checksum) =
            packed(&[(Header::symlink(b"lib-4.0.0/link", b"/etc/hostname"), b"")]);
        let entry = format!(
            "{{\"name\":\"lib\",\"vers\":\"1.0.0\",\"cksum\":\"{checksum}\",\"yanked\":false,\"pubtime\":\"2026-12-20T10:00:00Z\"}}\n"
        );
        let address = server(
            [
                ("/3/l/lib".to_owned(), (200, entry.into_bytes())),
                ("/3/b/bad".to_owned(), (200, b"[".to_vec())),
                ("/3/e/err".to_owned(), (500, Vec::new())),
                ("/crates/lib/lib-1.0.0.crate".to_owned(), (200, good)),
                ("/crates/lib/lib-2.0.0.crate".to_owned(), (200, stray)),
                (
                    "/crates/lib/lib-3.0.0.crate".to_owned(),
                    (200, b"no archive".to_vec()),
                ),
                ("/crates/lib/lib-4.0.0.crate".to_owned(), (200, linked)),
            ]
            .into(),
        );
        let network = Network::new(
            &address,
            &format!("{address}/crates/"),
            &scratch.path().join("repositories"),
        )
        .expect("ready");
        let entries = network.index("lib").expect("read").expect("listed");
        assert_eq!(
            (
                entries[0].version.as_str(),
                entries[0].published.map(|day| day.to_string())
            ),
            ("1.0.0", Some("2026-12-20".to_owned()))
        );
        assert_eq!(network.index("gone"), Ok(None));
        assert!(
            network
                .index("err")
                .expect_err("unread")
                .why
                .contains("answered 500")
        );
        assert!(network.index("bad").is_err());
        let files = network.release("lib", "1.0.0", &checksum).expect("read");
        assert_eq!(files.keys().collect::<Vec<_>>(), ["Cargo.toml", "src/a.rs"]);
        assert_eq!(files["src/a.rs"].bytes, b"fn a() {}\n");
        assert_eq!(
            files["Cargo.toml"].digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(
            network
                .release("lib", "1.0.0", &"0".repeat(64))
                .expect_err("unread")
                .why
                .contains("not the file")
        );
        assert!(
            network
                .release("lib", "9.0.0", &atomos_ci::digest::of_bytes(b"none"))
                .expect_err("unread")
                .why
                .contains("holds no such file")
        );
        assert!(
            network
                .release("lib", "2.0.0", &stray_checksum)
                .expect_err("unread")
                .why
                .contains("outside the archive's one top directory")
        );
        // The file served is the one its SHA-256 names, and no archive: it
        // passes the checksum and is refused as it is read.
        let no_archive = atomos_ci::digest::of_bytes(b"no archive");
        let refused = network
            .release("lib", "3.0.0", &no_archive)
            .expect_err("unread");
        assert!(refused.why.contains("its gzip is refused"), "{refused:?}");
        let refused = network
            .release("lib", "4.0.0", &linked_checksum)
            .expect_err("unread");
        assert!(
            refused.why.contains(
                "lib-4.0.0/link is a symbolic link, and the watch reads regular files alone"
            ),
            "{refused:?}"
        );
    }

    /// The paths the stand-in was asked, in order, each with the validator
    /// it was asked by.
    fn asked_of(asked: &Asked) -> Vec<(String, Option<String>)> {
        asked.lock().expect("asked").clone()
    }

    /// Verifies: REQ-DEP-294.
    /// Technique: state transition -- a run, then a second against the
    /// same world: the `.crate` is read from the one kept by its SHA-256
    /// and not fetched, the index asked by its validator and answered 304;
    /// a kept archive made another file is fetched again; an index of no
    /// validator is asked whole; what a run did not ask is pruned and what
    /// it asked stays.
    #[test]
    fn a_second_run_asks_by_what_the_first_kept() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let (good, checksum) = packed(&[
            (Header::directory(b"lib-1.0.0/"), b""),
            file("lib-1.0.0/src/a.rs", b"fn a() {}\n"),
        ]);
        let entry = format!(
            "{{\"name\":\"lib\",\"vers\":\"1.0.0\",\"cksum\":\"{checksum}\",\"yanked\":false}}\n"
        );
        let untagged = entry.replace("\"lib\"", "\"untagged\"");
        let (address, asked) = served(
            [
                ("/3/l/lib".to_owned(), (200, entry.clone().into_bytes())),
                ("/un/ta/untagged".to_owned(), (200, untagged.into_bytes())),
                ("/crates/lib/lib-1.0.0.crate".to_owned(), (200, good)),
            ]
            .into(),
        );
        let state = scratch.path().join("state");
        let downloads = format!("{address}/crates/");
        let first = Network::new(&address, &downloads, &state).expect("ready");
        let read = (
            first.index("lib").expect("read"),
            first.release("lib", "1.0.0", &checksum).expect("read"),
        );
        first.pruned().expect("pruned");
        assert_eq!(
            asked_of(&asked)
                .into_iter()
                .map(|(path, validator)| (path, validator.is_some()))
                .collect::<Vec<_>>(),
            [
                ("/3/l/lib".to_owned(), false),
                ("/crates/lib/lib-1.0.0.crate".to_owned(), false)
            ]
        );
        let archive = state.join(ARCHIVES).join(format!("{checksum}.crate"));
        assert!(archive.is_file());
        asked.lock().expect("asked").clear();
        let second = Network::new(&address, &downloads, &state).expect("ready");
        assert_eq!(
            (
                second.index("lib").expect("read"),
                second.release("lib", "1.0.0", &checksum).expect("read"),
            ),
            read
        );
        let tag = format!("\"{}\"", atomos_ci::digest::of_bytes(entry.as_bytes()));
        assert_eq!(asked_of(&asked), [("/3/l/lib".to_owned(), Some(tag))]);
        // A kept archive that is not the file its name says is fetched again.
        std::fs::write(&archive, b"another file").expect("written");
        asked.lock().expect("asked").clear();
        let third = Network::new(&address, &downloads, &state).expect("ready");
        assert_eq!(
            third.release("lib", "1.0.0", &checksum).expect("read"),
            read.1
        );
        assert_eq!(
            asked_of(&asked),
            [("/crates/lib/lib-1.0.0.crate".to_owned(), None)]
        );
        // An answer of no validator is kept, and asked whole again.
        asked.lock().expect("asked").clear();
        for _ in 0..2 {
            let fourth = Network::new(&address, &downloads, &state).expect("ready");
            assert!(fourth.index("untagged").expect("read").is_some());
            fourth.pruned().expect("pruned");
        }
        assert_eq!(
            asked_of(&asked),
            [
                ("/un/ta/untagged".to_owned(), None),
                ("/un/ta/untagged".to_owned(), None)
            ]
        );
        // The last run asked only `untagged`: the rest is pruned.
        let mut kept = [ARCHIVES, ANSWERS]
            .into_iter()
            .flat_map(|place| std::fs::read_dir(state.join(place)).expect("listed"))
            .map(|entry| entry.expect("an entry").file_name())
            .collect::<Vec<_>>();
        kept.sort();
        assert_eq!(kept, ["untagged"]);
        assert!(!archive.exists());
    }

    /// Verifies: REQ-DEP-294.
    /// Technique: fault injection -- what a run keeps that cannot be kept,
    /// and a name that is no file's: a file of comparisons that cannot be
    /// read refuses the network; a name no file is named by is asked and
    /// kept nowhere; an old validator that cannot be removed leaves the
    /// index's answer unread; a state closed to the run, its comparisons
    /// unkept.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
    fn what_cannot_be_kept_is_said_and_a_name_of_no_file_is_kept_nowhere() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let entry = |name: &str| {
            format!(
                "{{\"name\":\"{name}\",\"vers\":\"1.0.0\",\"cksum\":\"{}\",\"yanked\":false}}\n",
                "0".repeat(64)
            )
        };
        let (address, _asked) = served(
            [
                ("/3/l/lib".to_owned(), (200, entry("lib").into_bytes())),
                ("/3/a/a.b".to_owned(), (200, entry("a.b").into_bytes())),
            ]
            .into(),
        );
        let state = scratch.path().join("state");
        let downloads = format!("{address}/crates/");
        std::fs::create_dir_all(state.join(super::COMPARED)).expect("made");
        assert!(Network::new(&address, &downloads, &state).is_err());
        std::fs::remove_dir(state.join(super::COMPARED)).expect("removed");
        let network = Network::new(&address, &downloads, &state).expect("ready");
        assert!(network.index("a.b").expect("read").is_some());
        assert_eq!(
            std::fs::read_dir(state.join(ANSWERS))
                .expect("listed")
                .count(),
            0
        );
        std::fs::create_dir_all(state.join(ANSWERS).join("lib.validator/held")).expect("made");
        let unread = network.index("lib").expect_err("not kept");
        assert!(unread.what.ends_with("/3/l/lib"), "{unread:?}");
        let mode = |mode| {
            std::fs::set_permissions(&state, std::os::unix::fs::PermissionsExt::from_mode(mode))
                .expect("set");
        };
        mode(0o500);
        let ended = network.ended(false);
        mode(0o700);
        assert!(
            matches!(&ended, Err((path, _)) if path.ends_with(super::COMPARED)),
            "{ended:?}"
        );
        network.ended(false).expect("ended");
    }

    /// Verifies: REQ-DEP-294.
    /// Technique: error guessing -- a server that answers 304 to a question
    /// asked by no validator leaves the crate unread, never read as the
    /// empty index; a checksum that is no SHA-256 is never a file's name.
    #[test]
    fn an_answer_of_unchanged_needs_a_question_by_a_validator() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let address = server([("/3/l/lib".to_owned(), (304, Vec::new()))].into());
        let network =
            Network::new(&address, &address, &scratch.path().join("state")).expect("ready");
        assert!(
            network
                .index("lib")
                .expect_err("unread")
                .why
                .contains("without a validator")
        );
        assert!(
            network
                .release("lib", "1.0.0", "../../escape")
                .expect_err("unread")
                .why
                .contains("is no SHA-256")
        );
        assert!(!is_validator(&"a".repeat(VALIDATOR_BYTES + 1)));
        assert!(!is_validator("a\r\nX-Other: b"));
        assert!(is_validator("W/\"a\""));
    }

    /// Verifies: REQ-DEP-274, REQ-DEP-289. Technique: boundary, fault-injection. Oracle: specification.
    ///
    /// A file at its bound read whole and one a byte past it refused before
    /// it is read; a file not there, unread; an archive's files digested
    /// in the driver, each by its bytes alone -- FIPS 180-4's SHA-256 of
    /// nothing and of "abc" (the empty message, and example B.1) -- a
    /// member's name that climbs among them, a name and nothing more; no
    /// file, no digest.
    #[test]
    fn a_file_is_held_within_its_bound_and_digested_in_the_driver() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let four = scratch.path().join("four");
        std::fs::write(&four, "four").expect("written");
        assert_eq!(held(&four, 4, "four").expect("held"), b"four");
        assert_eq!(
            held(&four, 3, "four").expect_err("refused").why,
            "it is 4 bytes, more than the 3 it may be"
        );
        assert!(held(&scratch.path().join("gone"), 4, "gone").is_err());
        let (nothing, abc) = (
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        );
        let contents: Contents = [("../climbing", ""), ("a", "abc"), ("b/c", "abc")]
            .into_iter()
            .map(|(path, text)| (path.to_owned(), text.as_bytes().to_vec()))
            .collect();
        let files = digested(contents);
        let digests: Vec<(&str, &str)> = files
            .iter()
            .map(|(path, file)| (path.as_str(), file.digest.as_str()))
            .collect();
        assert_eq!(
            digests,
            [("../climbing", nothing), ("a", abc), ("b/c", abc)]
        );
        assert_eq!(files["b/c"].bytes, b"abc");
        assert_eq!(digested(Contents::new()), Files::new());
    }

    /// Verifies: REQ-DEP-269, REQ-DEP-289. Technique: scenario. Oracle: specification.
    ///
    /// A repository by its URL, cloned once a run:
    /// its tags (an annotated one read through to its commit, a light one),
    /// its commits after one with the paths each changed, unquoted where
    /// not ASCII, its files at a
    /// tag beneath the units asked and at the root, a link passed over, and
    /// none at a tag with no file asked; an unknown revision, an unknown
    /// commit and a repository that is none, unread.
    #[test]
    fn a_repository_is_read_by_its_tags_commits_and_files() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let upstream = scratch.path().join("upstream");
        std::fs::create_dir_all(upstream.join("lib")).expect("made");
        atomos_testkit::repository::made(&upstream, &["--initial-branch=main"]);
        for (name, value) in [
            ("user.name", "Test"),
            ("user.email", "test@example.invalid"),
        ] {
            ran(&upstream, "git", &["config", name, value]);
        }
        std::fs::write(upstream.join("lib/quirc.c"), "q\n").expect("written");
        std::fs::write(upstream.join("NEWS"), "1.0\n").expect("written");
        std::fs::write(upstream.join("other.c"), "o\n").expect("written");
        // A link at the root, as libwayland's tree has one: passed over,
        // not the whole tree unread.
        std::os::unix::fs::symlink("NEWS", upstream.join("link")).expect("linked");
        ran(&upstream, "git", &["add", "."]);
        ran(
            &upstream,
            "git",
            &["commit", "--quiet", "-m", "lib: the first"],
        );
        ran(&upstream, "git", &["tag", "-a", "v1.0", "-m", "1.0"]);
        let first = String::from_utf8(ran(&upstream, "git", &["rev-parse", "HEAD"]))
            .expect("text")
            .trim()
            .to_owned();
        std::fs::write(upstream.join("lib/quirc.c"), "q2\n").expect("written");
        // A path not ASCII, which Git quotes unless told not to.
        std::fs::write(upstream.join("lib/\u{e4}.c"), "a\n").expect("written");
        ran(&upstream, "git", &["add", "."]);
        ran(
            &upstream,
            "git",
            &["commit", "--quiet", "-am", "lib: a fix"],
        );
        ran(&upstream, "git", &["tag", "v1.1"]);
        let url = format!("file://{}", upstream.display());
        let network = Network::new(
            "http://unused",
            "http://unused",
            &scratch.path().join("repositories"),
        )
        .expect("ready");
        let tags = network.tags(&url).expect("listed");
        let names: Vec<(&str, String)> = tags
            .iter()
            .map(|tag| (tag.name.as_str(), tag.published.to_string()))
            .collect();
        assert_eq!(
            names,
            [
                ("v1.0", "2026-12-20".to_owned()),
                ("v1.1", "2026-12-20".to_owned())
            ]
        );
        assert_eq!(tags[0].commit, first);
        let commits = network.commits(&url, &first).expect("listed");
        assert_eq!(commits.len(), 1);
        assert_eq!(
            (commits[0].subject.as_str(), commits[0].paths.as_slice()),
            (
                "lib: a fix",
                ["lib/quirc.c".to_owned(), "lib/\u{e4}.c".to_owned()].as_slice()
            )
        );
        let files = network
            .tree(&url, "v1.0", &["lib/".to_owned()])
            .expect("read");
        assert_eq!(
            files.keys().collect::<Vec<_>>(),
            ["NEWS", "lib/quirc.c", "other.c"]
        );
        // Read from `git archive`'s tar with its commit's name, each file's
        // SHA-256 that of its bytes, "1.0\n".
        assert_eq!(
            files["NEWS"].digest,
            "5717e7c840171019a4eeab5b79a7f894a4986eaff93d04ec5b12c9a189f594bf"
        );
        let files = network
            .tree(&url, "v1.1", &["lib/quirc.c".to_owned()])
            .expect("read");
        assert_eq!(files["lib/quirc.c"].bytes, b"q2\n");
        assert!(network.tree(&url, "v9", &[]).is_err());
        assert!(network.commits(&url, &"0".repeat(40)).is_err());
        assert_eq!(network.answers_at(&url).expect("answered"), url);
        let nowhere = format!("file://{}", scratch.path().join("nowhere").display());
        assert!(network.tags(&nowhere).is_err());
        // A second network over the same place fetches the clone it keeps.
        // A revision with no file the units take, nor any at the root:
        // no files, never the whole tree.
        ran(&upstream, "git", &["rm", "--quiet", "NEWS", "other.c"]);
        ran(&upstream, "git", &["commit", "--quiet", "-m", "lib: alone"]);
        ran(&upstream, "git", &["tag", "bare"]);
        let again = Network::new(
            "http://unused",
            "http://unused",
            &scratch.path().join("repositories"),
        )
        .expect("ready");
        assert_eq!(again.tags(&url).expect("listed").len(), 3);
        assert_eq!(again.tree(&url, "bare", &[]).expect("read"), Files::new());
    }

    /// Verifies: REQ-DEP-272, REQ-DEP-274.
    /// Technique: partition -- a page that moved answers from where it
    /// moved to, its page kept nowhere; a server that does not answer,
    /// unread; a place for the
    /// repositories that cannot be made, refused.
    #[test]
    fn where_a_page_answers_from_is_followed_through_its_moves() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let address = server(
            [
                ("/old".to_owned(), (301, b"/new".to_vec())),
                ("/new".to_owned(), (200, b"here".to_vec())),
            ]
            .into(),
        );
        let network = Network::new(&address, &address, &scratch.path().join("r")).expect("ready");
        assert_eq!(
            network
                .answers_at(&format!("{address}/old"))
                .expect("answered"),
            format!("{address}/new")
        );
        // The page answered is kept nowhere.
        assert_eq!(
            std::fs::read_dir(network.scratch.path())
                .expect("listed")
                .count(),
            0
        );
        // A port held bound and never listening: it refuses for as long as
        // it is held.
        let (_held, refusing) = atomos_testkit::listening::refusing();
        let nobody = format!("http://{refusing}/");
        assert!(network.answers_at(&nobody).is_err());
        assert!(network.index("lib").is_ok());
        let unread = Network::new(&nobody, &nobody, &scratch.path().join("r2")).expect("ready");
        assert!(unread.index("lib").is_err());
        std::fs::write(scratch.path().join("file"), "").expect("written");
        assert!(Network::new(&address, &address, &scratch.path().join("file/r")).is_err());
    }

    /// Verifies: REQ-DEP-269.
    /// Technique: partition -- crates.io's sparse index's paths by a name's
    /// length; a clone's directory; the files a unit takes.
    #[test]
    fn the_places_asked_are_named_as_their_sources_name_them() {
        assert_eq!(index_path("Cc"), "2/cc");
        assert_eq!(index_path("syn"), "3/s/syn");
        assert_eq!(index_path("rustix"), "ru/st/rustix");
        assert_eq!(
            clone_name("https://git.example/a/b"),
            "https---git-example-a-b.git"
        );
        let units = ["src/a.rs".to_owned(), "lib/".to_owned()];
        assert!(wanted("NEWS", &units));
        assert!(wanted("src/a.rs", &units));
        assert!(wanted("lib/x/y.c", &units));
        assert!(!wanted("src/b.rs", &units));
        assert!(!wanted("src/a.rs.orig", &units));
    }

    /// Verifies: REQ-CI-6181.
    /// Technique: partition -- a page served and read as text, one not
    /// served; an archive served and taken with its SHA-256, one not
    /// served.
    #[test]
    fn a_page_and_an_archive_are_fetched_and_the_archive_digested() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let address = server(
            [
                (
                    "/list/".to_owned(),
                    (200, b"<a href=\"t1.tar.gz\">\xff</a>".to_vec()),
                ),
                ("/t1.tar.gz".to_owned(), (200, b"cases".to_vec())),
            ]
            .into(),
        );
        let network =
            Network::new("http://unused", "http://unused", scratch.path()).expect("ready");
        assert_eq!(
            network.page(&format!("{address}/list/")).expect("read"),
            "<a href=\"t1.tar.gz\">\u{fffd}</a>"
        );
        assert!(network.page(&format!("{address}/gone/")).is_err());
        let archive = network
            .file(&format!("{address}/t1.tar.gz"))
            .expect("fetched");
        assert_eq!(archive.bytes, b"cases");
        // The SHA-256 of the five bytes `cases`, as a program apart from
        // the driver says it (`printf cases | sha256sum`).
        assert_eq!(
            archive.digest,
            "352b84777d8dd96ac9c0b3c170ecb2c7cca7fc2dbae41a1ec1ed4286fb2c43db"
        );
        assert!(network.file(&format!("{address}/gone.tar.gz")).is_err());
    }
}
