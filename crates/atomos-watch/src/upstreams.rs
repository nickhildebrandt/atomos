// SPDX-License-Identifier: Apache-2.0

//! Where the watch reads upstreams from: what it asks of a source
//! ([`Upstreams`]), and the network's answer to it ([`Network`]) --
//! crates.io's sparse index and its downloads, the requests that brought a
//! commit asked of its forge's REST interface, GitLab's or GitHub's, by the
//! repository's host ([`FORGES`]), and where a repository answers from,
//! fetched through the one HTTPS client by the driver's policy
//! ([`atomos_ci::fetch`]), as the toolchain's snapshot fetches Rust's
//! manifests; a repository kept as a bare clone of Git's own between runs,
//! and an archive read in memory by atomos's own tar reader within its
//! bounds and never unpacked ([`super::archive`]); every file's SHA-256
//! atomos's one, taken in the driver ([`atomos_ci::digest`]) of the bytes
//! the archive held, in the form `ci/adopted/` keeps them in, nothing of an
//! archive written to disk.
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
//! The watch starts Git through the driver's one module that starts
//! programs ([`atomos_ci::process`]) (decision 0200).

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_ci::fetch::{Body, Fetch};
use atomos_ci::process::Program;
use atomos_https::Client;
use atomos_syscall_process::temporary::TemporaryDirectory;

use super::archive::{self, Contents, Packing};
use super::comparison::{COMPARED, Comparisons};
use super::feeds::{self, Change, Commit, Entry, Request, Tag};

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

/// The kinds of forge whose REST interface the watch asks which requests
/// brought a commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Forge {
    /// GitLab's interface, version 4:
    /// `<api>/projects/<path>/repository/commits/<commit>/merge_requests`.
    GitLab,
    /// GitHub's: `<api>/repos/<owner>/<repository>/commits/<commit>/pulls`.
    GitHub,
}

/// A forge by the host its repositories are served from: its kind and
/// where its interface answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    /// The host, as a repository's address names it.
    pub host: String,
    /// The forge's kind.
    pub forge: Forge,
    /// Where its REST interface answers, with no `/` at its end.
    pub api: String,
}

/// The forges the upstreams the manifests declare are served from: every
/// host a ported crate's repository is on, and the GitHub of the adopted
/// and studied ones. A repository on a host not here is said unread, so
/// that a port moved to a new forge is told, never read without its
/// labels.
pub const FORGES: &[(&str, Forge, &str)] = &[
    (
        "gitlab.gnome.org",
        Forge::GitLab,
        "https://gitlab.gnome.org/api/v4",
    ),
    (
        "gitlab.freedesktop.org",
        Forge::GitLab,
        "https://gitlab.freedesktop.org/api/v4",
    ),
    (
        "invent.kde.org",
        Forge::GitLab,
        "https://invent.kde.org/api/v4",
    ),
    ("github.com", Forge::GitHub, "https://api.github.com"),
];

/// The host of the repository address `url` and the repository's path on
/// it, with no `.git` and no `/` at its end: `https://gitlab.gnome.org/
/// GNOME/gnome-shell` is `gitlab.gnome.org` and `GNOME/gnome-shell`.
#[must_use]
pub fn host_and_path(url: &str) -> Option<(&str, &str)> {
    let (_, rest) = url.split_once("://")?;
    let (host, path) = rest.split_once('/')?;
    let path = path.trim_end_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path);
    (!host.is_empty() && !path.is_empty()).then_some((host, path))
}

/// The address the forge `host` answers at for the requests that brought
/// `commit` of the repository at `path` on it.
#[must_use]
pub fn requests_address(host: &Host, path: &str, commit: &str) -> String {
    match host.forge {
        // GitLab names a project by its path, each `/` escaped.
        Forge::GitLab => format!(
            "{}/projects/{}/repository/commits/{commit}/merge_requests",
            host.api,
            path.replace('/', "%2F")
        ),
        Forge::GitHub => format!("{}/repos/{path}/commits/{commit}/pulls", host.api),
    }
}

/// How long one fetch of a page or a file may take, its body included.
const FETCH: Duration = Duration::from_secs(150);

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

    /// The commits of the repository at `url` reachable from any of `tips`
    /// -- tags, or `refs/remotes/origin/HEAD`, its default branch's newest
    /// -- and not from `since`, newest first by tip, each once, with its
    /// whole message and the paths it changed; a commit whose change
    /// `since` holds already as another commit -- a fix taken onto a stable
    /// branch -- is none of them.
    ///
    /// # Errors
    ///
    /// [`Unread`]: the repository could not be fetched, or holds no
    /// revision named.
    fn history(&self, url: &str, since: &str, tips: &[String]) -> Result<Vec<Change>, Unread>;

    /// The merge or pull requests the forge of the repository at `url`
    /// says brought `commit`, with their labels.
    ///
    /// # Errors
    ///
    /// [`Unread`]: the repository's host is no forge the watch knows
    /// ([`FORGES`]), or the forge did not answer, or not in its form.
    fn requests(&self, url: &str, commit: &str) -> Result<Vec<Request>, Unread>;

    /// Where the repository or page at `url` answers from now, after every
    /// redirection.
    ///
    /// # Errors
    ///
    /// [`Unread`]: it did not answer.
    fn answers_at(&self, url: &str) -> Result<String, Unread>;

    /// The comparisons of adopted records the watch keeps between runs
    /// ([`super::comparison`]), where it keeps them: where none, each
    /// comparison is made.
    fn comparisons(&self) -> Option<&Comparisons> {
        None
    }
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
    client: Client,
    index: String,
    downloads: String,
    repositories: PathBuf,
    archives: PathBuf,
    answers: PathBuf,
    forges: Vec<Host>,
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
    /// The network asked through `client` -- one of the driver's policy,
    /// `atomos_http_agent::policy::DRIVER` -- crates.io at `index` and
    /// `downloads`, what it keeps between runs in `state`: the bare clones
    /// of repositories in [`super::REPOSITORIES`], the `.crate` files in
    /// [`ARCHIVES`] and the index's answers in [`ANSWERS`].
    ///
    /// # Errors
    ///
    /// [`Unread`]: a place could not be made, or no scratch directory.
    pub fn new(client: Client, index: &str, downloads: &str, state: &Path) -> Result<Self, Unread> {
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
            client,
            index: index.trim_end_matches('/').to_owned(),
            downloads: downloads.trim_end_matches('/').to_owned(),
            repositories,
            archives,
            answers,
            forges: FORGES
                .iter()
                .map(|(host, forge, api)| Host {
                    host: (*host).to_owned(),
                    forge: *forge,
                    api: (*api).to_owned(),
                })
                .collect(),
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

    /// The network asking the forges `forges` instead of [`FORGES`]: a
    /// forge of the test's own on the loopback.
    #[must_use]
    pub fn with_forges(self, forges: Vec<Host>) -> Self {
        Self { forges, ..self }
    }

    /// `url` fetched into `to`, asked by `validator` where one is kept:
    /// what the server answered. No answer larger than a feed is read at
    /// all.
    fn get(&self, url: &str, to: &Path, validator: Option<&str>) -> Result<Answered, Unread> {
        let most = u64::try_from(super::feeds::MAX_FEED).unwrap_or(u64::MAX);
        let mut fetch = Fetch::new(url, FETCH, most).agent(AGENT);
        if let Some(validator) = validator {
            fetch = fetch.validated(validator);
        }
        let fetched = atomos_ci::fetch::fetched(&self.client, &fetch, Body::File(to))
            .map_err(unread_by(url))?;
        if fetched.held() {
            return Ok(Answered::Held(
                fetched.validator.filter(|tag| is_validator(tag)),
            ));
        }
        if fetched.unchanged() {
            return Ok(Answered::Unchanged);
        }
        if fetched.absent() {
            return Ok(Answered::Nothing);
        }
        Err(Unread::new(
            url,
            format!("the server answered {}", fetched.status),
        ))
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
        let bytes = match self.get(&url, &to, validator.as_deref())? {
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
            if self.get(&url, &to, None)? == Answered::Nothing {
                return Err(Unread::new(&url, "the server holds no such file"));
            }
            // No larger than a feed: what a fetch reads no more of.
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

    fn history(&self, url: &str, since: &str, tips: &[String]) -> Result<Vec<Change>, Unread> {
        let place = self.repository(url)?;
        let mut changes: Vec<Change> = Vec::new();
        let mut seen = BTreeSet::new();
        for tip in tips {
            // The commits of the tip's side alone, less those whose change
            // the side of `since` holds already (git's patch identity).
            let range = format!("{since}...{tip}");
            let arguments = [
                "-c",
                // A path as it is, as `commits` asks it.
                "core.quotePath=false",
                "log",
                &format!("--format={}", feeds::CHANGE_FORMAT),
                "--name-only",
                "--no-renames",
                "--cherry-pick",
                "--right-only",
                &range,
                // Revisions, never a path: what follows `--` is none.
                "--",
            ];
            let listed = git(Some(&place), &arguments, &[], LOCAL, url)?;
            let read = feeds::changes(&listed).map_err(unread_by(url))?;
            changes.extend(
                read.into_iter()
                    .filter(|change| seen.insert(change.id.clone())),
            );
        }
        Ok(changes)
    }

    fn requests(&self, url: &str, commit: &str) -> Result<Vec<Request>, Unread> {
        let (name, path) =
            host_and_path(url).ok_or_else(|| Unread::new(url, "it names no host and path"))?;
        let host = self
            .forges
            .iter()
            .find(|host| host.host == name)
            .ok_or_else(|| {
                Unread::new(
                    url,
                    format!(
                        "{name} is no forge the watch knows the interface of (FORGES names {})",
                        self.forges
                            .iter()
                            .map(|host| host.host.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                )
            })?;
        let address = requests_address(host, path, commit);
        let to = self.scratch(&format!("requests-{commit}"));
        if self.get(&address, &to, None)? == Answered::Nothing {
            return Err(Unread::new(&address, "the forge knows no such commit"));
        }
        let bytes = std::fs::read(&to).map_err(unread_by(&address))?;
        match host.forge {
            Forge::GitLab => feeds::gitlab_requests(&bytes),
            Forge::GitHub => feeds::github_requests(&bytes),
        }
        .map_err(unread_by(&address))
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
        // Where it answers from, not what: the page is read by no one and
        // kept nowhere, however long a host makes it.
        atomos_ci::fetch::fetched(
            &self.client,
            &Fetch::new(url, FETCH, 0).agent(AGENT),
            Body::Unread,
        )
        .map(|fetched| fetched.at)
        .map_err(unread_by(url))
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
fn succeeded(said: atomos_ci::process::Said, what: &str) -> Result<Vec<u8>, Unread> {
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
    //! own: crates.io's index and downloads and the forges' interfaces
    //! served over HTTPS on the loopback by a server the test's client
    //! alone trusts ([`World`]), and a Git repository by
    //! its `file://` URL -- the one fetch and Git run for real, and nothing
    //! leaves the machine. A `.crate` is written by the workspace's tar
    //! writer and compressed by its one encoder, as Cargo packs one.

    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    use atomos_archive::tar::Header;
    use atomos_ci::process::Program;
    use atomos_cryptography::tls;
    use atomos_http_agent::policy;
    use atomos_testkit::http::{self, Answer, Greeting, Origin, Settings};

    use super::{
        ANSWERS, ARCHIVES, Files, Forge, Host, Network, Upstreams, VALIDATOR_BYTES, clone_name,
        digested, held, host_and_path, index_path, is_validator, wanted,
    };
    use crate::archive::Contents;
    use crate::archive::tests::{file, gzip, tar};
    use crate::feeds::Request;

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
    pub(crate) fn server(
        answers: BTreeMap<String, (u16, Vec<u8>)>,
    ) -> World<impl Fn(&http::Asked<'_>) -> Answer + Send + Sync + 'static> {
        served(answers).0
    }

    /// [`server`], and what it was asked. Each body of 200 comes with its
    /// SHA-256 as its validator (`ETag`), but on a path that names itself
    /// `untagged`; asked by it again (`If-None-Match`), it answers 304 and
    /// sends nothing, as crates.io's index does.
    pub(crate) fn served(
        answers: BTreeMap<String, (u16, Vec<u8>)>,
    ) -> (
        World<impl Fn(&http::Asked<'_>) -> Answer + Send + Sync + 'static>,
        Asked,
    ) {
        let asked: Asked = Arc::default();
        let kept = Arc::clone(&asked);
        let world = World::start(move |question: &http::Asked<'_>| {
            let request = question.request();
            let path = request.target().to_owned();
            let validator = request
                .fields()
                .get("If-None-Match")
                .map(|value| String::from_utf8_lossy(value).trim().to_owned());
            kept.lock()
                .expect("asked")
                .push((path.clone(), validator.clone()));
            let (status, body) = answers.get(&path).cloned().unwrap_or((404, Vec::new()));
            let tag = format!("\"{}\"", atomos_ci::digest::of_bytes(&body));
            match status {
                301 => {
                    Answer::new(status).with("Location", String::from_utf8_lossy(&body).as_ref())
                }
                200 if path.contains("untagged") => Answer::new(status).with_body(body),
                200 if validator.as_ref() == Some(&tag) => Answer::new(304),
                200 => Answer::new(status).with("ETag", &tag).with_body(body),
                _ => Answer::new(status).with_body(body),
            }
        });
        (world, asked)
    }

    /// A server over TLS whose answers `answer` gives, as atomos-ci's fetch
    /// tests stand one up: the watch's fetches are that fetch's.
    pub(crate) struct Tls<F> {
        tls: Arc<tls::Server>,
        answer: F,
    }

    impl<F: Fn(&http::Asked<'_>) -> Answer + Send + Sync + 'static> Origin for Tls<F> {
        fn answer(&self, asked: &http::Asked<'_>) -> Answer {
            (self.answer)(asked)
        }

        fn greeting(&self) -> Greeting {
            Greeting::Tls(Arc::clone(&self.tls))
        }
    }

    /// A world of HTTPS on the loopback: its server, and a client of the
    /// driver's policy trusting the server's certificate alone.
    pub(crate) struct World<F: Fn(&http::Asked<'_>) -> Answer + Send + Sync + 'static> {
        pub(crate) server: http::Server<Tls<F>>,
        pub(crate) client: atomos_https::Client,
    }

    impl<F: Fn(&http::Asked<'_>) -> Answer + Send + Sync + 'static> World<F> {
        /// A world whose server answers as `answer` says, its connections
        /// kept, as the hosts the watch asks keep them.
        pub(crate) fn start(answer: F) -> Self {
            let tls = tls::Server::self_certified("localhost").expect("a server");
            let pem = tls.certificate().to_owned();
            let server = http::Server::start(
                Tls {
                    tls: Arc::new(tls),
                    answer,
                },
                Settings {
                    persistent: true,
                    ..Settings::closing("the watch's fetches' world")
                },
            );
            let client = atomos_https::Client::trusting_only(policy::DRIVER, &pem)
                .expect("a client trusting the world");
            Self { server, client }
        }

        /// The address of `path` in it.
        pub(crate) fn url(&self, path: &str) -> String {
            format!("https://localhost:{}{path}", self.server.address().port())
        }
    }

    /// A `.crate` of `members` as crates.io serves one -- a gzip of a tar
    /// of them, each a header and its data, by the workspace's writer and
    /// encoder -- and its SHA-256.
    pub(crate) fn packed(members: &[(Header<'_>, &[u8])]) -> (Vec<u8>, String) {
        let bytes = gzip(&tar(members));
        let digest = atomos_ci::digest::of_bytes(&bytes);
        (bytes, digest)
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
        let world = server(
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
        let address = world.url("");
        let network = Network::new(
            world.client.clone(),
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
                .contains("the server answered 500")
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
        let (world, asked) = served(
            [
                ("/3/l/lib".to_owned(), (200, entry.clone().into_bytes())),
                ("/un/ta/untagged".to_owned(), (200, untagged.into_bytes())),
                ("/crates/lib/lib-1.0.0.crate".to_owned(), (200, good)),
            ]
            .into(),
        );
        let address = world.url("");
        let state = scratch.path().join("state");
        let downloads = format!("{address}/crates/");
        let first =
            Network::new(world.client.clone(), &address, &downloads, &state).expect("ready");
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
        let second =
            Network::new(world.client.clone(), &address, &downloads, &state).expect("ready");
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
        let third =
            Network::new(world.client.clone(), &address, &downloads, &state).expect("ready");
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
            let fourth =
                Network::new(world.client.clone(), &address, &downloads, &state).expect("ready");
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
    fn what_cannot_be_kept_is_said_and_a_name_of_no_file_is_kept_nowhere() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let entry = |name: &str| {
            format!(
                "{{\"name\":\"{name}\",\"vers\":\"1.0.0\",\"cksum\":\"{}\",\"yanked\":false}}\n",
                "0".repeat(64)
            )
        };
        let (world, _asked) = served(
            [
                ("/3/l/lib".to_owned(), (200, entry("lib").into_bytes())),
                ("/3/a/a.b".to_owned(), (200, entry("a.b").into_bytes())),
            ]
            .into(),
        );
        let address = world.url("");
        let state = scratch.path().join("state");
        let downloads = format!("{address}/crates/");
        std::fs::create_dir_all(state.join(super::COMPARED)).expect("made");
        assert!(Network::new(world.client.clone(), &address, &downloads, &state).is_err());
        std::fs::remove_dir(state.join(super::COMPARED)).expect("removed");
        let network =
            Network::new(world.client.clone(), &address, &downloads, &state).expect("ready");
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
        let world = server([("/3/l/lib".to_owned(), (304, Vec::new()))].into());
        let address = world.url("");
        let network = Network::new(
            world.client.clone(),
            &address,
            &address,
            &scratch.path().join("state"),
        )
        .expect("ready");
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
            atomos_https::Client::new(policy::DRIVER),
            "https://unused.invalid",
            "https://unused.invalid",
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
        let nowhere = format!("file://{}", scratch.path().join("nowhere").display());
        assert!(network.tags(&nowhere).is_err());
        // A second network over the same place fetches the clone it keeps.
        // A revision with no file the units take, nor any at the root:
        // no files, never the whole tree.
        ran(&upstream, "git", &["rm", "--quiet", "NEWS", "other.c"]);
        ran(&upstream, "git", &["commit", "--quiet", "-m", "lib: alone"]);
        ran(&upstream, "git", &["tag", "bare"]);
        let again = Network::new(
            atomos_https::Client::new(policy::DRIVER),
            "https://unused.invalid",
            "https://unused.invalid",
            &scratch.path().join("repositories"),
        )
        .expect("ready");
        assert_eq!(again.tags(&url).expect("listed").len(), 3);
        assert_eq!(again.tree(&url, "bare", &[]).expect("read"), Files::new());
    }

    /// Verifies: REQ-DEP-272, REQ-DEP-274.
    /// Technique: partition -- a page that moved twice answers from where
    /// it moved to last, its page kept nowhere; one that moves to a plain
    /// HTTP address, unread; a server that does not answer, unread; a place
    /// for the repositories that cannot be made, refused.
    #[test]
    fn where_a_page_answers_from_is_followed_through_its_moves() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let world = server(
            [
                ("/old".to_owned(), (301, b"/older".to_vec())),
                ("/older".to_owned(), (301, b"/new".to_vec())),
                ("/new".to_owned(), (200, b"here".to_vec())),
                ("/plain".to_owned(), (301, b"http://localhost/new".to_vec())),
            ]
            .into(),
        );
        let address = world.url("");
        let network = Network::new(
            world.client.clone(),
            &address,
            &address,
            &scratch.path().join("r"),
        )
        .expect("ready");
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
        assert!(
            network
                .answers_at(&format!("{address}/plain"))
                .expect_err("a move to plain HTTP")
                .why
                .contains("no HTTPS one")
        );
        // A port held bound and never listening: it refuses for as long as
        // it is held.
        let (_held, refusing) = atomos_testkit::listening::refusing();
        let nobody = format!("https://localhost:{}/", refusing.port());
        assert!(network.answers_at(&nobody).is_err());
        assert!(network.index("lib").is_ok());
        let unread = Network::new(
            world.client.clone(),
            &nobody,
            &nobody,
            &scratch.path().join("r2"),
        )
        .expect("ready");
        assert!(unread.index("lib").is_err());
        std::fs::write(scratch.path().join("file"), "").expect("written");
        assert!(
            Network::new(
                world.client.clone(),
                &address,
                &address,
                &scratch.path().join("file/r")
            )
            .is_err()
        );
    }

    /// Verifies: REQ-DEP-274 (CONTRIBUTING.md §5d rule 38).
    /// Technique: boundary values of the bound a page or a file of the
    /// watch is read within, a feed's largest and one byte past it
    /// (`atomos_testkit::bound::holds`). Oracle: the one fetch's rule -- an
    /// answer as long as the bound is read whole, one a byte longer is
    /// refused and said for its length, nothing of it kept.
    #[test]
    fn a_page_longer_than_a_feed_is_not_read() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let length = Arc::new(AtomicUsize::new(0));
        let served = Arc::clone(&length);
        let world = World::start(move |_: &http::Asked<'_>| {
            Answer::new(200).with_body(vec![b'a'; served.load(Ordering::SeqCst)])
        });
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let address = world.url("");
        let network = Network::new(
            world.client.clone(),
            &address,
            &address,
            &scratch.path().join("r"),
        )
        .expect("ready");
        let to = scratch.path().join("page");
        let most = u64::try_from(super::super::feeds::MAX_FEED).expect("a size");
        let read = atomos_testkit::bound::holds(
            most,
            |bytes| {
                length.store(usize::try_from(bytes).expect("a size"), Ordering::SeqCst);
                network.get(&world.url("/page"), &to, None)
            },
            |unread| {
                unread
                    .why
                    .contains(&format!("is longer than the {most} bytes it may be"))
                    && !to.exists()
            },
        );
        assert_eq!(read, super::Answered::Held(None));
    }

    /// Verifies: REQ-DEP-279.
    /// Technique: scenario -- a repository's history after a tag up to its
    /// default branch and a newer tag on another branch: each commit once,
    /// with its whole message and its paths; one reachable from the tag
    /// followed, not listed, nor one whose change a stable point followed
    /// holds already as its own commit; a revision that is none, unread.
    /// Oracle: Git's `log --cherry-pick --right-only <since>...<tip>`.
    #[test]
    fn a_repository_s_history_is_read_with_whole_messages() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let upstream = scratch.path().join("upstream");
        std::fs::create_dir_all(upstream.join("src")).expect("made");
        ran(
            &upstream,
            "git",
            &["init", "--quiet", "--initial-branch=main"],
        );
        for (name, value) in [
            ("user.name", "Test"),
            ("user.email", "test@example.invalid"),
        ] {
            ran(&upstream, "git", &["config", name, value]);
        }
        let commit = |path: &str, message: &str| {
            std::fs::write(upstream.join(path), message).expect("written");
            ran(&upstream, "git", &["add", "."]);
            ran(&upstream, "git", &["commit", "--quiet", "-m", message]);
        };
        commit("src/a.c", "the first");
        ran(&upstream, "git", &["tag", "50.0"]);
        commit("src/a.c", "a: bound the read\n\nFixes CVE-2026-0001.");
        ran(
            &upstream,
            "git",
            &["checkout", "--quiet", "-b", "stable", "50.0"],
        );
        commit("src/b.c", "b: on the stable branch");
        ran(&upstream, "git", &["tag", "50.1"]);
        // The fix taken onto the stable branch as a commit of its own.
        ran(&upstream, "git", &["cherry-pick", "main"]);
        ran(&upstream, "git", &["tag", "50.2"]);
        ran(&upstream, "git", &["checkout", "--quiet", "main"]);
        commit("src/c.c", "c: later on the default branch");
        let url = format!("file://{}", upstream.display());
        let network = Network::new(
            atomos_https::Client::new(policy::DRIVER),
            "https://unused.invalid",
            "https://unused.invalid",
            &scratch.path().join("repositories"),
        )
        .expect("ready");
        let read = network
            .history(
                &url,
                "50.0",
                &["refs/remotes/origin/HEAD".to_owned(), "50.1".to_owned()],
            )
            .expect("read");
        let mut said: Vec<(String, String, Vec<String>)> = read
            .iter()
            .map(|change| {
                (
                    change.message(),
                    change.subject.clone(),
                    change.paths.clone(),
                )
            })
            .collect();
        said.sort();
        assert_eq!(
            said,
            [
                (
                    "a: bound the read\n\nFixes CVE-2026-0001.".to_owned(),
                    "a: bound the read".to_owned(),
                    vec!["src/a.c".to_owned()]
                ),
                (
                    "b: on the stable branch".to_owned(),
                    "b: on the stable branch".to_owned(),
                    vec!["src/b.c".to_owned()]
                ),
                (
                    "c: later on the default branch".to_owned(),
                    "c: later on the default branch".to_owned(),
                    vec!["src/c.c".to_owned()]
                ),
            ]
        );
        // A point on the stable branch that holds the fix: the fix on the
        // default branch is not after it.
        let after_the_backport: Vec<String> = network
            .history(&url, "50.2", &["refs/remotes/origin/HEAD".to_owned()])
            .expect("read")
            .into_iter()
            .map(|change| change.subject)
            .collect();
        assert_eq!(after_the_backport, ["c: later on the default branch"]);
        assert!(
            network
                .history(&url, "49.0", &["refs/remotes/origin/HEAD".to_owned()])
                .is_err()
        );
    }

    /// Verifies: REQ-DEP-279.
    /// Technique: partition -- the requests that brought a commit asked of
    /// a GitLab and a GitHub of the test's own on the loopback, each by the
    /// host its repository's address names: answered, the commit unknown
    /// (404), an answer out of form, a host no forge of the table, an
    /// address of no host. Oracle: GitLab's and GitHub's REST interfaces'
    /// paths and answers.
    #[test]
    fn the_requests_that_brought_a_commit_are_asked_of_its_forge() {
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let world = server(
            [
                (
                    format!("/gl/projects/GNOME%2Fapp/repository/commits/{commit}/merge_requests"),
                    (200, br#"[{"iid":3,"labels":["1. Security"]}]"#.to_vec()),
                ),
                (
                    format!("/gl/projects/GNOME%2Fbad/repository/commits/{commit}/merge_requests"),
                    (200, b"{}".to_vec()),
                ),
                (
                    format!("/gh/repos/owner/repository/commits/{commit}/pulls"),
                    (
                        200,
                        br#"[{"number":9,"labels":[{"name":"security"}]}]"#.to_vec(),
                    ),
                ),
            ]
            .into(),
        );
        let address = world.url("");
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let network = Network::new(
            world.client.clone(),
            &address,
            &address,
            &scratch.path().join("r"),
        )
        .expect("ready")
        .with_forges(vec![
            Host {
                host: "gitlab.test".to_owned(),
                forge: Forge::GitLab,
                api: format!("{address}/gl"),
            },
            Host {
                host: "github.test".to_owned(),
                forge: Forge::GitHub,
                api: format!("{address}/gh"),
            },
        ]);
        assert_eq!(
            network.requests("https://gitlab.test/GNOME/app.git", commit),
            Ok(vec![Request {
                number: 3,
                labels: vec!["1. Security".to_owned()],
            }])
        );
        assert_eq!(
            network.requests("https://github.test/owner/repository/", commit),
            Ok(vec![Request {
                number: 9,
                labels: vec!["security".to_owned()],
            }])
        );
        let why = |url: &str| network.requests(url, commit).expect_err("unread").why;
        assert!(why("https://gitlab.test/GNOME/none").contains("knows no such commit"));
        assert!(why("https://gitlab.test/GNOME/bad").contains("no list of requests"));
        assert!(
            why("https://elsewhere.test/a/b")
                .contains("elsewhere.test is no forge the watch knows the interface of")
        );
        assert!(why("elsewhere").contains("names no host and path"));
        // The table the job reads holds every forge the manifests' ported
        // upstreams are served from.
        let network = Network::new(
            world.client.clone(),
            &address,
            &address,
            &scratch.path().join("r2"),
        )
        .expect("ready");
        assert!(
            network
                .forges
                .iter()
                .any(|host| host.host == "gitlab.gnome.org" && host.forge == Forge::GitLab)
        );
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
        assert_eq!(
            host_and_path("https://gitlab.gnome.org/GNOME/gnome-shell.git/"),
            Some(("gitlab.gnome.org", "GNOME/gnome-shell"))
        );
        assert_eq!(host_and_path("https://gitlab.gnome.org/"), None);
        assert_eq!(host_and_path("gitlab.gnome.org/GNOME/x"), None);
    }
}
