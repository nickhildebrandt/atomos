// SPDX-License-Identifier: Apache-2.0

//! Where the watch reads upstreams from: what it asks of a source
//! ([`Upstreams`]), and the network's answer to it ([`Network`]) --
//! crates.io's sparse index and its downloads, the requests that brought a
//! commit asked of its forge's REST interface, GitLab's or GitHub's, by the
//! repository's host ([`FORGES`]), and where a repository answers from,
//! fetched through the one HTTPS client by the driver's policy
//! ([`crate::fetch`]), as the toolchain's snapshot fetches Rust's
//! manifests; a repository kept as a bare clone of Git's own between runs,
//! an archive unpacked by `tar`, and every file's SHA-256 atomos's one,
//! taken in the driver ([`crate::digest`]) in the form `ci/adopted/` keeps
//! them in. The driver starts each of those programs through its one
//! module that starts programs ([`crate::process`]) (decision 0200).

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_https::Client;

use super::feeds::{self, Change, Commit, Entry, Request, Tag};
use crate::fetch::{Body, Fetch};
use crate::process::Program;

/// The client name the watch asks with: nothing of the person running it
/// goes out.
pub const AGENT: &str = "atomos-ci-upstream-watch";

/// crates.io's sparse index.
pub const CRATES_INDEX: &str = "https://index.crates.io";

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
    forges: Vec<Host>,
    scratch: tempfile::TempDir,
    fetched: RefCell<BTreeSet<String>>,
    made: Cell<usize>,
}

impl Network {
    /// The network asked through `client` -- one of the driver's policy,
    /// `atomos_http_agent::policy::DRIVER` -- crates.io at `index` and
    /// `downloads`, the bare clones of repositories kept in `repositories`
    /// between runs.
    ///
    /// # Errors
    ///
    /// [`Unread`]: `repositories` could not be made, or no scratch
    /// directory in it.
    pub fn new(
        client: Client,
        index: &str,
        downloads: &str,
        repositories: &Path,
    ) -> Result<Self, Unread> {
        let made = std::fs::create_dir_all(repositories).and_then(|()| {
            tempfile::Builder::new()
                .prefix(".scratch-")
                .tempdir_in(repositories)
        });
        let scratch = made.map_err(|error| {
            Unread::new(
                format!("the place {}", repositories.display()),
                atomos_error::said(&error),
            )
        })?;
        Ok(Self {
            client,
            index: index.trim_end_matches('/').to_owned(),
            downloads: downloads.trim_end_matches('/').to_owned(),
            repositories: repositories.to_owned(),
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
            made: Cell::new(0),
        })
    }

    /// The network asking the forges `forges` instead of [`FORGES`]: a
    /// forge of the test's own on the loopback.
    #[must_use]
    pub fn with_forges(self, forges: Vec<Host>) -> Self {
        Self { forges, ..self }
    }

    /// `url` fetched into `to`: whether the server held something there --
    /// no where it says it holds nothing (404, 410). No answer larger than a
    /// feed is read at all.
    fn get(&self, url: &str, to: &Path) -> Result<bool, Unread> {
        let most = u64::try_from(super::feeds::MAX_FEED).unwrap_or(u64::MAX);
        let fetched = crate::fetch::fetched(
            &self.client,
            &Fetch::new(url, FETCH, most).agent(AGENT),
            Body::File(to),
        )
        .map_err(unread_by(url))?;
        if fetched.held() {
            return Ok(true);
        }
        if fetched.absent() {
            return Ok(false);
        }
        Err(Unread::new(
            url,
            format!("the server answered {}", fetched.status),
        ))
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

    /// The files of the directory `root`, by their paths beneath it, each
    /// a regular file; a link or any other kind is refused, never followed.
    fn files(root: &Path, what: &str) -> Result<Files, Unread> {
        let mut paths = Vec::new();
        walk(root, "", &mut paths, what)?;
        Self::digested(root, &paths, what)
    }

    /// The files `paths` beneath `root`, each with the SHA-256 of its bytes
    /// ([`sha256_of`]).
    fn digested(root: &Path, paths: &[String], what: &str) -> Result<Files, Unread> {
        let mut files = Files::new();
        for path in paths {
            let bytes = std::fs::read(root.join(path)).map_err(unread_by(what))?;
            files.insert(
                path.clone(),
                File {
                    digest: crate::digest::of_bytes(&bytes),
                    bytes,
                },
            );
        }
        Ok(files)
    }

    /// The archive `archive` unpacked into a directory of its own named
    /// `name`, by `tar`.
    fn unpacked(&self, archive: &Path, name: &str, what: &str) -> Result<PathBuf, Unread> {
        let into = self.scratch(name);
        std::fs::create_dir(&into).map_err(unread_by(what))?;
        let said = Program::new("tar")
            .args([
                "--extract",
                "--no-same-owner",
                "--no-same-permissions",
                "--file",
            ])
            .arg(archive)
            .arg("--directory")
            .arg(&into)
            .output(LOCAL)
            .map_err(unread_by(what))?;
        succeeded(said, what).map(|_| into)
    }
}

impl Upstreams for Network {
    fn index(&self, name: &str) -> Result<Option<Vec<Entry>>, Unread> {
        let url = format!("{}/{}", self.index, index_path(name));
        let to = self.scratch(&format!("index-{name}"));
        if !self.get(&url, &to)? {
            return Ok(None);
        }
        let bytes = std::fs::read(&to).map_err(unread_by(&url))?;
        let entries = feeds::index(name, &bytes).map_err(unread_by(&url))?;
        Ok(Some(entries))
    }

    fn release(&self, name: &str, version: &str, checksum: &str) -> Result<Files, Unread> {
        let file = format!("{name}-{version}.crate");
        let url = format!("{}/{name}/{file}", self.downloads);
        let to = self.scratch(&file);
        if !self.get(&url, &to)? {
            return Err(Unread::new(&url, "the server holds no such file"));
        }
        let packed = std::fs::read(&to).map_err(unread_by(&url))?;
        if crate::digest::of_bytes(&packed) != checksum {
            return Err(Unread::new(
                &url,
                format!("it is not the file of SHA-256 {checksum}"),
            ));
        }
        let into = self.unpacked(&to, &format!("{name}-{version}"), &url)?;
        let inside = format!("{name}-{version}/");
        let files = Self::files(&into, &url)?;
        files
            .into_iter()
            .map(|(path, file)| match path.strip_prefix(&inside) {
                Some(within) => Ok((within.to_owned(), file)),
                None => Err(Unread::new(
                    &url,
                    format!("{path} is outside the crate's one directory"),
                )),
            })
            .collect()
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
        if !self.get(&address, &to)? {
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
        let archive = self.scratch(&format!("{name}.tar"));
        let mut arguments = vec![
            "archive".to_owned(),
            "--format=tar".to_owned(),
            "--output".to_owned(),
        ];
        arguments.push(archive.display().to_string());
        arguments.push(revision.to_owned());
        arguments.push("--".to_owned());
        arguments.extend(paths.iter().map(|path| format!(":(literal){path}")));
        let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        git(Some(&place), &arguments, &[], CLONE, &what)?;
        let into = self.unpacked(&archive, &name, &what)?;
        Self::files(&into, &what)
    }

    fn answers_at(&self, url: &str) -> Result<String, Unread> {
        // Where it answers from, not what: the page is read by no one and
        // kept nowhere, however long a host makes it.
        crate::fetch::fetched(
            &self.client,
            &Fetch::new(url, FETCH, 0).agent(AGENT),
            Body::Unread,
        )
        .map(|fetched| fetched.at)
        .map_err(unread_by(url))
    }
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
fn succeeded(said: crate::process::Said, what: &str) -> Result<Vec<u8>, Unread> {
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

/// Every regular file beneath `directory`, by its path from the root the
/// walk began at (`prefix` the path of `directory`), into `paths`; what
/// cannot be walked, unread as `what`.
fn walk(directory: &Path, prefix: &str, paths: &mut Vec<String>, what: &str) -> Result<(), Unread> {
    let mut entries: Vec<std::fs::DirEntry> = std::fs::read_dir(directory)
        .and_then(Iterator::collect)
        .map_err(unread_by(what))?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let name = entry.file_name();
        let name = name
            .to_str()
            .ok_or_else(|| Unread::new(what, format!("a name beneath {prefix:?} is no UTF-8")))?;
        let path = format!("{prefix}{name}");
        let kind = entry.file_type().map_err(unread_by(what))?;
        if kind.is_dir() {
            walk(&entry.path(), &format!("{path}/"), paths, what)?;
        } else if kind.is_file() {
            let size = entry.metadata().map_err(unread_by(what))?.len();
            if !usize::try_from(size).is_ok_and(|size| size <= super::feeds::MAX_FEED) {
                return Err(Unread::new(
                    what,
                    format!("{path} is larger than {} bytes", super::feeds::MAX_FEED),
                ));
            }
            paths.push(path);
        } else {
            return Err(Unread::new(what, format!("{path} is no regular file")));
        }
    }
    Ok(())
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
mod tests {
    //! The network as the watch reads it, against stand-ins of the test's
    //! own: crates.io's index and downloads and the forges' interfaces
    //! served over HTTPS on the loopback by a server the test's client
    //! alone trusts ([`crate::fetch::tests::World`]), and a Git repository by
    //! its `file://` URL -- the one fetch and the programs the watch starts
    //! (Git, `tar`) run for real, and nothing leaves the machine.

    use std::collections::BTreeMap;
    use std::path::Path;

    use atomos_http_agent::policy;
    use atomos_testkit::http::{Answer, Asked};

    use super::{
        Files, Forge, Host, Network, Upstreams, clone_name, host_and_path, index_path, wanted,
    };
    use crate::fetch::tests::{World, answered, moved, path};
    use crate::process::Program;
    use crate::watch::feeds::Request;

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

    /// The stand-in server: what it answers, by path -- a status and a
    /// body, or a `Location` it moves the asker to; 404 for the rest.
    fn server(
        answers: BTreeMap<String, (u16, Vec<u8>)>,
    ) -> World<impl Fn(&Asked<'_>) -> Answer + Send + Sync + 'static> {
        World::start(move |asked: &Asked<'_>| match answers.get(&path(asked)) {
            Some((301, to)) => moved(&String::from_utf8_lossy(to)),
            Some((status, body)) => answered(*status, body),
            None => answered(404, b""),
        })
    }

    /// A `.crate` of `files` as crates.io serves one -- a gzip of a tar of
    /// them beneath `<directory>/` -- and its SHA-256.
    fn packed(scratch: &Path, directory: &str, files: &[(&str, &str)]) -> (Vec<u8>, String) {
        let root = scratch.join("packing");
        for (path, text) in files {
            let path = root.join(directory).join(path);
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            std::fs::write(path, text).expect("written");
        }
        ran(
            &root,
            "tar",
            &["--create", "--gzip", "--file", "../packed.crate", directory],
        );
        std::fs::remove_dir_all(&root).expect("removed");
        let bytes = std::fs::read(scratch.join("packed.crate")).expect("read");
        let digest = crate::digest::of_bytes(&bytes);
        (bytes, digest)
    }

    /// Verifies: REQ-DEP-269, REQ-DEP-274.
    /// Technique: partition -- crates.io's index: an entry served, none
    /// (404), a server error, an entry out of its form; a `.crate` served
    /// and its files read beneath its one directory with their SHA-256 --
    /// FIPS 180-4's of "abc" (example B.1) -- one of another checksum, one
    /// not served, one with a file outside its directory, one that is no
    /// archive.
    #[test]
    fn crates_io_is_read_through_its_index_and_its_downloads() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let (good, checksum) = packed(
            scratch.path(),
            "lib-1.0.0",
            &[("src/a.rs", "fn a() {}\n"), ("Cargo.toml", "abc")],
        );
        let (stray, stray_checksum) = packed(scratch.path(), "other", &[("a", "a")]);
        let linking = scratch.path().join("packing/lib-4.0.0");
        std::fs::create_dir_all(&linking).expect("made");
        std::os::unix::fs::symlink("/etc/hostname", linking.join("link")).expect("linked");
        let (linked, linked_checksum) = packed(scratch.path(), "lib-4.0.0", &[]);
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
                .release("lib", "9.0.0", &checksum)
                .expect_err("unread")
                .why
                .contains("holds no such file")
        );
        assert!(
            network
                .release("lib", "2.0.0", &stray_checksum)
                .expect_err("unread")
                .why
                .contains("outside the crate's one directory")
        );
        // The file served is the one its SHA-256 names, and no archive: it
        // passes the checksum and is refused as it is unpacked.
        let no_archive = crate::digest::of_bytes(b"no archive");
        let refused = network
            .release("lib", "3.0.0", &no_archive)
            .expect_err("unread");
        assert!(!refused.why.contains("not the file"), "{refused:?}");
        assert!(
            network
                .release("lib", "4.0.0", &linked_checksum)
                .expect_err("unread")
                .why
                .contains("is no regular file")
        );
    }

    /// Verifies: REQ-DEP-274.
    /// Technique: partition -- the files of a tree unpacked: none, read as
    /// none; a name that is no UTF-8 and a file larger than a feed, each
    /// the source unread.
    #[test]
    fn a_tree_s_files_are_named_in_utf_8_and_bounded() {
        use std::os::unix::ffi::OsStrExt as _;
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let place = |name: &str| {
            let place = scratch.path().join(name);
            std::fs::create_dir(&place).expect("made");
            place
        };
        assert_eq!(
            Network::files(&place("empty"), "empty").expect("read"),
            Files::new()
        );
        let odd = place("odd");
        std::fs::write(odd.join(std::ffi::OsStr::from_bytes(b"\xff")), "x").expect("written");
        assert!(
            Network::files(&odd, "odd")
                .expect_err("unread")
                .why
                .contains("is no UTF-8")
        );
        let large = place("large");
        std::fs::File::create(large.join("big"))
            .and_then(|file| {
                file.set_len(u64::try_from(super::super::feeds::MAX_FEED + 1).expect("a size"))
            })
            .expect("made");
        assert!(
            Network::files(&large, "large")
                .expect_err("unread")
                .why
                .contains("big is larger than")
        );
    }

    /// Verifies: REQ-DEP-269.
    /// Technique: scenario -- a repository by its URL, cloned once a run:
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
        let world = World::start(move |_: &Asked<'_>| {
            answered(200, &vec![b'a'; served.load(Ordering::SeqCst)])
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
                network.get(&world.url("/page"), &to)
            },
            |unread| {
                unread
                    .why
                    .contains(&format!("is longer than the {most} bytes it may be"))
                    && !to.exists()
            },
        );
        assert!(read);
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
