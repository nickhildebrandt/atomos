// SPDX-License-Identifier: Apache-2.0

//! Where the watch reads upstreams from: what it asks of a source
//! ([`Upstreams`]), and the network's answer to it ([`Network`]) --
//! crates.io's sparse index and its downloads fetched with `curl`, as the
//! toolchain's snapshot fetches Rust's manifests, a repository kept as a
//! bare clone of Git's own between runs, an archive unpacked by `tar` and
//! every file's SHA-256 taken by `sha256sum`, the form `ci/adopted/` keeps
//! them in. The driver starts each program through its one module that
//! starts programs ([`crate::process`]) and links no network client and
//! no digest of its own (decision 0200): until a fetch of the product's
//! own reaches the driver (decision 0200's bridge, block cirust7), these
//! are its fetches.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::feeds::{self, Commit, Entry, Tag};
use crate::process::Program;

/// The client name the watch asks with: nothing of the person running it
/// goes out.
pub const AGENT: &str = "atomos-ci-upstream-watch";

/// crates.io's sparse index.
pub const CRATES_INDEX: &str = "https://index.crates.io";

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
    /// Its SHA-256, as `sha256sum` writes it.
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
}

/// The one file of `url` that `files` holds, as `sha256sum` asked of one
/// file says it; a file it said nothing of is no file had.
fn only(files: Files, url: &str) -> Result<File, Unread> {
    files
        .into_values()
        .next()
        .ok_or_else(|| Unread::new(url, "sha256sum said no digest"))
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
    scratch: tempfile::TempDir,
    fetched: RefCell<BTreeSet<String>>,
    made: Cell<usize>,
}

impl Network {
    /// The network, crates.io at `index` and `downloads`, the bare clones
    /// of repositories kept in `repositories` between runs.
    ///
    /// # Errors
    ///
    /// [`Unread`]: `repositories` could not be made, or no scratch
    /// directory in it.
    pub fn new(index: &str, downloads: &str, repositories: &Path) -> Result<Self, Unread> {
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
            index: index.trim_end_matches('/').to_owned(),
            downloads: downloads.trim_end_matches('/').to_owned(),
            repositories: repositories.to_owned(),
            scratch,
            fetched: RefCell::new(BTreeSet::new()),
            made: Cell::new(0),
        })
    }

    /// `url` fetched into `to`, a feed's size at most: whether the server
    /// held something there -- no where it says it holds nothing (404,
    /// 410).
    fn get(url: &str, to: &Path) -> Result<bool, Unread> {
        let most = u64::try_from(super::feeds::MAX_FEED).unwrap_or(u64::MAX);
        Self::bounded(url, to, (most, FETCH))
    }

    /// `url` fetched into `to`, of at most `most` bytes within `within`:
    /// whether the server held something there.
    fn bounded(url: &str, to: &Path, (most, within): (u64, Duration)) -> Result<bool, Unread> {
        let said = Program::new("curl")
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
                "%{http_code}",
                "--output",
            ])
            .arg(to)
            .arg(url)
            .output(within)
            .map_err(unread_by(url))?;
        let code = String::from_utf8_lossy(&said.output);
        match (said.exit.success(), code.trim()) {
            (true, "200") => Ok(true),
            (true, "404" | "410") => Ok(false),
            (true, other) => Err(Unread::new(url, format!("the server answered {other}"))),
            (false, _) => Err(Unread::new(url, last(&said.errors))),
        }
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

    /// The files `paths` beneath `root`, each with its SHA-256.
    fn digested(root: &Path, paths: &[String], what: &str) -> Result<Files, Unread> {
        if paths.is_empty() {
            return Ok(Files::new());
        }
        let said = Program::new("sha256sum")
            .arg("--")
            .args(paths)
            .current_dir(root)
            .output(LOCAL)
            .map_err(unread_by(what))?;
        let output = succeeded(said, what)?;
        let text = String::from_utf8_lossy(&output);
        let digests = atomos_conformance::origin::sums::read(&text).map_err(unread_by(what))?;
        let mut files = Files::new();
        for (path, kept) in digests {
            let bytes = std::fs::read(root.join(&path)).map_err(unread_by(what))?;
            files.insert(
                path,
                File {
                    digest: kept.digest,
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
        if !Self::get(&url, &to)? {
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
        if !Self::get(&url, &to)? {
            return Err(Unread::new(&url, "the server holds no such file"));
        }
        let directory = to.parent().unwrap_or(self.scratch.path());
        let named = to
            .file_name()
            .map(|name| name.to_string_lossy().into_owned());
        let digest = Self::digested(directory, &named.into_iter().collect::<Vec<_>>(), &url)?
            .into_values()
            .next()
            .map(|file| file.digest);
        if digest.as_deref() != Some(checksum) {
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

    fn page(&self, url: &str) -> Result<String, Unread> {
        let to = self.scratch("page");
        if !Self::get(url, &to)? {
            return Err(Unread::new(url, "the server holds no such page"));
        }
        let bytes = std::fs::read(&to).map_err(unread_by(url))?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn file(&self, url: &str) -> Result<File, Unread> {
        let name = "archive";
        let to = self.scratch(name);
        if !Self::bounded(url, &to, (MOST_ARCHIVE, ARCHIVE))? {
            return Err(Unread::new(url, "the server holds no such file"));
        }
        let directory = to.parent().unwrap_or(self.scratch.path());
        let named = to
            .file_name()
            .map(|named| named.to_string_lossy().into_owned());
        only(
            Self::digested(directory, &named.into_iter().collect::<Vec<_>>(), url)?,
            url,
        )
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
    //! own: crates.io's index and downloads served over HTTP on the
    //! loopback, and a Git repository by its `file://` URL -- the programs
    //! the watch starts (`curl`, Git, `tar`, `sha256sum`) run for real, and
    //! nothing leaves the machine.

    use std::collections::BTreeMap;
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::net::TcpListener;
    use std::path::Path;

    use super::{Files, Network, Upstreams, clone_name, index_path, wanted};
    use crate::process::Program;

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
    fn server(answers: BTreeMap<String, (u16, Vec<u8>)>) -> String {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a socket");
        let address = format!("http://{}", listener.local_addr().expect("its address"));
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut line = String::new();
                let mut reader = BufReader::new(stream.try_clone().expect("a stream"));
                let _ = reader.read_line(&mut line);
                while reader.read_line(&mut String::new()).unwrap_or(0) > 2 {}
                let path = line.split(' ').nth(1).unwrap_or("").to_owned();
                let (status, body) = answers.get(&path).cloned().unwrap_or((404, Vec::new()));
                let moved = if status == 301 {
                    format!("Location: {}\r\n", String::from_utf8_lossy(&body))
                } else {
                    String::new()
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\n{moved}Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(&body);
            }
        });
        address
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
        let digest = String::from_utf8(ran(scratch, "sha256sum", &["packed.crate"])).expect("text");
        let bytes = std::fs::read(scratch.join("packed.crate")).expect("read");
        (bytes, digest[..64].to_owned())
    }

    /// Verifies: REQ-DEP-269, REQ-DEP-274.
    /// Technique: partition -- crates.io's index: an entry served, none
    /// (404), a server error, an entry out of its form; a `.crate` served
    /// and its files read beneath its one directory with their SHA-256, one
    /// of another checksum, one not served, one with a file outside its
    /// directory, one that is no archive.
    #[test]
    fn crates_io_is_read_through_its_index_and_its_downloads() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let (good, checksum) = packed(
            scratch.path(),
            "lib-1.0.0",
            &[("src/a.rs", "fn a() {}\n"), ("Cargo.toml", "x")],
        );
        let (stray, stray_checksum) = packed(scratch.path(), "other", &[("a", "a")]);
        let linking = scratch.path().join("packing/lib-4.0.0");
        std::fs::create_dir_all(&linking).expect("made");
        std::os::unix::fs::symlink("/etc/hostname", linking.join("link")).expect("linked");
        let (linked, linked_checksum) = packed(scratch.path(), "lib-4.0.0", &[]);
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
        assert_eq!(files["src/a.rs"].digest.len(), 64);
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
        std::fs::write(scratch.path().join("no-archive"), "no archive").expect("written");
        let said =
            String::from_utf8(ran(scratch.path(), "sha256sum", &["no-archive"])).expect("text");
        assert!(network.release("lib", "3.0.0", &said[..64]).is_err());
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

    /// Verifies: REQ-CI-6181. Technique: fault-injection. Oracle: the
    /// fetch's definition -- `sha256sum` asked of one file and saying
    /// nothing leaves no file had, said so.
    #[test]
    fn an_archive_sha256sum_says_nothing_of_is_no_file() {
        let unread =
            super::only(super::Files::new(), "https://e.org/x.tar.gz").expect_err("no digest said");
        assert_eq!(
            (unread.what.as_str(), unread.why.as_str()),
            ("https://e.org/x.tar.gz", "sha256sum said no digest")
        );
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
        let network = Network::new(
            "http://unused",
            "http://unused",
            &scratch.path().join("repositories"),
        )
        .expect("ready");
        assert_eq!(
            network.page(&format!("{address}/list/")).expect("read"),
            "<a href=\"t1.tar.gz\">\u{fffd}</a>"
        );
        assert!(network.page(&format!("{address}/gone/")).is_err());
        let archive = network
            .file(&format!("{address}/t1.tar.gz"))
            .expect("fetched");
        assert_eq!(archive.bytes, b"cases");
        // `printf cases | sha256sum`.
        assert_eq!(
            archive.digest,
            "352b84777d8dd96ac9c0b3c170ecb2c7cca7fc2dbae41a1ec1ed4286fb2c43db"
        );
        assert!(network.file(&format!("{address}/gone.tar.gz")).is_err());
    }
}
