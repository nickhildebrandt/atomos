// SPDX-License-Identifier: Apache-2.0

//! The repository a run gates, as Git says it: its root, and the tree its
//! index holds -- what the next commit would be, never the working
//! directory around it (decision 0200, defect D9 of the CI research).

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_conformance::{Tree, pathspec};

use crate::process::{self, Program};

/// How long Git may take to answer.
const WITHIN: Duration = Duration::from_secs(300);

/// Why the repository could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Git could not be started, or ran too long.
    #[error("Git could not be asked")]
    Asked(#[from] process::Error),
    /// Git refused.
    #[error("{asked} failed: {said}")]
    Refused {
        /// What was asked.
        asked: String,
        /// What Git said.
        said: String,
    },
    /// The files written out could not be made read-only.
    #[error("the index's files written out could not be made read-only")]
    Unmoded(#[source] std::io::Error),
    /// No directory could be made to write the index's files into.
    #[error(
        "no directory could be made in {} to write the index's files into",
        .within.display()
    )]
    Scratch {
        /// Where it was to be made.
        within: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The directory a commit's tree was to be laid out in could not be
    /// made.
    #[error("the directory {} could not be made", .directory.display())]
    Unmade {
        /// The directory.
        directory: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// Neither `XDG_CACHE_HOME` nor `HOME` names a directory of the
    /// person's own to write the index's files into.
    #[error("no directory of the person's own to write the index's files into")]
    Placeless(#[source] atomos_directories::Error),
    /// Symbolic links stand where the rules or the tools read: above a path
    /// a place names, which hides every file beneath it from the rules, or,
    /// for the tools, among the files themselves. Cargo, the compiler and
    /// the tools would follow them, where the rules read a link's text
    /// alone.
    #[error(
        "the tree read holds symbolic links that Cargo and the tools would follow and the rules do not read: {}",
        .0.join(", ")
    )]
    Linked(Vec<String>),
    /// Git answered what is not its form.
    #[error("Git's answer to {asked} is not in its form")]
    Malformed {
        /// What was asked.
        asked: String,
        /// Why.
        #[source]
        source: Malformed,
    },
}

/// Which Git a question is asked of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Git<'a> {
    /// The caller's: `GIT_DIR`, `GIT_WORK_TREE` and `GIT_INDEX_FILE` taken
    /// as its environment sets them -- the index a commit's hook is given
    /// among them.
    #[default]
    Inherited,
    /// The repository at the directory asked in, and no other: none of
    /// those variables taken from the environment, and the index at the
    /// path given where one is -- a reading that a hook's environment
    /// cannot point elsewhere, and an index of its own to write.
    Alone(Option<&'a Path>),
}

/// What Git said, asked in `directory` with `arguments` of `git`, however
/// it ended; and the question, as a person types it.
///
/// # Errors
///
/// Git could not be started, or ran too long.
pub(crate) fn said(
    directory: &Path,
    arguments: &[&str],
    git: Git<'_>,
) -> Result<(process::Said, String), Error> {
    let program = git_of(directory, arguments, git);
    let said = program.output(WITHIN)?;
    Ok((said, program.said()))
}

/// The variables by which Git's caller points it at another repository,
/// working tree or index than the directory it is asked in holds: what a
/// question of [`Git::Alone`] takes none of -- the mutation stage's every
/// question among them.
pub(crate) const LOCATING: [&str; 3] = ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"];

/// Git, to be asked in `directory` with `arguments`, of `git`.
fn git_of(directory: &Path, arguments: &[&str], git: Git<'_>) -> Program {
    let mut program = Program::new("git").args(arguments).current_dir(directory);
    if let Git::Alone(index) = git {
        program = LOCATING.into_iter().fold(program, Program::env_remove);
        if let Some(index) = index {
            program = program.env("GIT_INDEX_FILE", index);
        }
    }
    program
}

/// Git's answer, asked in `directory`, as bytes.
///
/// # Errors
///
/// Git could not be asked, or refused.
pub(crate) fn asked(
    directory: &Path,
    arguments: &[&str],
    input: Option<Vec<u8>>,
) -> Result<Vec<u8>, Error> {
    asked_of(directory, arguments, input, Git::Inherited)
}

/// Git's answer, asked in `directory` of `git`, as bytes.
///
/// # Errors
///
/// Git could not be asked, or refused.
pub(crate) fn asked_of(
    directory: &Path,
    arguments: &[&str],
    input: Option<Vec<u8>>,
    git: Git<'_>,
) -> Result<Vec<u8>, Error> {
    let mut program = git_of(directory, arguments, git);
    if let Some(input) = input {
        program = program.input(input);
    }
    answered(&program, WITHIN)
}

/// What Git, started as `program`, answered within `within`: its output
/// where it ended well.
fn answered(program: &Program, within: Duration) -> Result<Vec<u8>, Error> {
    let said = program.output(within)?;
    if said.exit.success() {
        Ok(said.output)
    } else {
        Err(Error::Refused {
            asked: program.said(),
            said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
        })
    }
}

/// The root of the Git work tree `directory` is in.
///
/// # Errors
///
/// Git could not say: no repository there.
pub fn root(directory: &Path) -> Result<PathBuf, Error> {
    root_of(directory, Git::Inherited)
}

/// The root of the Git work tree `directory` is in, as `git` says it.
///
/// # Errors
///
/// Git could not say: no repository there.
pub(crate) fn root_of(directory: &Path, git: Git<'_>) -> Result<PathBuf, Error> {
    let said = asked_of(directory, &["rev-parse", "--show-toplevel"], None, git)?;
    Ok(PathBuf::from(
        String::from_utf8_lossy(&said).trim_end_matches('\n'),
    ))
}

/// The files under `places` as the working directory at `root` holds them:
/// each file the index tracks and each it does not that Git does not ignore,
/// with the bytes on the disk -- what a build compiles, and so what a
/// coverage run measured (decision 0358). A tracked file gone from the disk
/// is none, and so is a symbolic link, which [`index`] reads as no file
/// either.
///
/// # Errors
///
/// Git could not be asked or refused; a file could not be read.
pub fn working(root: &Path, places: &[&str]) -> Result<Tree, Error> {
    let mut arguments = vec![
        "--no-optional-locks",
        "ls-files",
        "-z",
        "--cached",
        "--others",
        "--exclude-standard",
        "--",
    ];
    arguments.extend(places);
    let mut tree = Tree::new();
    for path in names(&asked(root, &arguments, None)?) {
        let at = root.join(&path);
        if std::fs::symlink_metadata(&at).is_ok_and(|kind| kind.is_file()) {
            let bytes = std::fs::read(&at).map_err(|source| Error::Refused {
                asked: format!("reading {path}"),
                said: atomos_error::said(&source),
            })?;
            tree.insert(path, bytes);
        }
    }
    Ok(tree)
}

/// The files of the index under `places`, each with what the index holds of
/// it: the tree the next commit would be. The empty place is every file. A
/// symbolic link a place names is the tree's, for the rule that reads it; one
/// above a path a place names is refused: Git's pathspecs pass over it,
/// and all beneath it would be hidden from the rules.
///
/// # Errors
///
/// Git could not be asked, refused, or answered out of its form; a link
/// stands above a path a place names.
pub fn index(root: &Path, places: &[&str]) -> Result<Tree, Error> {
    read(root, None, places)
}

/// The files of `places` in the tree `revision` names, read as [`index`]
/// reads the index's: the tree that commit holds. The empty place is every
/// file.
///
/// # Errors
///
/// Git could not be asked, refused, or answered out of its form; a link
/// stands above a path a place names.
pub fn committed(root: &Path, revision: &str, places: &[&str]) -> Result<Tree, Error> {
    read(root, Some(revision), places)
}

/// The tree `revision` names, or the index where it names none, under
/// `places`, a link above any of them refused.
fn read(root: &Path, revision: Option<&str>, places: &[&str]) -> Result<Tree, Error> {
    let listed = listed(root, revision, places, Git::Inherited)?;
    unhidden(root, revision, places, &listed, false)?;
    tree_of(&listed, &|objects| {
        asked(root, &["cat-file", "--batch"], Some(objects.into_bytes()))
    })
}

/// Git asked for the entries of the tree `revision` names, or of the index
/// where it names none, under `places`. The empty place is the whole tree,
/// which Git is asked for by naming no place: it takes an empty one for no
/// path at all. A commit's tree is asked in Git's own form, which
/// [`listed`] writes in the index's: a `--format` would quote a path that
/// holds a byte outside printable ASCII, even where `-z` is given.
fn arguments<'a>(revision: Option<&'a str>, places: &[&'a str]) -> Vec<&'a str> {
    let mut arguments = match revision {
        Some(revision) => vec!["ls-tree", "-r", "-z", "--full-tree", revision, "--"],
        None => vec!["ls-files", "--stage", "-z", "--"],
    };
    if !places.contains(&"") {
        arguments.extend(places);
    }
    arguments
}

/// Git's answer for the entries [`arguments`] asks of `git`, in the form of
/// `ls-files --stage -z`: a commit's tree in the index's form, so that one
/// reading serves both.
///
/// # Errors
///
/// Git could not be asked, or refused.
pub(crate) fn listed(
    root: &Path,
    revision: Option<&str>,
    places: &[&str],
    git: Git<'_>,
) -> Result<Vec<u8>, Error> {
    if revision.is_none() {
        return asked_of(root, &arguments(revision, places), None, git);
    }
    // `ls-tree` takes no pathspec magic: a glob's folder before its first
    // pattern is asked, and the entries its pattern takes kept.
    let asked: Vec<&str> = places.iter().map(|place| glob_folder(place)).collect();
    let said = staged_form(&asked_of(root, &arguments(revision, &asked), None, git)?);
    Ok(if asked == places {
        said
    } else {
        named_by(&said, places)
    })
}

/// The place Git's `ls-tree` is asked for `place`: a glob's folders before
/// its first pattern -- the whole tree where it begins with one -- and
/// every other place as written.
fn glob_folder(place: &str) -> &str {
    let Some(pattern) = place.strip_prefix(":(glob)") else {
        return place;
    };
    let mut end = 0;
    for name in pattern.split_inclusive('/') {
        if name.contains(['*', '?']) || !name.ends_with('/') {
            break;
        }
        end += name.len();
    }
    &pattern[..end]
}

/// The entries of `listed`, in the form of `ls-files --stage -z`, whose
/// paths a place of `places` names ([`pathspec::named`]).
fn named_by(listed: &[u8], places: &[&str]) -> Vec<u8> {
    let mut kept = Vec::with_capacity(listed.len());
    for entry in listed
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
    {
        let path = entry
            .iter()
            .position(|byte| *byte == b'\t')
            .map_or(&[][..], |tab| &entry[tab + 1..]);
        let path = String::from_utf8_lossy(path);
        if places.iter().any(|place| pathspec::named(&path, place)) {
            kept.extend_from_slice(entry);
            kept.push(0);
        }
    }
    kept
}

/// `said`, `ls-tree -z`'s entries -- each a mode, a type and an object
/// before a tab and the path -- in the form of `ls-files --stage -z`: the
/// mode, the object and the stage 0.
fn staged_form(said: &[u8]) -> Vec<u8> {
    let mut written = Vec::with_capacity(said.len());
    for entry in said
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
    {
        let tab = entry
            .iter()
            .position(|byte| *byte == b'\t')
            .unwrap_or(entry.len());
        let mut head = entry[..tab].split(|byte| *byte == b' ');
        let mode = head.next().unwrap_or_default();
        let object = head.nth(1).unwrap_or_default();
        written.extend_from_slice(mode);
        written.push(b' ');
        written.extend_from_slice(object);
        written.extend_from_slice(b" 0");
        written.extend_from_slice(&entry[tab..]);
        written.push(0);
    }
    written
}

/// Whether the symbolic links of the tree `revision` names, or of the index
/// where it names none, hide nothing from `places`, `listed` Git's answer
/// for them: no link stands above a path a place names ([`pathspec::beneath`]), and,
/// where `named` too, no place names a link. Git's pathspecs list no link
/// above what they name -- a link is no directory to it, and nothing
/// beneath one is in the index -- while Cargo, the compiler and the tools
/// would follow it to whatever it points at, which no rule reads: a
/// `.cargo` linked out of the repository, its configuration with it, or a
/// member's directory, its manifest and sources with it.
///
/// # Errors
///
/// Git could not be asked, refused, or answered out of its form; the links
/// that hide, each named.
fn unhidden(
    root: &Path,
    revision: Option<&str>,
    places: &[&str],
    listed: &[u8],
    named: bool,
) -> Result<(), Error> {
    let shown = links(listed, &arguments(revision, places))?;
    let mut refused: Vec<String> = if named { shown.clone() } else { Vec::new() };
    // A place that names every path names every link, and hides none.
    if !places.contains(&"") {
        let every = arguments(revision, &[""]);
        let all = self::listed(root, revision, &[""], Git::Inherited)?;
        refused.extend(
            links(&all, &every)?
                .into_iter()
                .filter(|link| !shown.contains(link))
                .filter(|link| places.iter().any(|place| pathspec::beneath(link, place))),
        );
    }
    refused.sort();
    if refused.is_empty() {
        Ok(())
    } else {
        Err(Error::Linked(refused))
    }
}

/// The regular files and the symbolic links of the tree `revision` names,
/// or of the index where it names none: each one's object and path, in
/// the order of their paths -- a link's object the path it points at, so
/// that a fold which changes only where a link points is compared as a
/// change of its text.
///
/// # Errors
///
/// Git could not be asked, refused, or answered out of its form.
pub fn files(root: &Path, revision: Option<&str>) -> Result<Vec<(String, String)>, Error> {
    listing(
        &listed(root, revision, &[""], Git::Inherited)?,
        &arguments(revision, &[""]),
        &[REGULAR, EXECUTABLE, LINK],
    )
}

/// The mode Git records a regular file with.
const REGULAR: &str = "100644";

/// The mode Git records an executable file with.
const EXECUTABLE: &str = "100755";

/// The mode Git records a symbolic link with.
const LINK: &str = "120000";

/// `listed`, Git's answer to `arguments` in the form of `ls-files --stage
/// -z`, read: the object and path of each entry of one of the modes
/// `kept`.
///
/// # Errors
///
/// An answer out of that form.
fn listing(
    listed: &[u8],
    arguments: &[&str],
    kept: &[&str],
) -> Result<Vec<(String, String)>, Error> {
    entries(listed)
        .map(|entries| {
            entries
                .into_iter()
                .filter(|(mode, _, _)| kept.contains(&mode.as_str()))
                .map(|(_, object, path)| (object, path))
                .collect()
        })
        .map_err(|source| Error::Malformed {
            asked: format!("git {}", arguments.join(" ")),
            source,
        })
}

/// `listed`, Git's answer to `arguments` in the form of `ls-files --stage
/// -z`, read: the paths of its symbolic links.
///
/// # Errors
///
/// An answer out of that form.
fn links(listed: &[u8], arguments: &[&str]) -> Result<Vec<String>, Error> {
    linked(listed).map_err(|source| Error::Malformed {
        asked: format!("git {}", arguments.join(" ")),
        source,
    })
}

/// The bytes of each of `objects`, in order.
///
/// # Errors
///
/// Git could not be asked, refused, or answered out of its form.
pub fn objects(root: &Path, objects: &[String]) -> Result<Vec<Vec<u8>>, Error> {
    objects_of(root, objects, Git::Inherited)
}

/// The bytes of each of `objects`, in order, read by `git`.
///
/// # Errors
///
/// Git could not be asked, refused, or answered out of its form.
pub(crate) fn objects_of(
    root: &Path,
    objects: &[String],
    git: Git<'_>,
) -> Result<Vec<Vec<u8>>, Error> {
    if objects.is_empty() {
        return Ok(Vec::new());
    }
    let mut asked_for = String::new();
    for object in objects {
        asked_for.push_str(object);
        asked_for.push('\n');
    }
    let answered = asked_of(
        root,
        &["cat-file", "--batch"],
        Some(asked_for.into_bytes()),
        git,
    )?;
    blobs(&answered, objects.len())
}

/// The bytes of each of the `asked` objects `answered`, Git's answer to
/// `cat-file --batch`.
///
/// # Errors
///
/// An answer out of its form, or of another number of objects.
pub(crate) fn blobs(answered: &[u8], asked: usize) -> Result<Vec<Vec<u8>>, Error> {
    let malformed = |source| Error::Malformed {
        asked: "git cat-file --batch".to_owned(),
        source,
    };
    let blobs = batch(answered).map_err(malformed)?;
    if blobs.len() == asked {
        Ok(blobs)
    } else {
        Err(malformed(Malformed::Count {
            asked,
            answered: blobs.len(),
        }))
    }
}

/// The directory of the person's own the index's files are written out
/// in: `atomos-ci` in their cache directory `cache_home`, as
/// `atomos_directories` finds it -- `$XDG_CACHE_HOME`, or
/// `$HOME/.cache`, each where it is absolute. Never the shared directory
/// for temporary files: Cargo reads its configuration from every directory
/// above the one it runs in, and another user may write
/// `/tmp/.cargo/config.toml`.
///
/// # Errors
///
/// [`Error::Placeless`] where no cache directory is known.
pub fn scratch(cache_home: Result<&Path, atomos_directories::Error>) -> Result<PathBuf, Error> {
    Ok(cache_home.map_err(Error::Placeless)?.join("atomos-ci"))
}

/// The files of the index under `places` written to a directory of their
/// own, made in `within` -- which is made first, readable by its owner
/// alone, where it is missing -- as the index holds them, the modes
/// recorded. A symbolic link among them, or above a path a place names, is
/// refused: what Cargo and the tools read must be what the
/// rules read, and they would follow it where the rules read its text. It
/// is the tree the next commit would be, for the
/// programs that read files and not Git, out of the repository, so that
/// nothing of its working tree -- no file beside the index, no
/// configuration of Cargo's in a directory above -- reaches them. The
/// directory is removed when the answer is dropped.
///
/// # Errors
///
/// Git could not be asked, refused, or answered out of its form; a file
/// is a symbolic link, or one stands above a path a place names; no
/// directory could be made.
pub fn export(root: &Path, places: &[&str], within: &Path) -> Result<tempfile::TempDir, Error> {
    use std::os::unix::fs::DirBuilderExt as _;
    let staged = listed(root, None, places, Git::Inherited)?;
    unhidden(root, None, places, &staged, true)?;
    let listed: Vec<u8> = listing(&staged, &arguments(None, places), &[REGULAR, EXECUTABLE])?
        .into_iter()
        .flat_map(|(_, path)| path.into_bytes().into_iter().chain([0]))
        .collect();
    let unmade = |source| Error::Scratch {
        within: within.to_owned(),
        source,
    };
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(within)
        .map_err(unmade)?;
    let into = tempfile::Builder::new()
        .prefix("atomos-ci-index-")
        .tempdir_in(within)
        .map_err(unmade)?;
    let prefix = format!("--prefix={}/", into.path().display());
    asked(
        root,
        &["checkout-index", "-z", "--stdin", &prefix],
        Some(listed),
    )
    .map(|_| into)
}

/// The index's files under some places written out once for every job of
/// a run that hands them to a tool ([`shared`]), every file and directory
/// in it made read-only, so that no job writes where another reads: a tool
/// that would write there fails and says so, rather than change what the
/// others judge. Made writable by its owner again, and removed, when
/// dropped.
#[derive(Debug)]
pub struct Shared {
    /// The directory, as [`export`] wrote it.
    directory: tempfile::TempDir,
}

impl Shared {
    /// Where its files are.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.directory.path()
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        // Its directories writable again, so that what they hold can be
        // removed; a mode that cannot be set leaves the directory behind,
        // in the person's own cache, which nothing else reads.
        let _ = moded(self.directory.path(), |_| None, |_| Some(0o700));
    }
}

/// The files of the index under `places` written to a directory of their
/// own in `within`, as [`export`] writes them, and made read-only for the
/// jobs of a run that read them together ([`Shared`]).
///
/// # Errors
///
/// As [`export`]'s; or a mode could not be set.
pub fn shared(root: &Path, places: &[&str], within: &Path) -> Result<Shared, Error> {
    let shared = Shared {
        directory: export(root, places, within)?,
    };
    moded(shared.path(), |mode| Some(mode & !0o222), |_| Some(0o500)).map_err(Error::Unmoded)?;
    Ok(shared)
}

/// Every file under `directory` given the mode `file` makes of its own, and
/// every directory -- `directory` too -- the mode `folder` makes, where one
/// is made: read without recursing, however deep the directories nest.
fn moded(
    directory: &Path,
    file: impl Fn(u32) -> Option<u32>,
    folder: impl Fn(u32) -> Option<u32>,
) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt as _;
    let mut open = vec![directory.to_owned()];
    let mut found = Vec::new();
    while let Some(directory) = open.pop() {
        for entry in std::fs::read_dir(&directory)? {
            let path = entry?.path();
            let kind = std::fs::symlink_metadata(&path)?.file_type();
            if kind.is_dir() {
                open.push(path);
            } else if kind.is_file() {
                found.push((path, false));
            }
        }
        found.push((directory, true));
    }
    for (path, is_folder) in found {
        let mode = std::fs::symlink_metadata(&path)?.permissions().mode() & 0o7777;
        let wanted = if is_folder { folder(mode) } else { file(mode) };
        if let Some(wanted) = wanted {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(wanted))?;
        }
    }
    Ok(())
}

/// Why `commit` is not a commit of the history up to HEAD of the repository
/// at `root` that changes `directory`, or `None` where it is one: what a row
/// of `ci/adopted-advisories.tsv` says of a fix taken over, checked. Git's
/// own variables are left out, so that a run from a hook reads `root`'s
/// repository and no other.
///
/// # Errors
///
/// Git could not be asked.
pub fn landed(root: &Path, commit: &str, directory: &str) -> Result<Option<String>, Error> {
    let answer = |arguments: &[&str]| -> Result<Option<Vec<u8>>, Error> {
        let program = std::env::vars_os()
            .map(|(name, _)| name)
            .filter(|name| name.to_string_lossy().starts_with("GIT_"))
            .fold(
                Program::new("git").args(arguments).current_dir(root),
                Program::env_remove,
            );
        let said = program.output(WITHIN)?;
        Ok(said.exit.success().then_some(said.output))
    };
    let named = format!("{commit}^{{commit}}");
    let Some(full) = answer(&["rev-parse", "--verify", "--quiet", &named])? else {
        return Ok(Some(format!("{commit} is no commit of this history")));
    };
    let full = String::from_utf8_lossy(&full).trim().to_owned();
    if answer(&["merge-base", "--is-ancestor", &full, "HEAD"])?.is_none() {
        return Ok(Some(format!("{commit} is not in the history up to HEAD")));
    }
    let changed = answer(&[
        "diff-tree",
        "--root",
        "--no-commit-id",
        "--name-only",
        "-r",
        &full,
        "--",
        directory,
    ])?
    .unwrap_or_default();
    Ok(String::from_utf8_lossy(&changed)
        .trim()
        .is_empty()
        .then(|| format!("{commit} changes nothing in {directory}")))
}

/// The tree of the entries `listed` -- `git ls-files --stage -z`'s answer --
/// each with its bytes, as `contents` answers for the objects asked of it,
/// a line each, in the form of `git cat-file --batch`.
///
/// # Errors
///
/// An answer out of its form, or what `contents` answered.
pub fn tree_of(
    listed: &[u8],
    contents: &dyn Fn(String) -> Result<Vec<u8>, Error>,
) -> Result<Tree, Error> {
    let malformed = |source| Error::Malformed {
        asked: "git ls-files --stage".to_owned(),
        source,
    };
    let entries = staged(listed).map_err(malformed)?;
    let mut tree = Tree::new();
    for path in linked(listed).map_err(malformed)? {
        tree.insert_link(path);
    }
    if entries.is_empty() {
        return Ok(tree);
    }
    let mut objects = String::new();
    for (object, _) in &entries {
        objects.push_str(object);
        objects.push('\n');
    }
    let blobs = blobs(&contents(objects)?, entries.len())?;
    for ((_, path), bytes) in entries.into_iter().zip(blobs) {
        tree.insert(path, bytes);
    }
    Ok(tree)
}

/// What Git answered out of its form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// A line of `ls-files --stage` that is not mode, object, stage and
    /// path.
    #[error("an entry that is not a mode, an object, a stage and a path: {0:?}")]
    Entry(String),
    /// A header of `cat-file --batch` that is not an object, its type and
    /// size.
    #[error("a header that is not an object, its type and its size: {0:?}")]
    Header(String),
    /// An object's bytes cut short.
    #[error("an object cut short: {0} bytes said, fewer there")]
    Short(usize),
    /// Fewer or more objects than were asked for.
    #[error("{asked} objects asked for, {answered} answered")]
    Count {
        /// Asked.
        asked: usize,
        /// Answered.
        answered: usize,
    },
    /// A line of `diff --unified=0` that is neither a file's header nor a
    /// hunk's in their form.
    #[error("a line of the difference that is not in its form: {0:?}")]
    Difference(String),
    /// A line of `log --format=%H %ct` that is not a commit and its time.
    #[error("a line that is not a commit and its time in seconds since the epoch: {0:?}")]
    Stamp(String),
    /// A field of a raw difference that is not a header with its paths.
    #[error("a raw difference's entry that is not a header and its paths: {0:?}")]
    Raw(String),
    /// An answer of `log --no-walk` that does not name each commit asked
    /// for once, in the order asked.
    #[error("an answer that does not name each of the commits asked for once, in order: {0}")]
    Unanswered(String),
}

/// One file a commit changes, as `git diff-tree --raw` says it: its path,
/// and its mode and object before and after -- zeros where it is not.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Changed {
    /// The file's path.
    pub path: String,
    /// Its mode and object before the change.
    pub before: (String, String),
    /// Its mode and object after it.
    pub after: (String, String),
}

impl From<RawChange> for Changed {
    fn from(change: RawChange) -> Self {
        Self {
            path: change.path,
            before: change.old,
            after: (change.mode, change.object),
        }
    }
}

/// Each file of Git's raw difference ([`raw`]) as a [`Changed`].
fn changed_files(changes: Vec<RawChange>) -> Vec<Changed> {
    changes.into_iter().map(Changed::from).collect()
}

impl Changed {
    /// The change that undoes it: the file put back as it was.
    #[must_use]
    pub fn undone(&self) -> Self {
        Self {
            path: self.path.clone(),
            before: self.after.clone(),
            after: self.before.clone(),
        }
    }
}

/// Every file the commit `to` changes against the commit `from`, each
/// once -- a rename as one file taken out and one put in -- read as the
/// commits are written, never as a replacement makes them.
///
/// # Errors
///
/// Git could not be asked, refused, or answered out of its form.
pub fn changed_between(root: &Path, from: &str, to: &str) -> Result<Vec<Changed>, Error> {
    let arguments = [
        "--no-replace-objects",
        "diff-tree",
        "-z",
        "-r",
        "--no-renames",
        "--raw",
        "--no-abbrev",
        from,
        to,
    ];
    let said = asked(root, &arguments, None)?;
    form(raw(&said).map(changed_files), &arguments)
}

/// Every commit of the history up to `stack` that changes one of `paths`,
/// the newest first, each with every file it changes -- a merge with
/// none -- read as the commits are written.
///
/// # Errors
///
/// Git could not be asked, refused, or answered out of its form.
pub fn changes_of(
    root: &Path,
    stack: &str,
    paths: &[&str],
) -> Result<Vec<(String, Vec<Changed>)>, Error> {
    let literal: Vec<String> = paths
        .iter()
        .map(|path| format!(":(literal){path}"))
        .collect();
    let mut arguments = vec![
        "--no-replace-objects",
        "log",
        "-z",
        "--no-renames",
        "--raw",
        "--no-abbrev",
        "--full-diff",
        "--format=%x01%H",
        stack,
        "--",
    ];
    arguments.extend(literal.iter().map(String::as_str));
    let said = asked(root, &arguments, None)?;
    form(logged(&said), &arguments)
}

/// `read`, an answer to `arguments` read, as this module's error says it.
///
/// # Errors
///
/// The answer was out of its form.
fn form<T>(read: Result<T, Malformed>, arguments: &[&str]) -> Result<T, Error> {
    read.map_err(|source| Error::Malformed {
        asked: format!("git {}", arguments.join(" ")),
        source,
    })
}

/// `said`, `log -z --raw --no-abbrev --format=%x01%H`'s answer, read: each
/// commit, the byte 1 before it, and the files it changes, by the one
/// reader of Git's raw difference ([`raw`]).
///
/// # Errors
///
/// An entry out of its form.
pub fn logged(said: &[u8]) -> Result<Vec<(String, Vec<Changed>)>, Malformed> {
    said.split(|byte| *byte == 1)
        .filter(|commit| !commit.is_empty())
        .map(|commit| {
            let (name, rest) = commit
                .iter()
                .position(|byte| *byte == 0)
                .map_or((commit, &[][..]), |at| (&commit[..at], &commit[at + 1..]));
            let rest = rest.strip_prefix(b"\n").unwrap_or(rest);
            Ok((
                String::from_utf8_lossy(name).trim().to_owned(),
                changed_files(raw(rest)?),
            ))
        })
        .collect()
}

/// The lines of each file under `crates/` that the working tree at `root`
/// adds or alters against the commit `base` (decision 0358, the change's
/// own lines): every line of a hunk's new side, a file moved whole judged
/// by what it changed, and every line of a file Git does not track yet and
/// does not ignore. A line the change only removes is none.
///
/// # Errors
///
/// Git could not be asked or refused; its answer was out of its form; a
/// file it does not track could not be read.
pub fn changed_lines(
    root: &Path,
    base: &str,
) -> Result<std::collections::BTreeMap<String, std::collections::BTreeSet<usize>>, Error> {
    // Read only: no optional lock taken, no stat data of the index
    // refreshed -- a lane's tree is read as it is, never written.
    let difference = [
        "--no-optional-locks",
        "-c",
        "core.quotePath=false",
        "diff",
        "--no-color",
        "--no-ext-diff",
        // The sides' prefixes named, whatever a configuration says of them
        // (`diff.noprefix`, `diff.mnemonicPrefix`).
        "--src-prefix=a/",
        "--dst-prefix=b/",
        "--unified=0",
        "--find-renames",
        "--diff-filter=AMR",
        base,
        "--",
        "crates/",
    ];
    let mut lines = difference_read(&asked(root, &difference, None)?)?;
    let untracked = asked(
        root,
        &[
            "--no-optional-locks",
            "ls-files",
            "--others",
            "--exclude-standard",
            "-z",
            "--",
            "crates/",
        ],
        None,
    )?;
    for path in untracked
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
    {
        let path = String::from_utf8_lossy(path).into_owned();
        let bytes = std::fs::read(root.join(&path)).map_err(|source| Error::Refused {
            asked: format!("reading {path}"),
            said: atomos_error::said(&source),
        })?;
        let count = bytes.split(|byte| *byte == b'\n').count()
            - usize::from(bytes.last().is_none_or(|last| *last == b'\n'));
        lines.insert(path, (1..=count).collect());
    }
    Ok(lines)
}

/// A name Git quoted as C quotes a string, `quoted` its text after the
/// opening quote: the escapes `\"`, `\\`, `\a`, `\b`, `\t`, `\n`, `\v`,
/// `\f`, `\r` and a byte in three octal digits read, the closing quote its
/// end; none where it is out of that form.
fn unquoted(quoted: &str) -> Option<String> {
    let mut bytes = Vec::new();
    let mut rest = quoted.bytes();
    loop {
        match rest.next()? {
            b'"' => break,
            b'\\' => {
                let escaped = rest.next()?;
                bytes.push(match escaped {
                    b'"' | b'\\' => escaped,
                    b'a' => 0x07,
                    b'b' => 0x08,
                    b't' => b'\t',
                    b'n' => b'\n',
                    b'v' => 0x0b,
                    b'f' => 0x0c,
                    b'r' => b'\r',
                    b'0'..=b'3' => {
                        let digit = |byte: u8| (b'0'..=b'7').contains(&byte).then(|| byte - b'0');
                        let (second, third) = (digit(rest.next()?)?, digit(rest.next()?)?);
                        (escaped - b'0') * 64 + second * 8 + third
                    }
                    _ => return None,
                });
            }
            byte => bytes.push(byte),
        }
    }
    rest.next()
        .is_none()
        .then(|| String::from_utf8_lossy(&bytes).into_owned())
}

/// The lines of each file the new side of `difference`, `git diff
/// --unified=0`'s answer, adds or alters: a hunk `@@ -a,b +c,d @@` holds the
/// lines `c` to `c + d - 1` of its file, `d` one where it is not said, none
/// where it is nought; a file the new side does not hold (`+++ /dev/null`)
/// is none.
///
/// # Errors
///
/// A hunk before any file, or a header out of its form.
pub fn hunks(
    difference: &[u8],
) -> Result<std::collections::BTreeMap<String, std::collections::BTreeSet<usize>>, Malformed> {
    let mut lines: std::collections::BTreeMap<String, std::collections::BTreeSet<usize>> =
        std::collections::BTreeMap::new();
    let mut file: Option<String> = None;
    // A file's header runs from its `diff --git` line to its first hunk:
    // within a hunk, a line added that begins `++ ` reads `+++ `.
    let mut header = false;
    let malformed = |line: &str| Malformed::Difference(line.to_owned());
    for line in difference.split(|byte| *byte == b'\n') {
        let line = String::from_utf8_lossy(line);
        if line.starts_with("diff --git ") {
            header = true;
            file = None;
        } else if let Some(path) = line.strip_prefix("+++ ").filter(|_| header) {
            // Git ends the name of a file with a space in it by a tab, and
            // quotes one with a quote, a backslash or a control character.
            let path = path.strip_suffix('\t').unwrap_or(path);
            let path = match path.strip_prefix('"') {
                Some(quoted) => unquoted(quoted).ok_or_else(|| malformed(&line))?,
                None => path.to_owned(),
            };
            file = match path.as_str() {
                "/dev/null" => None,
                _ => Some(
                    path.strip_prefix("b/")
                        .ok_or_else(|| malformed(&line))?
                        .to_owned(),
                ),
            };
        } else if let Some(hunk) = line.strip_prefix("@@ ") {
            header = false;
            let new = hunk
                .split(' ')
                .find_map(|part| part.strip_prefix('+'))
                .ok_or_else(|| malformed(&line))?;
            let number = |text: &str| text.parse::<usize>().map_err(|_| malformed(&line));
            let (start, count) = match new.split_once(',') {
                Some((start, count)) => (number(start)?, number(count)?),
                None => (number(new)?, 1),
            };
            let Some(path) = &file else {
                if count == 0 {
                    continue;
                }
                return Err(malformed(&line));
            };
            lines
                .entry(path.clone())
                .or_default()
                .extend(start..start + count);
        }
    }
    Ok(lines)
}

/// Whether the commit `ancestor` is in the history of `commit` -- it, or
/// one before it -- in the repository at `root`: false where Git cannot
/// say, or either names no commit.
#[must_use]
pub fn is_ancestor(root: &Path, ancestor: &str, commit: &str) -> bool {
    asked(
        root,
        &["merge-base", "--is-ancestor", ancestor, commit],
        None,
    )
    .is_ok()
}

/// The name of the tree the working directory at `root` holds: the object
/// name Git gives the tree of every file it tracks or would track, each as
/// the directory holds it now -- what `git add --all` and `git write-tree`
/// would name -- written into a directory of objects of its own, so that the
/// repository's objects and index are left as they are (a build VM's Git
/// directory is read-only to a lane), in a directory of its own made in
/// the cache directory `directories` names -- made first, readable by its
/// owner alone, where it is missing ([`scratch`]) -- and removed again. Two
/// runs of one tree have one name, whatever their commits (decision 0358: a
/// slowness is judged by two runs of the same tree), and a clean checkout
/// of a commit `c` has the name `git rev-parse c^{tree}` gives, which a
/// landing proves its candidate by (decision 0424).
///
/// # Errors
///
/// No directory could be made for the objects, or Git could not be asked
/// or refused.
pub fn working_tree(
    root: &Path,
    directories: &atomos_directories::Directories,
) -> Result<String, Error> {
    scratch(directories.base(atomos_directories::Base::Cache))
        .and_then(|within| tree_name(root, &within))
}

/// The name of the tree the working directory at `root` holds, its objects
/// written in a directory made in `within` ([`working_tree`]).
///
/// # Errors
///
/// No directory could be made for the objects, or Git could not be asked
/// or refused.
pub fn tree_name(root: &Path, within: &Path) -> Result<String, Error> {
    use std::os::unix::fs::DirBuilderExt as _;
    let line = |said: Vec<u8>| String::from_utf8_lossy(&said).trim().to_owned();
    let objects = line(asked(
        root,
        &[
            "rev-parse",
            "--path-format=absolute",
            "--git-path",
            "objects",
        ],
        None,
    )?);
    let index = line(asked(
        root,
        &["rev-parse", "--path-format=absolute", "--git-path", "index"],
        None,
    )?);
    let unmade = |source| Error::Scratch {
        within: within.to_owned(),
        source,
    };
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(within)
        .map_err(unmade)?;
    let scratch = tempfile::Builder::new()
        .prefix("atomos-tree-")
        .tempdir_in(within)
        .map_err(unmade)?;
    let own_index = scratch.path().join("index");
    // The index's entries spare Git hashing every file again; none yet is
    // an index of nothing.
    if let Err(source) = std::fs::copy(&index, &own_index)
        && source.kind() != std::io::ErrorKind::NotFound
    {
        return Err(unmade(source));
    }
    let own_objects = scratch.path().join("objects");
    std::fs::create_dir(&own_objects).map_err(unmade)?;
    let git = |arguments: &[&str]| {
        let program = Program::new("git")
            .args(arguments)
            .current_dir(root)
            .env("GIT_INDEX_FILE", &own_index)
            .env("GIT_OBJECT_DIRECTORY", &own_objects)
            .env("GIT_ALTERNATE_OBJECT_DIRECTORIES", &objects);
        let said = program.output(WITHIN)?;
        if said.exit.success() {
            Ok(said.output)
        } else {
            Err(Error::Refused {
                asked: program.said(),
                said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
            })
        }
    };
    git(&["add", "--all", "--", "."])?;
    Ok(line(git(&["write-tree"])?))
}

/// The lines `git diff --unified=0` says, `said`, adds or alters, by file
/// ([`hunks`]).
///
/// # Errors
///
/// An answer out of the form.
fn difference_read(
    said: &[u8],
) -> Result<std::collections::BTreeMap<String, std::collections::BTreeSet<usize>>, Error> {
    hunks(said).map_err(|source| Error::Malformed {
        asked: "git diff --unified=0".to_owned(),
        source,
    })
}

/// The entries of `git ls-files --stage -z`: each regular file's object and
/// path; a link is the tree's by its path alone ([`linked`]), and a
/// submodule is no file a rule reads.
///
/// # Errors
///
/// An entry out of the form.
pub fn staged(listed: &[u8]) -> Result<Vec<(String, String)>, Malformed> {
    Ok(entries(listed)?
        .into_iter()
        .filter(|(mode, _, _)| [REGULAR, EXECUTABLE].contains(&mode.as_str()))
        .map(|(_, object, path)| (object, path))
        .collect())
}

/// The symbolic links of `git ls-files --stage -z`, by their paths: what a
/// rule must know is there, since Cargo follows one where the rule reads
/// none.
///
/// # Errors
///
/// An entry out of the form.
pub fn linked(listed: &[u8]) -> Result<Vec<String>, Malformed> {
    let mut links = Vec::new();
    for entry in listed
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
    {
        if let Some((mode, _, path)) = merged(entry)?
            && mode == LINK
        {
            links.push(path.into_owned());
        }
    }
    Ok(links)
}

/// The paths of Git's answer `said`, each ended by a NUL (`-z`).
pub(crate) fn names(said: &[u8]) -> Vec<String> {
    said.split(|byte| *byte == 0)
        .filter(|name| !name.is_empty())
        .map(|name| String::from_utf8_lossy(name).into_owned())
        .collect()
}

/// Every merged entry of `git ls-files --stage -z`: its mode, object and
/// path; an entry of a conflict's stages is none of the index's tree.
pub(crate) fn entries(listed: &[u8]) -> Result<Vec<(String, String, String)>, Malformed> {
    let mut entries = Vec::new();
    for entry in listed
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
    {
        if let Some((mode, object, path)) = merged(entry)? {
            entries.push((mode.into_owned(), object.into_owned(), path.into_owned()));
        }
    }
    Ok(entries)
}

/// One entry of `git ls-files --stage -z`, read where it lies: its mode,
/// object and path where it is merged, none where it is a conflict's
/// stage -- what [`entries`] keeps, and [`linked`] reads of every entry of
/// a whole tree without writing out those it does not keep.
///
/// # Errors
///
/// An entry that is not a mode, an object, a stage and a path.
fn merged(entry: &[u8]) -> Result<Option<Merged<'_>>, Malformed> {
    let malformed = || Malformed::Entry(String::from_utf8_lossy(entry).into_owned());
    let tab = entry
        .iter()
        .position(|byte| *byte == b'\t')
        .ok_or_else(malformed)?;
    // Read as text where each part is one, as written out where it is not:
    // a byte that is no UTF-8's is read as the replacement character.
    let head = String::from_utf8_lossy(&entry[..tab]);
    let path = String::from_utf8_lossy(&entry[tab + 1..]);
    let mut fields = head.split(' ').map(str::len);
    let (Some(mode), Some(object), Some(stage), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(malformed());
    };
    if object == 0 || stage == 0 || path.is_empty() {
        return Err(malformed());
    }
    // Each field by where it lies in the head, a space after each.
    let staged = part(&head, mode + object + 2, stage);
    Ok((staged == "0").then(|| (part(&head, 0, mode), part(&head, mode + 1, object), path)))
}

/// The `length` bytes of `head` from `from`, borrowed where `head` is.
fn part<'a>(head: &Cow<'a, str>, from: usize, length: usize) -> Cow<'a, str> {
    match head {
        Cow::Borrowed(head) => {
            let head: &'a str = head;
            Cow::Borrowed(&head[from..from + length])
        }
        Cow::Owned(head) => Cow::Owned(head[from..from + length].to_owned()),
    }
}

/// A merged entry's mode, object and path ([`merged`]).
type Merged<'a> = (Cow<'a, str>, Cow<'a, str>, Cow<'a, str>);

/// The objects of `git cat-file --batch`'s answer, in order: each a header
/// line `<object> <type> <size>`, its bytes and a line's end.
///
/// # Errors
///
/// A header out of the form, or an object cut short.
pub fn batch(answer: &[u8]) -> Result<Vec<Vec<u8>>, Malformed> {
    let mut objects = Vec::new();
    let mut rest = answer;
    while !rest.is_empty() {
        let end = rest
            .iter()
            .position(|byte| *byte == b'\n')
            .ok_or_else(|| Malformed::Header(String::from_utf8_lossy(rest).into_owned()))?;
        let header = String::from_utf8_lossy(&rest[..end]).into_owned();
        let size: usize = header
            .rsplit(' ')
            .next()
            .filter(|_| header.split(' ').count() == 3)
            .and_then(|size| size.parse().ok())
            .ok_or_else(|| Malformed::Header(header.clone()))?;
        let body = &rest[end + 1..];
        // `size` is git's word, and may be any number: compared, never added to.
        if body.len() <= size || body[size] != b'\n' {
            return Err(Malformed::Short(size));
        }
        objects.push(body[..size].to_vec());
        rest = &body[size + 1..];
    }
    Ok(objects)
}

/// What Git's raw difference says of one path (`git diff-tree -z`, `git
/// diff --raw -z`): the mode and the object on its new side, how it
/// changed, its path, and the path a rename or a copy took it from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawChange {
    /// The mode and the object on the old side, `000000` and zeros where
    /// the path was added.
    pub old: (String, String),
    /// The mode on the new side, `000000` where the path was taken out.
    pub mode: String,
    /// The object on the new side, as long as Git wrote it.
    pub object: String,
    /// How it changed, Git's letter: `A` added, `C` copied, `D` taken out,
    /// `M` modified, `R` renamed, `T` of another type, `U` unmerged, `X`
    /// unknown.
    pub status: char,
    /// The path a rename or a copy took it from.
    pub from: Option<String>,
    /// The path on the new side.
    pub path: String,
}

/// The letters by which Git's raw difference says how a path changed.
const STATUSES: &str = "ACDMRTUX";

/// The paths Git's raw difference `said` names, each field ended by a NUL
/// (`-z`), in order: a header `:<mode> <mode> <object> <object> <status>`
/// -- the status a letter of `STATUSES`, a score of digits after it --,
/// then the path, or for a rename or a copy the path it was taken from and
/// its own.
///
/// # Errors
///
/// A header out of that form, a path missing or empty, or an answer not
/// ended by a NUL.
pub fn raw(said: &[u8]) -> Result<Vec<RawChange>, Malformed> {
    let mut changes = Vec::new();
    if said.is_empty() {
        return Ok(changes);
    }
    let lossy = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    let ended = said
        .strip_suffix(b"\0")
        .ok_or_else(|| Malformed::Raw(lossy(said)))?;
    let mut fields = ended.split(|byte| *byte == 0);
    while let Some(header) = fields.next() {
        let header = lossy(header);
        let malformed = || Malformed::Raw(header.clone());
        let parts: Vec<&str> = header
            .strip_prefix(':')
            .ok_or_else(malformed)?
            .split(' ')
            .collect();
        let [old_mode, mode, old_object, object, status] = parts.as_slice() else {
            return Err(malformed());
        };
        let mut letters = status.chars();
        let letter = letters
            .next()
            .filter(|letter| STATUSES.contains(*letter))
            .ok_or_else(malformed)?;
        let empty = [old_mode, mode, old_object, object]
            .iter()
            .any(|field| field.is_empty());
        if empty || !letters.all(|digit| digit.is_ascii_digit()) {
            return Err(malformed());
        }
        let mut path = || {
            fields
                .next()
                .filter(|path| !path.is_empty())
                .map(lossy)
                .ok_or_else(malformed)
        };
        let from = match letter {
            'R' | 'C' => Some(path()?),
            _ => None,
        };
        changes.push(RawChange {
            old: ((*old_mode).to_owned(), (*old_object).to_owned()),
            mode: (*mode).to_owned(),
            object: (*object).to_owned(),
            status: letter,
            from,
            path: path()?,
        });
    }
    Ok(changes)
}

/// The paths Git's raw difference names when asked `arguments` in `root`
/// ([`raw`]).
///
/// # Errors
///
/// Git could not be asked, refused, or answered out of the form.
pub(crate) fn difference(root: &Path, arguments: &[&str]) -> Result<Vec<RawChange>, Error> {
    raw_read(&asked(root, arguments, None)?, arguments)
}

/// The paths of `said`, Git's raw difference when asked `arguments`
/// ([`raw`]).
///
/// # Errors
///
/// An answer out of the form, said with what was asked.
fn raw_read(said: &[u8], arguments: &[&str]) -> Result<Vec<RawChange>, Error> {
    raw(said).map_err(|source| Error::Malformed {
        asked: format!("git {}", arguments.join(" ")),
        source,
    })
}

/// The paths whose entries the index holds otherwise than the commit
/// `base` -- each one added, changed or taken out, a rename as the path
/// taken out and the one added. The base is the resolver's
/// ([`crate::base`]): where nothing is before, the caller reads every path.
///
/// # Errors
///
/// Git could not be asked, or refused.
pub fn touched(root: &Path, base: &str) -> Result<BTreeSet<String>, Error> {
    let said = asked(
        root,
        &[
            "diff-index",
            "--cached",
            "--no-renames",
            "--name-only",
            "-z",
            base,
            "--",
        ],
        None,
    )?;
    Ok(names(&said).into_iter().collect())
}

/// The commits of the change from `after` to `HEAD`, oldest first, each by
/// its full hash: along the first parents, each that changes a file under
/// `places` -- what the rules over a change judge commit by commit. With
/// no `after`, the history's start: every commit `HEAD` has, whatever it
/// changes, the first of them its first commit. The range is the
/// resolver's ([`crate::base::Base::commits`]): where there is no commit
/// yet, the caller asks for none. The history is read as its commits are
/// written, as the resolver reads it, never as a replacement makes it.
///
/// # Errors
///
/// Git could not be asked, or refused.
pub fn commits(root: &Path, after: Option<&str>, places: &[&str]) -> Result<Vec<String>, Error> {
    let range = after.map(|after| format!("{after}..HEAD"));
    let mut arguments = vec![
        "--no-replace-objects",
        "rev-list",
        "--reverse",
        "--first-parent",
    ];
    match &range {
        Some(range) => {
            arguments.push(range);
            arguments.push("--");
            arguments.extend(places);
        }
        None => arguments.push("HEAD"),
    }
    let said = asked(root, &arguments, None)?;
    Ok(String::from_utf8_lossy(&said)
        .lines()
        .map(str::to_owned)
        .collect())
}

/// Every commit up to `HEAD` that changed the file at `path`, the last
/// first, each with when it was committed, in seconds since the epoch.
///
/// # Errors
///
/// Git could not be asked, refused, or answered out of its form.
pub fn changes(root: &Path, path: &str) -> Result<Vec<(String, u64)>, Error> {
    let arguments = ["log", "--format=%H %ct", "HEAD", "--", path];
    stamps(&asked(root, &arguments, None)?, &arguments)
}

/// When each of `commits`, each a commit's full object name and named
/// once, was written, in their order: its author's time, in seconds since
/// the epoch, which a rebase or a pick keeps -- the day a commit's rows
/// were written (decision 0412 point 6).
///
/// # Errors
///
/// Git could not be asked, refused -- a name that is no commit -- or
/// answered out of its form.
pub fn authored(root: &Path, commits: &[&str]) -> Result<Vec<u64>, Error> {
    if commits.is_empty() {
        return Ok(Vec::new());
    }
    // The commits as written, never as a replacement makes them, each once
    // in the order asked.
    let mut arguments = vec![
        "--no-replace-objects",
        "log",
        "--no-walk=unsorted",
        "--format=%H %at",
    ];
    arguments.extend(commits);
    arguments.push("--");
    times_of(commits, &asked(root, &arguments, None)?, &arguments)
}

/// `said`, Git's answer to `arguments` in the form of `log --format=%H
/// %at` for `commits`, read: the time of each, in their order.
///
/// # Errors
///
/// A line out of its form, or an answer that does not name each of
/// `commits` once, in their order.
fn times_of(commits: &[&str], said: &[u8], arguments: &[&str]) -> Result<Vec<u64>, Error> {
    let stamps = stamps(said, arguments)?;
    if !stamps
        .iter()
        .map(|(commit, _)| commit.as_str())
        .eq(commits.iter().copied())
    {
        return Err(Error::Malformed {
            asked: format!("git {}", arguments.join(" ")),
            source: Malformed::Unanswered(commits.join(" ")),
        });
    }
    Ok(stamps.into_iter().map(|(_, time)| time).collect())
}

/// `said`, Git's answer to `arguments` in the form of `log --format=%H
/// %ct`, read: each line's commit and time.
///
/// # Errors
///
/// A line that is not a commit and whole seconds.
fn stamps(said: &[u8], arguments: &[&str]) -> Result<Vec<(String, u64)>, Error> {
    stamped(said).map_err(|source| Error::Malformed {
        asked: format!("git {}", arguments.join(" ")),
        source,
    })
}

/// `said`, Git's answer in the form of `log --format=%H %ct`, read: each
/// line's commit and its time, a line's end after each.
///
/// # Errors
///
/// A line that is not a commit, a space and whole seconds.
pub fn stamped(said: &[u8]) -> Result<Vec<(String, u64)>, Malformed> {
    String::from_utf8_lossy(said)
        .lines()
        .map(|line| {
            line.split_once(' ')
                .filter(|(commit, _)| !commit.is_empty())
                .and_then(|(commit, when)| Some((commit.to_owned(), when.parse().ok()?)))
                .ok_or_else(|| Malformed::Stamp(line.to_owned()))
        })
        .collect()
}

/// The files under `places` of the commit `revision` names, each with its
/// bytes, as [`committed`] reads them; none where `revision` names no
/// commit the repository holds -- the parent of its first, or one a
/// shallow clone cut off; `revision` read as the commits are written,
/// never as a replacement makes them.
///
/// # Errors
///
/// Git could not be asked, refused, or answered out of its form.
pub fn commit(root: &Path, revision: &str, places: &[&str]) -> Result<Option<Tree>, Error> {
    let Some(object) = named_commit(root, revision) else {
        return Ok(None);
    };
    committed(root, &object, places).map(Some)
}

/// The commit `revision` names in the repository at `root`, by its object
/// name; none where it names no commit.
#[must_use]
pub fn named_commit(root: &Path, revision: &str) -> Option<String> {
    let named = format!("{revision}^{{commit}}");
    // The commit as written, never as a replacement makes it.
    let asking = [
        "--no-replace-objects",
        "rev-parse",
        "--verify",
        "--quiet",
        &named,
    ];
    asked(root, &asking, None)
        .ok()
        .map(|object| String::from_utf8_lossy(&object).trim().to_owned())
        .filter(|object| !object.is_empty())
}

/// The paths, from the root, of the files a change since the commit `base`
/// holds in the repository at `root`: every file the working tree changes
/// against it, staged or not, and every file not tracked yet that Git does
/// not ignore -- the one reading of what a change is, which the flakes
/// stage's scope and the judging's evidence of what a change reaches both
/// take ([`crate::flakes::scope`], [`crate::verdict::base`]).
///
/// # Errors
///
/// Git could not be asked, or refused.
pub fn changed(root: &Path, base: &str) -> Result<Vec<String>, Error> {
    let lines = |said: Vec<u8>| {
        String::from_utf8_lossy(&said)
            .lines()
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    // A file moved is a change of both its paths.
    let mut paths = lines(asked(
        root,
        &["diff", "--name-only", "--no-renames", base, "--"],
        None,
    )?);
    paths.extend(lines(asked(
        root,
        &["ls-files", "--others", "--exclude-standard"],
        None,
    )?));
    Ok(paths)
}

/// The tree of the commit `commit` of the repository at `root` laid out in
/// the directory `tree`, as a checkout lays it, Git's record of what it
/// laid kept in `index`, a file of the caller's own: so that a second
/// laying writes again only the files that differ, and a build of the
/// tree is built again only where they do (`git read-tree --reset -u`),
/// within `within`. The repository's own index, its references and its
/// working tree are not touched. The directory is made where it is
/// missing.
///
/// # Errors
///
/// The directory could not be made; Git could not be asked, refused, or
/// ran past `within`.
pub fn laid(
    root: &Path,
    commit: &str,
    (tree, index): (&Path, &Path),
    within: Duration,
) -> Result<(), Error> {
    std::fs::create_dir_all(tree).map_err(|source| Error::Unmade {
        directory: tree.to_owned(),
        source,
    })?;
    let program = git_of(root, &[], Git::Alone(Some(index)))
        .arg("--work-tree")
        .arg(tree)
        .args(["read-tree", "--reset", "-u", commit]);
    answered(&program, within).map(drop)
}

#[cfg(test)]
mod tests {
    use atomos_directories::{Base, Directories, Variable};
    use proptest::prelude::*;

    use super::{
        Error, Git, Malformed, asked_of, batch, changes, entries, export, files, linked, listed,
        scratch, staged, staged_form, stamped, stamps, tree_of,
    };

    /// Git asked in `directory`, which must agree.
    fn git(directory: &std::path::Path, arguments: &[&str]) {
        let said = crate::process::Program::new("git")
            .args(arguments)
            .current_dir(directory)
            .output(super::WITHIN)
            .expect("git ran");
        assert!(said.exit.success(), "git {arguments:?}: {said:?}");
    }

    /// Verifies: REQ-CI-624. Technique: equivalence partitioning over a
    /// path's bytes -- printable ASCII, a letter beyond it, a space -- and
    /// over the Git asked: the caller's, and the repository alone with an
    /// index of its own. Oracle: specification -- each path as it is
    /// written, never quoted, from a commit and from an index alike.
    #[test]
    fn a_commit_s_paths_are_read_as_written_and_an_index_of_one_s_own_is_read() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        atomos_testkit::repository::made(root, &[]);
        for path in ["plain.md", "docs/caf\u{e9}.md", "docs/a b.md"] {
            std::fs::create_dir_all(root.join(path).parent().expect("in a directory"))
                .expect("made");
            std::fs::write(root.join(path), path).expect("written");
        }
        git(root, &["add", "."]);
        git(
            root,
            &[
                "-c",
                "user.name=the test",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "--no-verify",
                "-m",
                "chore: three paths",
            ],
        );
        let paths = |listed: Vec<(String, String)>| -> Vec<String> {
            listed.into_iter().map(|(_, path)| path).collect()
        };
        let expected = ["docs/a b.md", "docs/caf\u{e9}.md", "plain.md"];
        assert_eq!(paths(files(root, Some("HEAD")).expect("read")), expected);
        assert_eq!(paths(files(root, None).expect("read")), expected);
        let tree = super::committed(root, "HEAD", &[""]).expect("read");
        assert_eq!(
            tree.file("docs/caf\u{e9}.md"),
            Some("docs/caf\u{e9}.md".as_bytes())
        );
        // An index of the repository's alone, made from nothing: what it
        // holds is its own, and the repository's index stays as it was.
        let index = root.join("own-index");
        let alone = Git::Alone(Some(&index));
        asked_of(root, &["read-tree", "--empty"], None, alone).expect("emptied");
        assert_eq!(listed(root, None, &[""], alone).expect("listed"), b"");
        assert_eq!(
            listed(root, None, &[""], Git::Alone(None)).expect("listed"),
            listed(root, None, &[""], Git::Inherited).expect("listed")
        );
        assert!(index.is_file());
        assert_eq!(
            super::root_of(root, Git::Alone(None)).expect("a root"),
            super::root(root).expect("a root")
        );
        // Alone, the caller's variables are not handed on -- as a hook's
        // GIT_DIR or GIT_INDEX_FILE would be -- and the index given is set.
        let alone = format!("{:?}", super::git_of(root, &["status"], alone));
        assert!(
            alone.contains(r#"removed: ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"]"#),
            "{alone}"
        );
        assert!(
            alone.contains(&format!(
                r#"set: [("GIT_INDEX_FILE", {:?})]"#,
                index.as_os_str()
            )),
            "{alone}"
        );
        let inherited = format!("{:?}", super::git_of(root, &["status"], Git::Inherited));
        assert!(inherited.contains("removed: [], "), "{inherited}");
        assert!(inherited.contains("set: [], "), "{inherited}");
        assert_eq!(
            staged_form(b"100644 blob aaa\tdocs/\xff x.md\x00120000 blob bbb\tlink\0"),
            b"100644 aaa 0\tdocs/\xff x.md\x00120000 bbb 0\tlink\0"
        );
        assert_eq!(staged_form(b""), b"");
    }

    /// Verifies: REQ-CI-800. Technique: equivalence partitioning of a
    /// change's files -- changed and committed, changed in the tree, moved,
    /// not tracked, ignored -- and of a base Git does not know. Oracle:
    /// Git's own record of the two trees: every path a change touches,
    /// both of a file it moved.
    #[test]
    fn a_change_is_every_path_it_touches_both_of_a_file_moved() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        for (path, text) in [
            ("crates/a/src/lib.rs", "pub fn a() {}\n"),
            ("crates/b/src/lib.rs", "pub fn b() {}\n"),
            ("docs/old.md", "# A page long enough to be seen as moved\n"),
            (".gitignore", "/target\n"),
        ] {
            std::fs::create_dir_all(root.join(path).parent().expect("a parent")).expect("made");
            std::fs::write(root.join(path), text).expect("written");
        }
        atomos_testkit::repository::made(root, &[]);
        git(root, &["add", "-A"]);
        git(
            root,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=",
                "commit",
                "-q",
                "-m",
                "base",
            ],
        );
        let base = super::named_commit(root, "HEAD").expect("a commit");
        git(root, &["mv", "docs/old.md", "crates/a/moved.md"]);
        std::fs::write(root.join("crates/b/src/lib.rs"), "pub fn c() {}\n").expect("written");
        std::fs::write(root.join("new.txt"), "").expect("written");
        std::fs::create_dir_all(root.join("target")).expect("made");
        std::fs::write(root.join("target/ignored"), "").expect("written");
        let mut changed = super::changed(root, &base).expect("said");
        changed.sort();
        assert_eq!(
            changed,
            [
                "crates/a/moved.md",
                "crates/b/src/lib.rs",
                "docs/old.md",
                "new.txt"
            ]
        );
        assert_eq!(super::named_commit(root, "no-such-branch"), None);
        assert!(super::changed(root, "no-such-branch").is_err());
    }

    /// Verifies: REQ-CI-799. Technique: state transition of a laid-out
    /// tree -- laid out first, laid out again unchanged, laid out over a
    /// file changed in it and one left beside it -- and error guessing: a
    /// directory that cannot be made, a commit Git does not know. Oracle:
    /// `git read-tree --reset -u`'s contract: the commit's files as it holds
    /// them, those that agree with the record left as they are, the
    /// repository's own index untouched.
    #[test]
    fn a_commit_s_tree_is_laid_out_and_laid_again_only_where_it_differs() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        std::fs::create_dir_all(root.join("crates")).expect("made");
        std::fs::write(root.join("crates/kept.rs"), "kept").expect("written");
        std::fs::write(root.join("crates/edited.rs"), "committed").expect("written");
        atomos_testkit::repository::made(&root, &[]);
        git(&root, &["add", "-A"]);
        git(
            &root,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=",
                "commit",
                "-q",
                "-m",
                "base",
            ],
        );
        let commit = super::named_commit(&root, "HEAD").expect("a commit");
        std::fs::write(root.join("crates/staged.rs"), "staged").expect("written");
        git(&root, &["add", "crates/staged.rs"]);
        let tree = directory.path().join("place/tree");
        let index = directory.path().join("place/index");
        let within = super::WITHIN;
        super::laid(&root, &commit, (&tree, &index), within).expect("laid out");
        assert_eq!(
            std::fs::read_to_string(tree.join("crates/edited.rs")).expect("read"),
            "committed"
        );
        assert!(
            !tree.join("crates/staged.rs").exists(),
            "the commit's, not the index's"
        );
        let written = |file: &str| {
            std::fs::metadata(tree.join(file))
                .and_then(|metadata| metadata.modified())
                .expect("its time")
        };
        let before = written("crates/kept.rs");
        std::fs::write(tree.join("crates/edited.rs"), "edited in the tree").expect("written");
        std::fs::write(tree.join("crates/beside.rs"), "beside").expect("written");
        super::laid(&root, &commit, (&tree, &index), within).expect("laid again");
        assert_eq!(
            written("crates/kept.rs"),
            before,
            "an agreeing file left as it is"
        );
        assert_eq!(
            std::fs::read_to_string(tree.join("crates/edited.rs")).expect("read"),
            "committed"
        );
        assert!(
            tree.join("crates/beside.rs").exists(),
            "no file of its own taken away"
        );
        // The repository's own index still holds what was staged.
        let staged = super::index(&root, &["crates/"]).expect("read");
        assert!(
            staged
                .under(&["crates/"])
                .any(|(path, _)| path == "crates/staged.rs"),
            "the repository's index untouched"
        );
        // A directory that cannot be made, and a commit Git does not know.
        std::fs::write(directory.path().join("file"), "").expect("written");
        let unmade = super::laid(
            &root,
            &commit,
            (&directory.path().join("file/tree"), &index),
            within,
        )
        .expect_err("no directory below a file");
        assert!(matches!(unmade, Error::Unmade { .. }), "{unmade:?}");
        let unknown = super::laid(&root, &"0".repeat(40), (&tree, &index), within)
            .expect_err("no such commit");
        assert!(matches!(unknown, Error::Refused { .. }), "{unknown:?}");
    }

    /// Verifies: REQ-DEP-1. Technique: equivalence partitioning over a
    /// file's states -- staged and changed after, untracked, a link, out
    /// of the places asked. Oracle: specification -- the index's bytes,
    /// and nothing the index does not hold; a link refused, nothing written.
    #[test]
    fn the_index_is_exported_as_it_holds_each_file_and_nothing_beside() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        std::fs::create_dir_all(root.join("crates")).expect("made");
        std::fs::write(root.join("crates/Cargo.toml"), "staged").expect("written");
        std::fs::write(root.join("README"), "not asked").expect("written");
        std::os::unix::fs::symlink("Cargo.toml", root.join("crates/linked")).expect("linked");
        atomos_testkit::repository::made(&root, &[]);
        git(&root, &["add", "."]);
        std::fs::write(root.join("crates/Cargo.toml"), "changed after").expect("written");
        std::fs::write(root.join("crates/untracked.rs"), "").expect("written");
        let scratch = directory.path().join("scratch");
        std::fs::create_dir(&scratch).expect("made");
        // A link, which Cargo would follow and the rules read the text of:
        // refused, nothing written.
        let refused = export(&root, &["crates/"], &scratch).expect_err("a link");
        assert_eq!(
            refused.to_string(),
            "the tree read holds symbolic links that Cargo and the tools would follow and the rules do not read: crates/linked"
        );
        assert_eq!(std::fs::read_dir(&scratch).expect("read").count(), 0);
        git(&root, &["rm", "-q", "--cached", "crates/linked"]);
        let exported = export(&root, &["crates/"], &scratch).expect("exported");
        let into = exported.path();
        assert!(into.starts_with(&scratch));
        assert_eq!(
            std::fs::read_to_string(into.join("crates/Cargo.toml")).expect("read"),
            "staged"
        );
        assert!(into.join("crates/linked").symlink_metadata().is_err());
        assert!(!into.join("crates/untracked.rs").exists());
        assert!(!into.join("README").exists());
        let kept = into.to_owned();
        drop(exported);
        assert!(!kept.exists(), "removed with its answer");
        // A directory made where it is missing, its owner's alone.
        let made = directory.path().join("cache/atomos-ci");
        drop(export(&root, &["crates/"], &made).expect("exported"));
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(
                &std::fs::metadata(&made).expect("made").permissions()
            ) & 0o777,
            0o700
        );
        // No place to make the directory in: below a file.
        let nowhere = root.join("README/below");
        let why = export(&root, &["crates/"], &nowhere).expect_err("nowhere");
        assert!(
            atomos_error::said(&why).starts_with(&format!(
                "no directory could be made in {} to write the index's files into: ",
                nowhere.display()
            )),
            "{}",
            atomos_error::said(&why)
        );
        assert!(matches!(
            export(&nowhere, &["crates/"], &scratch),
            Err(Error::Asked(_) | Error::Refused { .. })
        ));
    }

    /// Verifies: REQ-DEP-1 (the index written out once, read-only).
    /// Technique: partition of what a directory holds. Oracle:
    /// specification -- a file and a directory given their modes, a
    /// symbolic link left alone, its target not reached through it.
    #[test]
    fn modes_reach_files_and_directories_and_no_link() {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |path: &std::path::Path| {
            std::fs::metadata(path).expect("there").permissions().mode() & 0o777
        };
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let inside = directory.path().join("inside");
        std::fs::create_dir_all(inside.join("below")).expect("made");
        std::fs::write(inside.join("below/file"), "").expect("written");
        let outside = directory.path().join("outside");
        std::fs::write(&outside, "").expect("written");
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o644))
            .expect("its mode");
        std::os::unix::fs::symlink(&outside, inside.join("link")).expect("linked");
        super::moded(&inside, |_| Some(0o400), |_| Some(0o700)).expect("moded");
        assert_eq!(mode(&inside.join("below/file")), 0o400);
        assert_eq!(mode(&inside.join("below")), 0o700);
        assert_eq!(mode(&outside), 0o644, "no link followed");
    }

    /// Verifies: REQ-DEP-1 (the rulescost2 block: the index written out
    /// once for a run's jobs). Technique: state-based, over a file, an
    /// executable file and a nested directory. Oracle: specification -- the
    /// index's bytes as [`export`] writes them; every file and directory
    /// read-only, so that a write there fails rather than changes what
    /// another job reads, each file's own bits else kept; all of it removed
    /// when the answer is dropped.
    #[test]
    fn the_index_written_out_once_is_read_only_and_removed_with_its_answer() {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |path: &std::path::Path| {
            std::fs::symlink_metadata(path)
                .expect("there")
                .permissions()
                .mode()
                & 0o777
        };
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        std::fs::create_dir_all(root.join("crates/a/src")).expect("made");
        std::fs::write(root.join("crates/a/Cargo.toml"), "[package]").expect("written");
        atomos_testkit::executable::write(root.join("crates/a/src/run.sh"), "true", 0o755);
        git(&root, &["init", "-q"]);
        git(&root, &["add", "."]);
        let scratch = directory.path().join("scratch");
        let shared = super::shared(&root, &["crates/"], &scratch).expect("written out");
        let into = shared.path().to_owned();
        assert_eq!(
            std::fs::read_to_string(into.join("crates/a/Cargo.toml")).expect("read"),
            "[package]"
        );
        assert_eq!(mode(&into.join("crates/a/Cargo.toml")), 0o444);
        assert_eq!(mode(&into.join("crates/a/src/run.sh")), 0o555);
        for folder in [&into, &into.join("crates"), &into.join("crates/a/src")] {
            assert_eq!(mode(folder), 0o500, "{}", folder.display());
        }
        assert!(std::fs::write(into.join("crates/a/Cargo.toml"), "changed").is_err());
        assert!(std::fs::write(into.join("crates/a/new"), "").is_err());
        drop(shared);
        assert!(!into.exists(), "removed with its answer");
        // What export refuses, refused alike: no place to write in.
        let nowhere = root.join("crates/a/Cargo.toml/below");
        assert!(super::shared(&root, &["crates/"], &nowhere).is_err());
    }

    /// Verifies: REQ-DEP-1. Technique: equivalence partitioning over the
    /// two variables -- an absolute cache home, a relative one, none with a
    /// home, neither, a relative home. Oracle: specification -- the XDG
    /// Base Directory Specification's cache home, never the shared
    /// directory for temporary files.
    #[test]
    fn the_index_is_written_out_in_the_person_s_own_cache() {
        let of = |cache: Option<&str>, home: Option<&str>| {
            let directories = Directories::of(|variable| match variable {
                Variable::CacheHome => cache.map(std::ffi::OsString::from),
                Variable::Home => home.map(std::ffi::OsString::from),
                _ => None,
            });
            scratch(directories.base(Base::Cache)).map_err(|error| atomos_error::said(&error))
        };
        let at = |path: &str| Ok(std::path::PathBuf::from(path));
        assert_eq!(of(Some("/c"), Some("/h")), at("/c/atomos-ci"));
        assert_eq!(of(Some("c"), Some("/h")), at("/h/.cache/atomos-ci"));
        assert_eq!(of(None, Some("/h")), at("/h/.cache/atomos-ci"));
        let placeless = Err(
            "no directory of the person's own to write the index's files into: neither \
             XDG_CACHE_HOME nor HOME names an absolute path"
                .to_owned(),
        );
        assert_eq!(of(None, None), placeless);
        assert_eq!(of(Some("c"), Some("h")), placeless);
    }

    #[test]
    fn the_index_s_regular_files_are_read_and_the_rest_passed_over() {
        let listed = b"100644 aaaa 0\tcrates/a/src/lib.rs\0\
                       100755 bbbb 0\tci/run.sh\0\
                       120000 cccc 0\tlink\0\
                       160000 dddd 0\tsubmodule\0\
                       100644 eeee 2\tconflicted.rs\0";
        assert_eq!(
            staged(listed),
            Ok(vec![
                ("aaaa".to_owned(), "crates/a/src/lib.rs".to_owned()),
                ("bbbb".to_owned(), "ci/run.sh".to_owned())
            ])
        );
        assert_eq!(linked(listed), Ok(vec!["link".to_owned()]));
        assert!(matches!(
            linked(b"120000 cccc\tlink"),
            Err(Malformed::Entry(_))
        ));
        // A tree of a link alone asks Git for no object, and holds it.
        let tree = tree_of(b"120000 cccc 0\tcrates/a/src/lib.rs\0", &|_| {
            unreachable!("nothing asked")
        })
        .expect("made");
        assert_eq!(
            tree.links_under(&["crates/"]).collect::<Vec<_>>(),
            ["crates/a/src/lib.rs"]
        );
        for wrong in [
            &b"100644 aaaa 0 crates"[..],
            b"100644 aaaa\tpath",
            b"100644  0\tpath",
            b"100644 a 0\t",
        ] {
            assert!(
                matches!(staged(wrong), Err(Malformed::Entry(_))),
                "{wrong:?}"
            );
        }
    }

    #[test]
    fn a_tree_is_made_of_the_entries_and_the_objects_answered_for_them() {
        let listed = b"100644 aaa 0\ta.rs\x00100644 bbb 0\tb.rs\x00";
        let answer = |answered: &'static [u8]| {
            move |objects: String| {
                assert_eq!(objects, "aaa\nbbb\n");
                Ok(answered.to_vec())
            }
        };
        let tree = tree_of(listed, &answer(b"aaa blob 1\nx\nbbb blob 2\nyz\n")).expect("made");
        assert_eq!(tree.len(), 2);
        let said = |result: Result<atomos_conformance::Tree, Error>| {
            result
                .map(|tree| tree.len())
                .map_err(|error| atomos_error::said(&error))
        };
        assert_eq!(
            said(tree_of(b"", &|_| unreachable!("nothing asked"))),
            Ok(0)
        );
        assert!(
            said(tree_of(b"garbage\0", &answer(b"")))
                .is_err_and(|error| error.contains("git ls-files --stage"))
        );
        assert!(
            said(tree_of(listed, &answer(b"aaa missing\n")))
                .is_err_and(|error| error.contains("a header"))
        );
        assert!(
            said(tree_of(listed, &answer(b"aaa blob 1\nx\n")))
                .is_err_and(|error| error.contains("2 objects asked for, 1 answered"))
        );
        let refused = |_| {
            Err(Error::Refused {
                asked: "git cat-file --batch".to_owned(),
                said: "fatal".to_owned(),
            })
        };
        assert!(said(tree_of(listed, &refused)).is_err());
    }

    #[test]
    fn a_size_no_answer_can_hold_is_an_object_cut_short() {
        assert_eq!(
            batch(b"x blob 18446744073709551615\nabc\n"),
            Err(Malformed::Short(usize::MAX))
        );
    }

    // Requirement: stage 1's figure counts the runs since its bound last
    // stepped (the brief rulescost's addendum): every commit that changed
    // its file, the last first, with its time. Technique: partition (the
    // commits and their times, none, a line out of the form). Oracle: Git's
    // own answer for commits made at times given.
    #[test]
    fn the_commits_that_changed_a_file_are_read_with_their_times() {
        assert_eq!(
            stamped(b"abc 1798254773\ndef 17\n"),
            Ok(vec![
                ("abc".to_owned(), 1_798_254_773),
                ("def".to_owned(), 17)
            ])
        );
        assert_eq!(stamped(b""), Ok(Vec::new()));
        for wrong in [&b"abc\n"[..], b" 17\n", b"abc soon\n"] {
            assert!(
                matches!(stamped(wrong), Err(Malformed::Stamp(_))),
                "{wrong:?}"
            );
        }
        assert_eq!(
            Malformed::Stamp("abc".to_owned()).to_string(),
            "a line that is not a commit and its time in seconds since the epoch: \"abc\""
        );
        assert!(matches!(
            stamps(b"abc\n", &["log"]),
            Err(Error::Malformed { asked, .. }) if asked == "git log"
        ));
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        atomos_testkit::repository::made(root, &[]);
        std::fs::write(root.join("bound"), "1\n").expect("written");
        std::fs::write(root.join("other"), "1\n").expect("written");
        git(root, &["add", "other"]);
        let commit = |message: &str, at: &str| {
            let said = crate::process::Program::new("git")
                .args([
                    "-c",
                    "user.name=atomos",
                    "-c",
                    "user.email=",
                    "commit",
                    "-q",
                    "-m",
                    message,
                ])
                .env("GIT_COMMITTER_DATE", at)
                .current_dir(root)
                .output(super::WITHIN)
                .expect("git ran");
            assert!(said.exit.success(), "{said:?}");
        };
        commit("other", "@1000000000 +0000");
        assert_eq!(changes(root, "bound").expect("asked"), Vec::new());
        git(root, &["add", "bound"]);
        commit("the bound", "@1700000000 +0000");
        std::fs::write(root.join("other"), "2\n").expect("written");
        std::fs::write(root.join("bound"), "2\n").expect("written");
        git(root, &["add", "other", "bound"]);
        commit("both again", "@1800000000 +0000");
        let changed = changes(root, "bound").expect("asked");
        assert_eq!(
            changed.iter().map(|(_, when)| *when).collect::<Vec<_>>(),
            [1_800_000_000, 1_700_000_000]
        );
        assert!(changed.iter().all(|(commit, _)| commit.len() == 40));
        assert!(changes(&root.join("nowhere"), "bound").is_err());
    }

    /// Verifies: REQ-CI-6170. Technique: equivalence partitions over Git's
    /// raw differences -- a file changed, added, taken out, a path with a
    /// space, a commit with files and one with none, and entries out of
    /// their form. Oracle: Git's documented `--raw -z` form (git-diff-tree
    /// (1), "Raw output format"): modes, objects and a status, then the
    /// path, each ended by a NUL.
    #[test]
    fn a_raw_difference_is_read_file_by_file() {
        let zero = "0".repeat(40);
        let (a, b) = ("a".repeat(40), "b".repeat(40));
        let said = format!(
            ":100644 100644 {a} {b} M\0x.rs\0:000000 100755 {zero} {b} A\0we ird\0\
             :100644 000000 {a} {zero} D\0gone\0"
        );
        let read = super::changed_files(super::raw(said.as_bytes()).expect("read"));
        let file = |path: &str, before: (&str, &str), after: (&str, &str)| super::Changed {
            path: path.to_owned(),
            before: (before.0.to_owned(), before.1.to_owned()),
            after: (after.0.to_owned(), after.1.to_owned()),
        };
        assert_eq!(
            read,
            [
                file("x.rs", ("100644", &a), ("100644", &b)),
                file("we ird", ("000000", &zero), ("100755", &b)),
                file("gone", ("100644", &a), ("000000", &zero)),
            ]
        );
        assert_eq!(
            read[0].undone(),
            file("x.rs", ("100644", &b), ("100644", &a))
        );
        assert_eq!(super::raw(b"").expect("read"), []);
        for wrong in [
            "M\0x.rs\0".to_owned(),
            format!(":100644 100644 {a} M\0x.rs\0"),
            format!(":100644 100644 {a} {b} M\0"),
        ] {
            assert!(
                matches!(super::raw(wrong.as_bytes()), Err(Malformed::Raw(_))),
                "{wrong}"
            );
        }
        let logged = format!("\u{1}{a}\0\n:100644 100644 {a} {b} M\0x.rs\0\u{1}{b}\0\u{1}{zero}\0");
        assert_eq!(
            super::logged(logged.as_bytes()).expect("read"),
            [
                (
                    a.clone(),
                    vec![file("x.rs", ("100644", &a), ("100644", &b))]
                ),
                (b.clone(), Vec::new()),
                (zero.clone(), Vec::new()),
            ]
        );
        assert!(super::logged(format!("\u{1}{a}\0:1 2\0x\0").as_bytes()).is_err());
        let error = super::form(super::raw(b"M\0x\0"), &["diff-tree"]).expect_err("refused");
        assert!(
            atomos_error::said(&error).contains("git diff-tree"),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// Verifies: REQ-CI-6170. Technique: equivalence partitions over Git's
    /// answer against the commits asked for -- each named once in order,
    /// one left out, one in another order, one not asked for, a line out
    /// of its form. Oracle: specification -- every commit of a change is
    /// written on a day of its own (decision 0412 point 6), so an answer
    /// that does not name each, in order, is no answer.
    #[test]
    fn each_commit_asked_for_is_answered_with_its_time_in_order() {
        let asked = ["log", "--no-walk=unsorted"];
        assert_eq!(
            super::times_of(&["abc", "def"], b"abc 17\ndef 18\n", &asked).expect("read"),
            [17, 18]
        );
        for wrong in [
            b"abc 17\n".as_slice(),
            b"def 18\nabc 17\n",
            b"abc 17\ndef 18\nghi 19\n",
        ] {
            let error = super::times_of(&["abc", "def"], wrong, &asked).expect_err("refused");
            assert!(
                matches!(
                    &error,
                    super::Error::Malformed {
                        source: Malformed::Unanswered(commits),
                        ..
                    } if commits == "abc def"
                ),
                "{}",
                atomos_error::said(&error)
            );
        }
        assert!(matches!(
            super::times_of(&["abc"], b"abc soon\n", &asked),
            Err(super::Error::Malformed {
                source: Malformed::Stamp(_),
                ..
            })
        ));
    }

    // Requirement: a tree's links are read from every entry of it, as the
    // rules over a change read every commit's (the brief rulescost).
    // Technique: partition (a link, a file, a conflict's stage, a field
    // that is no UTF-8, entries out of the form). Oracle: the form of `git
    // ls-files --stage -z`, as entries were read before.
    #[test]
    fn an_entry_is_read_where_it_lies_and_written_out_where_it_is_no_text() {
        let listed = b"120000 aaaa 0\tlink\x00100644 bbbb 0\tfile\x00120000 cccc 1\tconflict\0";
        assert_eq!(linked(listed), Ok(vec!["link".to_owned()]));
        let owned = |mode: &str, object: &str, path: &str| {
            (mode.to_owned(), object.to_owned(), path.to_owned())
        };
        assert_eq!(
            entries(listed),
            Ok(vec![
                owned("120000", "aaaa", "link"),
                owned("100644", "bbbb", "file")
            ])
        );
        assert_eq!(
            entries(b"10064\xff bbbb 0\tfil\xffe\0"),
            Ok(vec![owned("10064\u{fffd}", "bbbb", "fil\u{fffd}e")])
        );
        for wrong in [
            &b"100644 bbbb 0 x\tfile\0"[..],
            b"100644  0\tfile\0",
            b"100644 bbbb \tfile\0",
            b"100644 bbbb 0\t\0",
            b"100644 bbbb 0 file\0",
        ] {
            assert!(
                matches!(linked(wrong), Err(Malformed::Entry(_))),
                "{wrong:?}"
            );
        }
    }

    #[test]
    fn a_batch_answer_is_read_object_by_object() {
        let answer = b"aaaa blob 5\nhello\nbbbb blob 0\n\n";
        assert_eq!(batch(answer), Ok(vec![b"hello".to_vec(), Vec::new()]));
        assert_eq!(batch(b"aaaa blob 5\nhel"), Err(Malformed::Short(5)));
        assert_eq!(batch(b"aaaa blob 3\nabcd"), Err(Malformed::Short(3)));
        assert!(matches!(
            batch(b"aaaa missing\n"),
            Err(Malformed::Header(_))
        ));
        assert!(matches!(batch(b"aaaa blob"), Err(Malformed::Header(_))));
        assert_eq!(
            Malformed::Count {
                asked: 2,
                answered: 1
            }
            .to_string(),
            "2 objects asked for, 1 answered"
        );
    }

    /// Verifies: REQ-CI-26. Technique: equivalence partitioning over Git's
    /// raw difference -- a path changed in place, one added, a rename with
    /// its score, no change at all -- and over its faults: no header's
    /// colon, a field too few, a letter Git does not write, a score that is
    /// no number, an empty mode or object on either side, a rename without
    /// its second path, an empty path, an answer not ended by a NUL.
    /// Oracle: specification (git-diff(1), "Raw output format").
    #[test]
    fn a_raw_difference_is_read_path_by_path_a_rename_with_where_it_came_from() {
        let changed =
            |old: (&str, &str), new: (&str, &str), status: char, from: Option<&str>, path: &str| {
                let (mode, object) = new;
                super::RawChange {
                    old: (old.0.to_owned(), old.1.to_owned()),
                    mode: mode.to_owned(),
                    object: object.to_owned(),
                    status,
                    from: from.map(str::to_owned),
                    path: path.to_owned(),
                }
            };
        let said = b":100644 100644 aaaa bbbb M\0a.rs\0:000000 100644 0000 cccc A\0b c.rs\0\
                     :100644 100644 dddd eeee R087\0old/x.pem\0new/x.pem\0";
        assert_eq!(
            super::raw(said),
            Ok(vec![
                changed(("100644", "aaaa"), ("100644", "bbbb"), 'M', None, "a.rs"),
                changed(("000000", "0000"), ("100644", "cccc"), 'A', None, "b c.rs"),
                changed(
                    ("100644", "dddd"),
                    ("100644", "eeee"),
                    'R',
                    Some("old/x.pem"),
                    "new/x.pem"
                ),
            ])
        );
        assert_eq!(super::raw(b""), Ok(Vec::new()));
        for wrong in [
            &b"100644 100644 aaaa bbbb M\0a.rs\0"[..],
            b":100644 aaaa bbbb M\0a.rs\0",
            b":100644 100644 aaaa bbbb Q\0a.rs\0",
            b":100644 100644 aaaa bbbb R9x\0a\0b\0",
            b":100644 100644 aaaa  M\0a.rs\0",
            b":100644 100644  bbbb M\0a.rs\0",
            b": 100644 aaaa bbbb M\0a.rs\0",
            b":100644 100644 aaaa bbbb R100\0old.rs\0",
            b":100644 100644 aaaa bbbb M\0\0",
            b":100644 100644 aaaa bbbb M\0a.rs",
        ] {
            assert!(
                matches!(super::raw(wrong), Err(Malformed::Raw(_))),
                "{:?}",
                String::from_utf8_lossy(wrong)
            );
        }
        let refused =
            super::raw_read(b"garbage\0", &["diff-tree", "-z", "HEAD"]).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "Git's answer to git diff-tree -z HEAD is not in its form"
        );
        assert_eq!(
            Malformed::Raw("x".to_owned()).to_string(),
            "a raw difference's entry that is not a header and its paths: \"x\""
        );
    }

    #[test]
    fn a_listing_or_a_batch_out_of_its_form_is_refused_with_what_was_asked() {
        let listed = super::listing(
            b"100644 aaaa 0\tx\x00120000 bbbb 0\ty\0",
            &["ls-files"],
            &[super::REGULAR],
        )
        .expect("read");
        assert_eq!(listed, [("aaaa".to_owned(), "x".to_owned())]);
        let refused =
            super::listing(b"garbage\0", &["ls-tree", "-r", "HEAD"], &[]).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "Git's answer to git ls-tree -r HEAD is not in its form"
        );
        assert_eq!(
            super::links(b"120000 bbbb 0\ty\x00100644 aaaa 0\tx\0", &["ls-files"]).expect("read"),
            ["y"]
        );
        let refused = super::links(b"garbage\0", &["ls-files", "--stage"]).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "Git's answer to git ls-files --stage is not in its form"
        );
        let answer = b"aaaa blob 1\nx\n";
        assert_eq!(super::blobs(answer, 1).expect("read"), [b"x".to_vec()]);
        assert!(matches!(
            super::blobs(answer, 2),
            Err(Error::Malformed {
                source: Malformed::Count {
                    asked: 2,
                    answered: 1
                },
                ..
            })
        ));
        assert!(matches!(
            super::blobs(b"aaaa blob", 1),
            Err(Error::Malformed {
                source: Malformed::Header(_),
                ..
            })
        ));
    }

    #[test]
    fn the_index_is_what_is_staged_not_what_is_written() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let git = |arguments: &[&str]| {
            super::asked(root, arguments, None)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        };
        atomos_testkit::repository::made(root, &[]);
        std::fs::create_dir_all(root.join("crates/x/src")).expect("made");
        std::fs::write(root.join("crates/x/src/lib.rs"), "staged").expect("written");
        std::fs::write(root.join("other.rs"), "elsewhere").expect("written");
        git(&["add", "."]);
        std::fs::write(root.join("crates/x/src/lib.rs"), "written after").expect("written");
        let tree = super::index(root, &["crates/"]).expect("read");
        assert_eq!(tree.len(), 1);
        let (path, bytes) = tree.under(&["crates/"]).next().expect("one");
        assert_eq!((path, bytes), ("crates/x/src/lib.rs", &b"staged"[..]));
        assert!(super::index(root, &["nothing/"]).expect("read").is_empty());
        // Files and objects, as a fold reads them; nothing asked, nothing
        // answered.
        let files = super::files(root, None).expect("listed");
        assert_eq!(files.len(), 2);
        let asked: Vec<String> = files.into_iter().map(|(object, _)| object).collect();
        assert_eq!(
            super::objects(root, &asked).expect("read"),
            [b"staged".to_vec(), b"elsewhere".to_vec()]
        );
        // A link is listed with them, its object the path it points at: a
        // fold that changes only that is a change of its text.
        std::os::unix::fs::symlink("crates/x/src/lib.rs", root.join("pointer")).expect("linked");
        git(&["add", "pointer"]);
        let files = super::files(root, None).expect("listed");
        let (object, _) = files
            .iter()
            .find(|(_, path)| path == "pointer")
            .expect("the link listed");
        assert_eq!(
            super::objects(root, std::slice::from_ref(object)).expect("read"),
            [b"crates/x/src/lib.rs".to_vec()]
        );
        assert!(matches!(
            super::files(&root.join("nowhere"), None),
            Err(Error::Asked(_) | Error::Refused { .. })
        ));
        assert_eq!(
            super::objects(root, &[]).expect("none"),
            Vec::<Vec<u8>>::new()
        );
        let found = super::root(&root.join("crates/x")).expect("a root");
        assert_eq!(
            found.canonicalize().expect("there"),
            root.canonicalize().expect("there")
        );
        let refused = super::root(std::path::Path::new("/")).expect_err("no repository");
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with("git rev-parse --show-toplevel failed: "),
            "{said}"
        );
    }

    /// Verifies: REQ-CI-24, REQ-CI-384. Technique: partition -- a glob at any
    /// depth, one that begins with its pattern, one that names a file, a path. Oracle:
    /// specification -- `ls-tree` takes no pathspec magic (gitglossary(7),
    /// "pathspec"): a glob's folders before its first pattern are asked.
    #[test]
    fn a_glob_is_asked_of_a_commit_by_its_folders_before_its_pattern() {
        for (place, asked) in [
            (":(glob)crates/**/Cargo.toml", "crates/"),
            (":(glob)crates/*/atomos-*", "crates/"),
            (":(glob)**/*.rs", ""),
            (":(glob)a/b", "a/"),
            ("ci/", "ci/"),
        ] {
            assert_eq!(super::glob_folder(place), asked, "{place}");
        }
    }

    /// Verifies: REQ-CI-29. Technique: partition. Oracle: specification.
    /// A commit's tree is read as that commit holds it -- never as the index
    /// or the work tree holds it since -- every file for the empty place,
    /// and only those under a place named otherwise.
    #[test]
    fn a_commit_s_tree_is_what_it_holds_under_the_places_named() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let git = |arguments: &[&str]| {
            let said = atomos_testkit::run::Run::new("git")
                .args([
                    "-c",
                    "user.name=the test",
                    "-c",
                    "user.email=",
                    "-c",
                    "commit.gpgsign=false",
                ])
                .args(arguments)
                .current_dir(root)
                .env_remove("GIT_DIR")
                .env_remove("GIT_INDEX_FILE")
                .output()
                .expect("asked");
            assert!(said.status.success(), "git {arguments:?}: {said:?}");
        };
        atomos_testkit::repository::made(root, &[]);
        std::fs::create_dir_all(root.join("crates/x/src")).expect("made");
        std::fs::write(root.join("crates/x/src/lib.rs"), "committed").expect("written");
        std::fs::write(root.join("other.rs"), "elsewhere").expect("written");
        std::fs::write(root.join("crates/x/Cargo.toml"), "x").expect("written");
        std::fs::create_dir_all(root.join("crates/a/b")).expect("made");
        std::fs::write(root.join("crates/a/b/Cargo.toml"), "b").expect("written");
        std::fs::write(root.join("crates/a/Cargo.toml.orig"), "not").expect("written");
        git(&["add", "."]);
        git(&["commit", "-q", "--no-verify", "-m", "chore: the stack"]);
        std::fs::write(root.join("crates/x/src/lib.rs"), "staged after").expect("written");
        git(&["add", "."]);
        let named = super::committed(root, "HEAD", &["crates/"]).expect("read");
        assert_eq!(
            named.under(&["crates/", "other.rs"]).collect::<Vec<_>>(),
            [
                ("crates/a/Cargo.toml.orig", &b"not"[..]),
                ("crates/a/b/Cargo.toml", &b"b"[..]),
                ("crates/x/Cargo.toml", &b"x"[..]),
                ("crates/x/src/lib.rs", &b"committed"[..])
            ]
        );
        // A glob, which `ls-tree` takes no pathspec magic for: the files
        // its pattern takes whole, at any depth, and those of the other
        // places beside it.
        let globbed = super::committed(root, "HEAD", &[":(glob)crates/**/Cargo.toml", "other.rs"])
            .expect("read");
        assert_eq!(
            globbed
                .under(&[""])
                .map(|(path, _)| path)
                .collect::<Vec<_>>(),
            ["crates/a/b/Cargo.toml", "crates/x/Cargo.toml", "other.rs"]
        );
        assert_eq!(
            super::committed(root, "HEAD", &[""]).expect("read").len(),
            5
        );
        assert!(super::committed(root, "no-such-revision", &[""]).is_err());
    }

    /// Verifies: REQ-DEP-1, REQ-CI-29. Technique: equivalence partitioning
    /// over where a symbolic link stands to the places read -- above a
    /// literal place's file (`ci` for `ci/deny-shipped.toml`), above what a
    /// glob names at any depth (`.cargo` for `**/.cargo/config.toml`), the
    /// place itself named as a directory (`fuzz/corpus` for `fuzz/corpus/`),
    /// beneath a place (`docs/page` for `docs/`), and beside every place --
    /// for each reader: the index, a commit's tree, the export. Git's
    /// pathspecs list no link above what they name. Oracle: specification --
    /// a link above a place's paths is refused by every reader, naming each;
    /// one a place names is the tree's, for its rule, and the export's
    /// refusal.
    #[test]
    fn a_link_above_what_a_place_names_is_refused_by_every_reader() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        std::fs::create_dir_all(root.join("real")).expect("made");
        std::fs::create_dir_all(root.join("fuzz")).expect("made");
        std::fs::create_dir_all(root.join("docs")).expect("made");
        std::fs::write(root.join("real/config.toml"), "").expect("written");
        std::fs::write(root.join("deny.toml"), "").expect("written");
        for (link, target) in [
            ("ci", "real"),
            (".cargo", "real"),
            ("fuzz/corpus", "../real"),
            ("docs/page", "../real"),
        ] {
            std::os::unix::fs::symlink(target, root.join(link)).expect("linked");
        }
        atomos_testkit::repository::made(&root, &[]);
        git(&root, &["add", "."]);
        git(
            &root,
            &[
                "-c",
                "user.name=the test",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "--no-verify",
                "-m",
                "chore: the links",
            ],
        );
        let linked = |result: Result<atomos_conformance::Tree, Error>| match result {
            Err(Error::Linked(links)) => links,
            other => panic!("{:?}", other.map(|tree| tree.len())),
        };
        assert_eq!(
            linked(super::index(&root, &["deny.toml", "ci/deny-shipped.toml"])),
            ["ci"]
        );
        assert_eq!(
            linked(super::index(&root, &[":(glob)**/.cargo/config.toml"])),
            [".cargo", "ci", "docs/page", "fuzz/corpus"]
        );
        assert_eq!(
            linked(super::committed(&root, "HEAD", &["fuzz/corpus/"])),
            ["fuzz/corpus"]
        );
        // A link a place names is the tree's, for the rule that reads it;
        // the whole tree names every link.
        let tree = super::index(&root, &["deny.toml", "docs/"]).expect("read");
        assert_eq!(
            tree.links_under(&["docs/"]).collect::<Vec<_>>(),
            ["docs/page"]
        );
        assert_eq!(
            super::committed(&root, "HEAD", &[""])
                .expect("read")
                .links_under(&[""])
                .count(),
            4
        );
        // The export refuses both: Cargo and the tools would follow either.
        let scratch = directory.path().join("scratch");
        for (places, links) in [
            (&["deny.toml", "docs/"][..], &["docs/page"][..]),
            (&["ci/deny-shipped.toml"][..], &["ci"][..]),
        ] {
            match export(&root, places, &scratch) {
                Err(Error::Linked(found)) => assert_eq!(found, links),
                other => panic!("{places:?}: {:?}", other.map(|_| ())),
            }
        }
    }

    /// Partition over what a revision names: no commit yet, the first
    /// commit's parent, a commit, and places beside the ones asked; the
    /// oracle is the history Git keeps. The base itself is the resolver's
    /// ([`crate::base`]).
    /// Verifies: C-LISTS-2
    #[test]
    fn a_commit_s_files_are_read_from_git_s_objects_and_no_commit_is_refused() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let git = |arguments: &[&str]| {
            let said = super::asked(root, arguments, None)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            String::from_utf8_lossy(&said).trim().to_owned()
        };
        let staged = |text: &str| {
            std::fs::write(root.join("ci/a.tsv"), text).expect("written");
            git(&["add", "."]);
        };
        let committed = |message: &str| {
            git(&[
                "-c",
                "user.name=test",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "-m",
                message,
            ])
        };
        let file = |revision: &str| {
            super::committed(root, revision, &["ci/"]).map(|tree| {
                tree.under(&["ci/"])
                    .map(|(path, bytes)| format!("{path}: {}", String::from_utf8_lossy(bytes)))
                    .collect::<Vec<_>>()
            })
        };
        atomos_testkit::repository::made(root, &["-b", "develop"]);
        std::fs::create_dir_all(root.join("ci")).expect("made");
        staged("first");
        // No commit yet: HEAD names none, which Git refuses to list, and
        // which names no commit to read.
        assert!(file("HEAD").is_err());
        assert!(
            super::commit(root, "HEAD", &["ci/"])
                .expect("asked")
                .is_none()
        );
        committed("first");
        // The first commit has no parent.
        assert!(file("HEAD~1").is_err());
        assert!(
            super::commit(root, "HEAD~1", &["ci/"])
                .expect("asked")
                .is_none()
        );
        assert!(
            super::commit(root, "HEAD", &["ci/"])
                .expect("asked")
                .is_some()
        );
        staged("second");
        committed("second");
        assert_eq!(file("HEAD~1").expect("read"), ["ci/a.tsv: first"]);
        assert_eq!(file("HEAD").expect("read"), ["ci/a.tsv: second"]);
        // The places read are the places asked.
        let elsewhere = super::committed(root, "HEAD", &["docs/"]).expect("read");
        assert!(elsewhere.is_empty());
        // Git refusing to list is an error, not an empty tree.
        assert!(super::committed(root, "HEAD", &[":(bad)"]).is_err());
    }

    /// Verifies: REQ-CI-778. Technique: equivalence partitioning over a
    /// hunk's new side -- lines added, a count left out (one line), a count
    /// of nought (lines removed alone), a file the new side does not hold,
    /// an added line that reads as a file's header, a hunk before any
    /// file. Oracle: specification -- Git's unified format with no
    /// context.
    #[test]
    fn a_difference_s_new_sides_are_the_lines_a_change_adds_or_alters() {
        let difference = b"diff --git a/crates/a/src/x.rs b/crates/a/src/x.rs\n\
            index 1..2 100644\n\
            --- a/crates/a/src/x.rs\n\
            +++ b/crates/a/src/x.rs\n\
            @@ -3,0 +4,2 @@ fn a() {\n\
            +++ a line that begins as a header\n\
            +b\n\
            @@ -9 +11 @@\n\
            -c\n\
            +d\n\
            @@ -20,2 +21,0 @@\n\
            -e\n\
            -f\n\
            diff --git a/crates/a/src/gone.rs b/crates/a/src/gone.rs\n\
            --- a/crates/a/src/gone.rs\n\
            +++ /dev/null\n\
            @@ -1 +0,0 @@\n\
            -g\n\
            diff --git a/crates/a/src/a b.rs b/crates/a/src/a b.rs\n\
            --- a/crates/a/src/a b.rs\t\n\
            +++ b/crates/a/src/a b.rs\t\n\
            @@ -1 +1 @@\n\
            -h\n\
            +i\n";
        let lines = super::hunks(difference).expect("read");
        assert_eq!(
            lines,
            [
                ("crates/a/src/a b.rs".to_owned(), [1].into_iter().collect()),
                (
                    "crates/a/src/x.rs".to_owned(),
                    [4, 5, 11].into_iter().collect()
                )
            ]
            .into()
        );
        assert!(super::hunks(b"@@ -1 +1 @@\n+a\n").is_err());
        assert!(super::hunks(b"diff --git a/x b/x\n+++ x\n").is_err());
        assert!(super::hunks(b"diff --git a/x b/x\n+++ b/x\n@@ -1 +one @@\n").is_err());
        assert!(super::hunks(b"diff --git a/x b/x\n+++ b/x\n@@ nothing\n").is_err());
        assert!(matches!(
            super::difference_read(b"@@ -1 +1 @@\n+a\n"),
            Err(super::Error::Malformed { .. })
        ));
    }

    /// Verifies: REQ-CI-778, REQ-CI-780. Technique: state transition over a
    /// working tree -- committed, changed, a file added and not tracked, a
    /// file moved whole, a file moved and changed, a change undone -- each
    /// read against its base, and named. Oracle: specification -- Git's own
    /// tree name, `git add --all` then `git write-tree`, which the reading
    /// is held to without touching the repository's index.
    #[test]
    fn a_change_s_own_lines_and_its_tree_s_name_are_read_against_git_s_own() {
        use std::fmt::Write as _;
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = &directory.path().join("repository");
        // Made by the naming, beside the repository and never in it.
        let within = &directory.path().join("scratch");
        let git = |arguments: &[&str]| -> String {
            let said = crate::process::Program::new("git")
                .args(arguments)
                .current_dir(root)
                .env("GIT_AUTHOR_NAME", "atomos")
                .env("GIT_AUTHOR_EMAIL", "atomos@invalid")
                .env("GIT_COMMITTER_NAME", "atomos")
                .env("GIT_COMMITTER_EMAIL", "atomos@invalid")
                .output(super::WITHIN)
                .expect("git ran");
            assert!(said.exit.success(), "git {arguments:?}: {said:?}");
            String::from_utf8_lossy(&said.output).trim().to_owned()
        };
        std::fs::create_dir_all(root.join("crates/a/src")).expect("made");
        let moved = (1..=20).fold(String::new(), |mut text, line| {
            let _ = writeln!(text, "line {line}");
            text
        });
        std::fs::write(root.join("crates/a/src/x.rs"), "a\nb\nc\n").expect("written");
        std::fs::write(root.join("crates/a/src/moved.rs"), &moved).expect("written");
        std::fs::write(root.join("README"), "outside the crates\n").expect("written");
        atomos_testkit::repository::made(root, &[]);
        git(&["add", "--all"]);
        git(&["commit", "-q", "-m", "base"]);
        let base = git(&["rev-parse", "HEAD"]);
        let committed = git(&["rev-parse", "HEAD^{tree}"]);
        // Nothing changed: no line, and the tree is the commit's.
        assert!(super::changed_lines(root, &base).expect("read").is_empty());
        assert_eq!(super::tree_name(root, within).expect("named"), committed);
        // No directory can be made below a file: no name, and said why.
        assert!(matches!(
            super::tree_name(root, &root.join("README/scratch")),
            Err(super::Error::Scratch { .. })
        ));
        // Changed, added untracked, moved whole, a file outside the crates.
        std::fs::write(root.join("crates/a/src/x.rs"), "a\nB\nc\nd\n").expect("written");
        std::fs::write(root.join("crates/a/src/new.rs"), "one\ntwo").expect("written");
        git(&["mv", "crates/a/src/moved.rs", "crates/a/src/there.rs"]);
        std::fs::write(root.join("README"), "changed\n").expect("written");
        let index = std::fs::read(root.join(".git/index")).expect("the index");
        let lines = super::changed_lines(root, &base).expect("read");
        assert_eq!(
            lines,
            [
                (
                    "crates/a/src/new.rs".to_owned(),
                    [1, 2].into_iter().collect()
                ),
                ("crates/a/src/x.rs".to_owned(), [2, 4].into_iter().collect()),
            ]
            .into()
        );
        // The tree's name is Git's own for what the directory holds, and
        // the repository's index is as it was.
        let named = super::tree_name(root, within).expect("named");
        assert_ne!(named, committed);
        assert_eq!(
            std::fs::read(root.join(".git/index")).expect("the index"),
            index
        );
        git(&["add", "--all"]);
        assert_eq!(git(&["write-tree"]), named);
        // Moved and changed: the changed line alone.
        let changed = moved.replace("line 7\n", "line seven\n");
        std::fs::write(root.join("crates/a/src/there.rs"), changed).expect("written");
        assert_eq!(
            super::changed_lines(root, &base)
                .expect("read")
                .get("crates/a/src/there.rs"),
            Some(&[7].into_iter().collect())
        );
        // A base that is none: refused.
        assert!(super::changed_lines(root, "no-such-commit").is_err());
    }

    /// Verifies: REQ-CI-778. Technique: equivalence partitioning of a name
    /// Git quotes -- a quote, a backslash, a tab, every other escape, bytes
    /// in octal -- and error guessing: no closing quote, an escape of no
    /// meaning, an octal digit out of range, text after the quote. Oracle:
    /// specification -- Git's quoting of a path, C's string escapes.
    #[test]
    fn a_name_git_quotes_is_read_as_it_is() {
        let difference = "diff --git \"a/crates/a/src/q\\\"b.rs\" \"b/crates/a/src/q\\\"b.rs\"\n\
            +++ \"b/crates/a/src/q\\\"b.rs\"\n\
            @@ -1 +1 @@\n\
            diff --git \"a/crates/a/src/\\303\\244.rs\" \"b/crates/a/src/\\303\\244.rs\"\n\
            +++ \"b/crates/a/src/\\303\\244.rs\"\n\
            @@ -0,0 +1,2 @@\n";
        let lines = super::hunks(difference.as_bytes()).expect("read");
        assert_eq!(
            lines.keys().collect::<Vec<_>>(),
            ["crates/a/src/q\"b.rs", "crates/a/src/\u{e4}.rs"]
        );
        assert_eq!(
            super::unquoted("\\\\\\t\\a\\b\\n\\v\\f\\r\\\"\"").as_deref(),
            Some("\\\t\u{7}\u{8}\n\u{b}\u{c}\r\"")
        );
        for wrong in ["open", "\\q\"", "\\38x\"", "\\4\"", "a\"b", "\\"] {
            assert_eq!(super::unquoted(wrong), None, "{wrong:?}");
        }
        assert!(super::hunks(b"diff --git a b\n+++ \"b/open\n").is_err());
    }

    /// Verifies: REQ-CI-778. Technique: partition of a working tree's
    /// files -- tracked and edited, tracked and gone, not tracked, ignored,
    /// a symbolic link, outside the places. Oracle: specification -- the
    /// files as they lie, which a build compiles.
    #[test]
    fn the_working_tree_is_read_as_its_files_lie() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = &directory.path().join("repository");
        std::fs::create_dir_all(root.join("crates/a/src")).expect("made");
        let git = |arguments: &[&str]| {
            let said = crate::process::Program::new("git")
                .args(arguments)
                .current_dir(root)
                .output(super::WITHIN)
                .expect("git ran");
            assert!(said.exit.success(), "git {arguments:?}: {said:?}");
        };
        for (path, text) in [
            ("crates/a/src/edited.rs", "before\n"),
            ("crates/a/src/gone.rs", "gone\n"),
            (".gitignore", "*.ignored\n"),
            ("README", "outside\n"),
        ] {
            std::fs::write(root.join(path), text).expect("written");
        }
        atomos_testkit::repository::made(root, &[]);
        git(&["add", "--all"]);
        std::fs::write(root.join("crates/a/src/edited.rs"), "after\n").expect("written");
        std::fs::remove_file(root.join("crates/a/src/gone.rs")).expect("removed");
        std::fs::write(root.join("crates/a/src/new.rs"), "new\n").expect("written");
        std::fs::write(root.join("crates/a/src/a.ignored"), "ignored\n").expect("written");
        std::os::unix::fs::symlink("edited.rs", root.join("crates/a/src/link.rs")).expect("linked");
        let tree = super::working(root, &["crates/"]).expect("read");
        assert_eq!(
            tree.under(&["crates/"])
                .map(|(path, bytes)| (path.to_owned(), bytes.to_vec()))
                .collect::<Vec<_>>(),
            [
                ("crates/a/src/edited.rs".to_owned(), b"after\n".to_vec()),
                ("crates/a/src/new.rs".to_owned(), b"new\n".to_vec()),
            ]
        );
        assert_eq!(tree.file("README"), None);
    }

    /// Verifies: REQ-CI-778, REQ-CI-780. Technique: error guessing -- a
    /// file not tracked that cannot be read, a repository within that Git
    /// cannot add, an index that is no file. Oracle: specification -- what
    /// cannot be read is refused and said, never read as nothing.
    #[test]
    fn what_git_cannot_read_is_refused() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = &directory.path().join("repository");
        let within = &directory.path().join("scratch");
        std::fs::create_dir_all(root.join("crates/a/src")).expect("made");
        atomos_testkit::repository::made(root, &[]);
        let base = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
        // A file not tracked that cannot be read: refused, by its name.
        let unreadable = root.join("crates/a/src/unreadable.rs");
        std::fs::write(&unreadable, "a\n").expect("written");
        std::fs::set_permissions(
            &unreadable,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o000),
        )
        .expect("closed");
        assert!(matches!(
            super::changed_lines(root, base),
            Err(super::Error::Refused { asked, .. }) if asked == "reading crates/a/src/unreadable.rs"
        ));
        assert!(matches!(
            super::working(root, &["crates/"]),
            Err(super::Error::Refused { asked, .. }) if asked == "reading crates/a/src/unreadable.rs"
        ));
        std::fs::remove_file(&unreadable).expect("removed");
        // A repository within that Git cannot add: no name, and Git's word.
        std::fs::create_dir(root.join("within")).expect("made");
        atomos_testkit::repository::made(&root.join("within"), &[]);
        assert!(matches!(
            super::tree_name(root, within),
            Err(super::Error::Refused { .. })
        ));
        // An index that is no file cannot be copied: no name.
        let other = directory.path().join("other");
        std::fs::create_dir(&other).expect("made");
        atomos_testkit::repository::made(&other, &[]);
        std::fs::create_dir(other.join(".git/index")).expect("made");
        assert!(matches!(
            super::tree_name(&other, within),
            Err(super::Error::Scratch { .. })
        ));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn git_s_answers_are_parsed_or_refused_never_panicking(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
            let _ = batch(&bytes);
            let _ = staged(&bytes);
            let _ = super::hunks(&bytes);
            let _ = super::raw(&bytes);
        }

        /// Verifies: REQ-CI-26. Technique: property -- a raw difference
        /// written as Git writes it is read back as written, entry by
        /// entry. Oracle: round trip.
        #[test]
        fn a_raw_difference_written_as_git_writes_it_is_read_back(
            entries in proptest::collection::vec(
                (
                    "[0-7]{6}",
                    "[0-9a-f]{4,40}",
                    proptest::sample::select(super::STATUSES.chars().collect::<Vec<char>>()),
                    "[^\0]{1,12}",
                    "[^\0]{1,12}",
                ),
                0..6,
            )
        ) {
            let mut said = Vec::new();
            let mut expected = Vec::new();
            for (mode, object, status, from, path) in entries {
                let from = matches!(status, 'R' | 'C').then_some(from);
                let score = if from.is_some() { "075" } else { "" };
                said.extend_from_slice(
                    format!(":100644 {mode} 0000 {object} {status}{score}\0").as_bytes(),
                );
                for name in from.iter().chain([&path]) {
                    said.extend_from_slice(name.as_bytes());
                    said.push(0);
                }
                let old = ("100644".to_owned(), "0000".to_owned());
                expected.push(super::RawChange { old, mode, object, status, from, path });
            }
            prop_assert_eq!(super::raw(&said), Ok(expected));
        }
    }
}
