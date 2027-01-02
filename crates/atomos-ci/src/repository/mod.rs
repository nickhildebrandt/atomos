// SPDX-License-Identifier: Apache-2.0

//! The repository a run gates, as Git says it: its root, and the tree its
//! index holds -- what the next commit would be, never the working
//! directory around it (decision 0200, defect D9 of the CI research).

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_conformance::{Tree, pathspec};
use atomos_syscall_process::supervision;

use crate::process::Program;

/// How long Git may take to answer.
const WITHIN: Duration = Duration::from_secs(300);

atomos_error::error! {
    /// Why the repository could not be read.
    #[derive(Debug)]
    pub enum Error {
        /// Git could not be started, or ran too long.
        #[error("Git could not be asked")]
        Asked(#[from] supervision::Error),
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
            within.display()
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
        #[error("the directory {} could not be made", directory.display())]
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
            "the tree read holds symbolic links that Cargo and the tools would follow and the rules do not read: {}", .0.join(", ")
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
) -> Result<(supervision::Said, String), Error> {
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

/// Every path of the index, a regular file's, an executable's or a
/// symbolic link's, by its name alone: no blob is read.
///
/// # Errors
///
/// Git could not be asked, refused, or answered out of its form.
pub fn paths(root: &Path) -> Result<std::collections::BTreeSet<String>, Error> {
    Ok(files(root, None)?
        .into_iter()
        .map(|(_, path)| path)
        .collect())
}

/// The directories of the crates `named`, by their folders' names, in the
/// tree `revision` names -- `crates/<folder>/`, or a domain's place after
/// the move ([`atomos_conformance::domains::in_crate`]) -- as its listing
/// lays them, each with its `/`: the places a test's sources are read
/// from, each crate's once.
///
/// # Errors
///
/// Git could not be asked, refused, or answered out of its form.
pub fn crate_directories(
    root: &Path,
    revision: &str,
    named: &BTreeSet<&str>,
) -> Result<BTreeSet<String>, Error> {
    Ok(files(root, Some(revision))?
        .iter()
        .filter_map(|(_, path)| atomos_conformance::domains::in_crate(path))
        .filter(|krate| named.contains(krate.folder))
        .map(|krate| format!("{}/", krate.directory))
        .collect())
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

/// The files of the index under `places` written out as [`export`] writes
/// them, and beside them each file of the index under `hollow` written
/// empty: there, with no byte of what it holds, whose objects Git is
/// therefore never asked for -- the export of a tool whose verdict may rest
/// on which files there are but never on what they hold (the shipped
/// programs' graphs, `crate::deps`). A symbolic link among them is refused
/// as [`export`] refuses it.
///
/// # Errors
///
/// As [`export`]'s; or an empty file could not be written.
pub fn export_hollow(
    root: &Path,
    places: &[&str],
    hollow: &[&str],
    within: &Path,
) -> Result<tempfile::TempDir, Error> {
    let into = export(root, places, within)?;
    let staged = listed(root, None, hollow, Git::Inherited)?;
    unhidden(root, None, hollow, &staged, true)?;
    let unmade = |source| Error::Scratch {
        within: within.to_owned(),
        source,
    };
    for (_, path) in listing(&staged, &arguments(None, hollow), &[REGULAR, EXECUTABLE])? {
        // A file under the export has a directory, the export's own at
        // least.
        let file = into.path().join(&path);
        std::fs::create_dir_all(file.parent().unwrap_or(into.path())).map_err(unmade)?;
        std::fs::write(&file, b"").map_err(unmade)?;
    }
    Ok(into)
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
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the shared copy this run just made, each file and folder given the mode it is shared with"
)]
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

atomos_error::error! {
    /// What Git answered out of its form.
    #[derive(Debug, Clone, PartialEq, Eq)]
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
    }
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

/// Each file under `crates/` that the working tree at `root` moved from
/// where the commit `base` held it, by its new path with its old: Git's
/// rename detection, as [`changed_lines`] reads the change -- a file moved,
/// whole or with edits, keeps what it was.
///
/// # Errors
///
/// Git could not be asked or refused; its answer was out of its form.
pub fn moved(root: &Path, base: &str) -> Result<std::collections::BTreeMap<String, String>, Error> {
    let said = asked(
        root,
        &[
            "--no-optional-locks",
            "diff",
            "--no-color",
            "--no-ext-diff",
            "--name-status",
            "-z",
            "--find-renames",
            "--diff-filter=R",
            base,
            "--",
            "crates/",
        ],
        None,
    )?;
    renamed_read(&said)
}

/// `said`, `git diff --name-status -z`'s answer, read as [`renames`]
/// reads it, an answer out of its form Git's.
///
/// # Errors
///
/// [`Error::Malformed`]: a rename's or an entry's paths cut short.
fn renamed_read(said: &[u8]) -> Result<std::collections::BTreeMap<String, String>, Error> {
    renames(said).map_err(|source| Error::Malformed {
        asked: "git diff --name-status -z".to_owned(),
        source,
    })
}

/// The renames of `git diff --name-status -z`'s answer: each entry whose
/// status is `R` and its score, its new path with its old; an entry of
/// any other status, one path, passed over.
///
/// # Errors
///
/// A rename's or an entry's paths cut short.
fn renames(said: &[u8]) -> Result<std::collections::BTreeMap<String, String>, Malformed> {
    let mut moved = std::collections::BTreeMap::new();
    let mut fields = said.split(|byte| *byte == 0);
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    while let Some(status) = fields.next() {
        if status.is_empty() {
            continue;
        }
        let cut = || Malformed::Difference(text(status));
        if status.first() == Some(&b'R') {
            let old = fields
                .next()
                .filter(|old| !old.is_empty())
                .ok_or_else(cut)?;
            let new = fields
                .next()
                .filter(|new| !new.is_empty())
                .ok_or_else(cut)?;
            moved.insert(text(new), text(old));
        } else {
            fields
                .next()
                .filter(|path| !path.is_empty())
                .ok_or_else(cut)?;
        }
    }
    Ok(moved)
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
mod tests;
