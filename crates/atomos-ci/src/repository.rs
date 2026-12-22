// SPDX-License-Identifier: Apache-2.0

//! The repository a run gates, as Git says it: its root, and the tree its
//! index holds -- what the next commit would be, never the working
//! directory around it (decision 0200, defect D9 of the CI research).

use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_conformance::Tree;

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
    /// Neither `XDG_CACHE_HOME` nor `HOME` names a directory of the
    /// person's own to write the index's files into.
    #[error(
        "neither XDG_CACHE_HOME nor HOME names an absolute directory to write the index's files into"
    )]
    Placeless,
    /// Files the tools read are symbolic links in the index: Cargo and the
    /// tools would follow them, where the rules read a link's text alone.
    #[error(
        "the index holds symbolic links that Cargo and the tools would follow and the rules do not read: {}",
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
    let mut program = Program::new("git").args(arguments).current_dir(directory);
    if let Some(input) = input {
        program = program.input(input);
    }
    let said = program.output(WITHIN)?;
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
    let said = asked(directory, &["rev-parse", "--show-toplevel"], None)?;
    Ok(PathBuf::from(
        String::from_utf8_lossy(&said).trim_end_matches('\n'),
    ))
}

/// The files of the index under `places`, each with what the index holds of
/// it: the tree the next commit would be. The empty place is every file.
///
/// # Errors
///
/// Git could not be asked, refused, or answered out of its form.
pub fn index(root: &Path, places: &[&str]) -> Result<Tree, Error> {
    let mut arguments = vec!["ls-files", "--stage", "-z", "--"];
    // The empty place is the whole tree, which Git is asked for by naming
    // no place: it takes an empty one for no path at all.
    if !places.contains(&"") {
        arguments.extend(places);
    }
    let listed = asked(root, &arguments, None)?;
    tree_of(&listed, &|objects| {
        asked(root, &["cat-file", "--batch"], Some(objects.into_bytes()))
    })
}

/// The files of `places` in the tree `revision` names, read as [`index`]
/// reads the index's: the tree that commit holds. The empty place is every
/// file.
///
/// # Errors
///
/// Git could not be asked, refused, or answered out of its form.
pub fn committed(root: &Path, revision: &str, places: &[&str]) -> Result<Tree, Error> {
    let mut arguments = vec![
        "ls-tree",
        "-r",
        "-z",
        "--full-tree",
        "--format=%(objectmode) %(objectname) 0%x09%(path)",
        revision,
        "--",
    ];
    if !places.contains(&"") {
        arguments.extend(places);
    }
    let listed = asked(root, &arguments, None)?;
    tree_of(&listed, &|objects| {
        asked(root, &["cat-file", "--batch"], Some(objects.into_bytes()))
    })
}

/// The regular files of the tree `revision` names, or of the index where
/// it names none: each file's object and path, in the order of their paths.
///
/// # Errors
///
/// Git could not be asked, refused, or answered out of its form.
pub fn files(root: &Path, revision: Option<&str>) -> Result<Vec<(String, String)>, Error> {
    let arguments: Vec<&str> = match revision {
        // The index's form, so that one reading serves both.
        Some(revision) => vec![
            "ls-tree",
            "-r",
            "-z",
            "--full-tree",
            "--format=%(objectmode) %(objectname) 0%x09%(path)",
            revision,
        ],
        None => vec!["ls-files", "--stage", "-z"],
    };
    listing(&asked(root, &arguments, None)?, &arguments)
}

/// `listed`, Git's answer to `arguments` in the form of `ls-files --stage
/// -z`, read: each regular file's object and path.
///
/// # Errors
///
/// An answer out of that form.
fn listing(listed: &[u8], arguments: &[&str]) -> Result<Vec<(String, String)>, Error> {
    staged(listed).map_err(|source| Error::Malformed {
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
    if objects.is_empty() {
        return Ok(Vec::new());
    }
    let mut asked_for = String::new();
    for object in objects {
        asked_for.push_str(object);
        asked_for.push('\n');
    }
    let answered = asked(root, &["cat-file", "--batch"], Some(asked_for.into_bytes()))?;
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
/// in, by the variables `variable` reads: `$XDG_CACHE_HOME/atomos-ci`, or
/// `$HOME/.cache/atomos-ci` where that names no absolute directory (the XDG
/// Base Directory Specification ignores a relative one). Never the shared
/// directory for temporary files: Cargo reads its configuration from every
/// directory above the one it runs in, and another user may write
/// `/tmp/.cargo/config.toml`.
#[must_use]
pub fn scratch(variable: &dyn Fn(&str) -> Option<std::ffi::OsString>) -> Option<PathBuf> {
    let absolute = |name| {
        variable(name)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    absolute("XDG_CACHE_HOME")
        .or_else(|| absolute("HOME").map(|home| home.join(".cache")))
        .map(|cache| cache.join("atomos-ci"))
}

/// The files of the index under `places` written to a directory of their
/// own, made in `within` -- which is made first, readable by its owner
/// alone, where it is missing -- as the index holds them, the modes
/// recorded. A symbolic link among them is refused: what Cargo and the
/// tools read must be what the rules read, and they would follow it where
/// the rules read its text. It is the tree the next commit would be, for the
/// programs that read files and not Git, out of the repository, so that
/// nothing of its working tree -- no file beside the index, no
/// configuration of Cargo's in a directory above -- reaches them. The
/// directory is removed when the answer is dropped.
///
/// # Errors
///
/// Git could not be asked, refused, or answered out of its form; a file
/// is a symbolic link; no directory could be made.
pub fn export(root: &Path, places: &[&str], within: &Path) -> Result<tempfile::TempDir, Error> {
    use std::os::unix::fs::DirBuilderExt as _;
    let mut arguments = vec!["ls-files", "--stage", "-z", "--"];
    arguments.extend(places);
    let staged = asked(root, &arguments, None)?;
    let links = links(&staged, &arguments)?;
    if !links.is_empty() {
        return Err(Error::Linked(links));
    }
    let listed: Vec<u8> = listing(&staged, &arguments)?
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
        .filter(|(mode, _, _)| matches!(mode.as_str(), "100644" | "100755"))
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
    Ok(entries(listed)?
        .into_iter()
        .filter(|(mode, _, _)| mode == "120000")
        .map(|(_, _, path)| path)
        .collect())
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
fn entries(listed: &[u8]) -> Result<Vec<(String, String, String)>, Malformed> {
    let mut entries = Vec::new();
    for entry in listed
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
    {
        let text = String::from_utf8_lossy(entry);
        let malformed = || Malformed::Entry(text.to_string());
        let (head, path) = text.split_once('\t').ok_or_else(malformed)?;
        let fields: Vec<&str> = head.split(' ').collect();
        let [mode, object, stage] = fields.as_slice() else {
            return Err(malformed());
        };
        if object.is_empty() || stage.is_empty() || path.is_empty() {
            return Err(malformed());
        }
        if *stage == "0" {
            entries.push(((*mode).to_owned(), (*object).to_owned(), path.to_owned()));
        }
    }
    Ok(entries)
}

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

/// The variable that names where a block's scope begins.
pub const BASE: &str = "ATOMOS_AFFECTED_BASE";

/// Where the change a run of the commit or feature tier judges begins
/// (CONTRIBUTING §10), in the repository at `root`: `named` where it is
/// given (`ATOMOS_AFFECTED_BASE`); on a branch ahead of develop, the commit
/// the two parted at, so that a block's commits are judged as a whole; on
/// develop itself, `HEAD` where the tree has changes, and otherwise `HEAD~1`,
/// the last commit's change.
///
/// # Errors
///
/// Git could not say whether the tree has changes.
pub fn base(root: &Path, named: Option<&str>) -> Result<String, Error> {
    if let Some(named) = named.filter(|named| !named.is_empty()) {
        return Ok(named.to_owned());
    }
    let line = |said: Vec<u8>| String::from_utf8_lossy(&said).trim().to_owned();
    // No develop, or no HEAD: no branch to have parted from.
    if let (Ok(parted), Ok(head)) = (
        asked(root, &["merge-base", "HEAD", "develop"], None).map(line),
        asked(root, &["rev-parse", "HEAD"], None).map(line),
    ) && parted != head
    {
        return Ok(parted);
    }
    let changed = asked(root, &["status", "--porcelain"], None)?;
    Ok(if changed.is_empty() { "HEAD~1" } else { "HEAD" }.to_owned())
}

/// The files under `places` of the commit `revision` names, each with its
/// bytes, as [`committed`] reads them; none where `revision` names no
/// commit -- a repository with none yet, or the parent of its first.
///
/// # Errors
///
/// Git could not be asked, refused, or answered out of its form.
pub fn commit(root: &Path, revision: &str, places: &[&str]) -> Result<Option<Tree>, Error> {
    let named = format!("{revision}^{{commit}}");
    let Ok(object) = asked(root, &["rev-parse", "--verify", "--quiet", &named], None) else {
        return Ok(None);
    };
    let object = String::from_utf8_lossy(&object).trim().to_owned();
    committed(root, &object, places).map(Some)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, Malformed, batch, export, linked, scratch, staged, tree_of};

    /// Git asked in `directory`, which must agree.
    fn git(directory: &std::path::Path, arguments: &[&str]) {
        let said = crate::process::Program::new("git")
            .args(arguments)
            .current_dir(directory)
            .output(super::WITHIN)
            .expect("git ran");
        assert!(said.exit.success(), "git {arguments:?}: {said:?}");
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
        git(&root, &["init", "-q"]);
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
            "the index holds symbolic links that Cargo and the tools would follow and the rules do not read: crates/linked"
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

    /// Verifies: REQ-DEP-1. Technique: equivalence partitioning over the
    /// two variables -- an absolute cache home, a relative one, none with a
    /// home, neither, a relative home. Oracle: specification -- the XDG
    /// Base Directory Specification's cache home, never the shared
    /// directory for temporary files.
    #[test]
    fn the_index_is_written_out_in_the_person_s_own_cache() {
        let of = |cache: Option<&str>, home: Option<&str>| {
            scratch(&|name| match name {
                "XDG_CACHE_HOME" => cache.map(std::ffi::OsString::from),
                "HOME" => home.map(std::ffi::OsString::from),
                _ => None,
            })
        };
        let at = |path: &str| Some(std::path::PathBuf::from(path));
        assert_eq!(of(Some("/c"), Some("/h")), at("/c/atomos-ci"));
        assert_eq!(of(Some("c"), Some("/h")), at("/h/.cache/atomos-ci"));
        assert_eq!(of(None, Some("/h")), at("/h/.cache/atomos-ci"));
        assert_eq!(of(None, None), None);
        assert_eq!(of(Some("c"), Some("h")), None);
        assert_eq!(
            atomos_error::said(&Error::Placeless),
            "neither XDG_CACHE_HOME nor HOME names an absolute directory to write the index's files into"
        );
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

    #[test]
    fn a_listing_or_a_batch_out_of_its_form_is_refused_with_what_was_asked() {
        let listed = super::listing(b"100644 aaaa 0\tx\0", &["ls-files"]).expect("read");
        assert_eq!(listed, [("aaaa".to_owned(), "x".to_owned())]);
        let refused =
            super::listing(b"garbage\0", &["ls-tree", "-r", "HEAD"]).expect_err("refused");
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
        git(&["init", "-q"]);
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
        git(&["init", "-q"]);
        std::fs::create_dir_all(root.join("crates/x/src")).expect("made");
        std::fs::write(root.join("crates/x/src/lib.rs"), "committed").expect("written");
        std::fs::write(root.join("other.rs"), "elsewhere").expect("written");
        git(&["add", "."]);
        git(&["commit", "-q", "--no-verify", "-m", "chore: the stack"]);
        std::fs::write(root.join("crates/x/src/lib.rs"), "staged after").expect("written");
        git(&["add", "."]);
        let named = super::committed(root, "HEAD", &["crates/"]).expect("read");
        assert_eq!(
            named.under(&["crates/", "other.rs"]).collect::<Vec<_>>(),
            [("crates/x/src/lib.rs", &b"committed"[..])]
        );
        assert_eq!(
            super::committed(root, "HEAD", &[""]).expect("read").len(),
            2
        );
        assert!(super::committed(root, "no-such-revision", &[""]).is_err());
    }

    /// State transition over a repository's life (CONTRIBUTING §10): no
    /// commit yet, develop's first commit, a block's staged work on develop,
    /// two blocks' commits stacked on a branch of develop, and a base named;
    /// the oracle is the history Git keeps.
    /// Verifies: C-LISTS-2
    #[test]
    fn the_base_is_where_the_change_parts_from_develop() {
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
        let base = || super::base(root, None).expect("a base");
        let file = |revision: &str| {
            super::commit(root, revision, &["ci/"])
                .expect("read")
                .map(|tree| {
                    tree.under(&["ci/"])
                        .map(|(path, bytes)| format!("{path}: {}", String::from_utf8_lossy(bytes)))
                        .collect::<Vec<_>>()
                })
        };
        git(&["init", "-q", "-b", "develop"]);
        std::fs::create_dir_all(root.join("ci")).expect("made");
        staged("first");
        // No commit yet: HEAD names none, and the base's tree is empty.
        assert_eq!(base(), "HEAD");
        assert_eq!(file("HEAD"), None);
        committed("first");
        // Develop as committed: the last commit's change, whose parent the
        // first commit has not.
        assert_eq!(base(), "HEAD~1");
        assert_eq!(file("HEAD~1"), None);
        // A file changed but not staged, or one Git does not track, is a
        // change of the tree: against what develop holds.
        std::fs::write(root.join("ci/a.tsv"), "unstaged").expect("written");
        std::fs::write(root.join("untracked"), "").expect("written");
        assert_eq!(base(), "HEAD");
        // A block's work staged on develop: against what develop holds.
        staged("second");
        assert_eq!(base(), "HEAD");
        assert_eq!(file("HEAD"), Some(vec!["ci/a.tsv: first".to_owned()]));
        let develop = git(&["rev-parse", "HEAD"]);
        // Two blocks stacked on a branch: against develop, where they part.
        git(&["checkout", "-q", "-b", "stack"]);
        committed("second");
        staged("third");
        committed("third");
        assert_eq!(base(), develop);
        assert_eq!(file(&develop), Some(vec!["ci/a.tsv: first".to_owned()]));
        // A base named is the base; an empty name is none.
        assert_eq!(super::base(root, Some("HEAD~1")).expect("named"), "HEAD~1");
        assert_eq!(super::base(root, Some("")).expect("derived"), develop);
        // The places read are the places asked.
        let elsewhere = super::commit(root, "HEAD", &["docs/"])
            .expect("read")
            .expect("a commit");
        assert!(elsewhere.is_empty());
        // Git refusing to list is an error, not an empty tree; and outside a
        // repository there is no base.
        assert!(super::commit(root, "HEAD", &[":(bad)"]).is_err());
        assert!(super::base(std::path::Path::new("/"), None).is_err());
    }

    proptest! {
        #[test]
        fn git_s_answers_are_parsed_or_refused_never_panicking(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
            let _ = batch(&bytes);
            let _ = staged(&bytes);
        }
    }
}
