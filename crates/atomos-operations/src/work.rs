// SPDX-License-Identifier: Apache-2.0

//! The work an app hands the service: described, never a closure of the
//! app's (decision 0335). A piece of work is a named kind, its inputs,
//! its output and its parameters, and the app's own words for it -- data
//! the service can keep in a journal and carry on with once the app that
//! asked for it is gone.
//!
//! **One kind is built: copying a tree.** Every other kind the atomos
//! Desktop's apps hand over -- moving, deleting and putting in the trash,
//! extracting and packing an archive, converting a picture, a sound or a
//! video, an image editor's or a recorder's export, writing a drive, a
//! metadata edit over many files -- is a further variant of [`Kind`],
//! whose inputs are files and whose output is staged and published as a
//! copy's is; decision 0335 lays each out, with what an interruption
//! leaves of it. A kind whose engine reads what the app must not trust --
//! an archive, a picture -- runs that engine in its confined helper,
//! never in the service.

use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

/// How many sources one piece of work names at the most: a selection of a
/// whole large folder's items, as Files hands one over.
pub const SOURCES: usize = 65_536;

/// How many folders the sources of one piece of work are in at the most:
/// a descriptor is handed for each, and for the destination and each of
/// the proofs of what the app may do there ([`proof::PROOFS`]), in one
/// message, which carries 253 at the most (Linux's `SCM_MAX_FD`): 249.
///
/// [`proof::PROOFS`]: crate::proof::PROOFS
pub const FOLDERS: usize = atomos_syscall::net::MAX_DESCRIPTORS - 1 - crate::proof::PROOFS;

/// How many bytes a path the work names holds at the most: Linux's
/// `PATH_MAX`, the terminating zero aside.
pub const PATH: usize = 4095;

/// How many bytes each of the app's words holds at the most.
pub const WORDS: usize = 1024;

/// A piece of work, as an app hands it over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Work {
    /// What is done.
    pub kind: Kind,
    /// What the service says of it on the app's behalf, in the app's
    /// language.
    pub words: Words,
}

/// The kinds of work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// Files and folders copied, each with everything in it, into a
    /// folder.
    Copy(Copy),
}

/// A copy: each source, with everything in it, into the destination
/// folder under its own name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Copy {
    /// What is copied, by absolute path.
    pub sources: Vec<PathBuf>,
    /// The folder it goes into, by absolute path.
    pub destination: PathBuf,
    /// What is done where a source's name is taken in the destination.
    pub conflict: Conflict,
}

impl Copy {
    /// The folders the sources are in, each once, in the order of the
    /// first source in it: what the app hands a descriptor of, and what
    /// the job reads beneath.
    #[must_use]
    pub fn folders(&self) -> Vec<&Path> {
        let mut folders: Vec<&Path> = Vec::new();
        for folder in self.sources.iter().filter_map(|source| source.parent()) {
            if !folders.contains(&folder) {
                folders.push(folder);
            }
        }
        folders
    }
}

/// What is done where an item's name is taken where it goes: decided by
/// the person before the work starts (the app asks), never by the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Conflict {
    /// The work fails before a byte is written, and at the publishing
    /// rename if the name was taken meanwhile; nothing is replaced.
    Refuse,
    /// What holds the name is replaced, whole and at once, by the item
    /// once it is complete.
    Replace,
}

impl Conflict {
    /// The word it is written with, on the bus and in the journal.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Refuse => "refuse",
            Self::Replace => "replace",
        }
    }

    /// The conflict `word` names.
    #[must_use]
    pub fn of(word: &str) -> Option<Self> {
        [Self::Refuse, Self::Replace]
            .into_iter()
            .find(|conflict| conflict.word() == word)
    }
}

/// What the service says of a piece of work on the app's behalf: words
/// the app chose in its own language, since the service has no messages
/// of its own and may speak when no window of the app is open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Words {
    /// The work's title, as the app's indicator shows it: "Copying 3
    /// files to Pictures".
    pub title: String,
    /// What a notification says of the work once it was interrupted:
    /// "Copying 3 files to Pictures was interrupted".
    pub interrupted: String,
    /// The label of the notification's button that resumes it.
    pub resume: String,
    /// The label of the notification's button that discards it.
    pub discard: String,
}

atomos_error::error! {
    /// Why a piece of work is refused before it starts.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// It names no source.
        #[error("the work names nothing to copy")]
        Empty,
        /// It names more sources than one piece of work holds.
        #[error("the work names {0} sources, more than {SOURCES}")]
        TooMany(usize),
        /// Its sources are in more folders than one piece of work is handed.
        #[error("the work's sources are in {0} folders, more than {FOLDERS}")]
        Folders(usize),
        /// A path is not absolute, holds `.` or `..`, a zero byte, or is
        /// longer than [`PATH`].
        #[error("{} is no absolute path of a file", .0.display())]
        Path(PathBuf),
        /// A source has no name of its own to be copied under: `/`.
        #[error("{} has no name to be copied under", .0.display())]
        Nameless(PathBuf),
        /// Two sources have one name, which would meet where they go.
        #[error("two sources are named {}", .0.display())]
        Twice(PathBuf),
        /// A word is empty or longer than [`WORDS`].
        #[error("the app's word for {0} is empty or longer than {WORDS} bytes")]
        Word(&'static str),
    }
}

impl Work {
    /// `self`, where it may be started: every path absolute and plain, at
    /// least one source and no two of one name, and every word said.
    ///
    /// # Errors
    ///
    /// [`Error`] for the first thing found wrong.
    pub fn checked(self) -> Result<Self, Error> {
        let Kind::Copy(copy) = &self.kind;
        if copy.sources.is_empty() {
            return Err(Error::Empty);
        }
        if copy.sources.len() > SOURCES {
            return Err(Error::TooMany(copy.sources.len()));
        }
        plain(&copy.destination)?;
        let mut names = Vec::with_capacity(copy.sources.len());
        for source in &copy.sources {
            plain(source)?;
            let name = source
                .file_name()
                .ok_or_else(|| Error::Nameless(source.clone()))?;
            names.push(name);
        }
        names.sort_unstable();
        if let Some(pair) = names.windows(2).find(|pair| pair[0] == pair[1]) {
            return Err(Error::Twice(PathBuf::from(pair[0])));
        }
        let folders = copy.folders().len();
        if folders > FOLDERS {
            return Err(Error::Folders(folders));
        }
        for (word, said) in [
            ("its title", &self.words.title),
            ("an interruption", &self.words.interrupted),
            ("resuming", &self.words.resume),
            ("discarding", &self.words.discard),
        ] {
            if said.is_empty() || said.len() > WORDS {
                return Err(Error::Word(word));
            }
        }
        Ok(self)
    }
}

impl Kind {
    /// The word the kind is written with.
    #[must_use]
    pub const fn word(&self) -> &'static str {
        match self {
            Self::Copy(_) => "copy",
        }
    }

    /// The folder its output goes into, which names the device whose queue
    /// it waits in.
    #[must_use]
    pub fn destination(&self) -> &Path {
        match self {
            Self::Copy(copy) => &copy.destination,
        }
    }
}

/// `path`, where it is `/` or absolute with every name of it plain -- not
/// empty, `.` or `..`, and without a zero byte -- and no longer than
/// [`PATH`].
fn plain(path: &Path) -> Result<(), Error> {
    let bytes = path.as_os_str().as_bytes();
    let plain = bytes == b"/"
        || (bytes.len() <= PATH
            && bytes.first() == Some(&b'/')
            && bytes[1..].split(|byte| *byte == b'/').all(|name| {
                !name.is_empty() && name != b"." && name != b".." && !name.contains(&0)
            }));
    if plain {
        Ok(())
    } else {
        Err(Error::Path(path.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::{Path, PathBuf};

    use super::{Conflict, Copy, Error, FOLDERS, Kind, PATH, SOURCES, WORDS, Words, Work};

    fn words() -> Words {
        Words {
            title: "Copying".to_owned(),
            interrupted: "Copying was interrupted".to_owned(),
            resume: "Resume".to_owned(),
            discard: "Discard".to_owned(),
        }
    }

    fn copy(sources: &[&str], destination: &str) -> Work {
        Work {
            kind: Kind::Copy(Copy {
                sources: sources.iter().map(PathBuf::from).collect(),
                destination: PathBuf::from(destination),
                conflict: Conflict::Refuse,
            }),
            words: words(),
        }
    }

    /// Verifies: REQ-OPS-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_copy_of_plain_absolute_paths_with_distinct_names_and_its_words_is_taken() {
        let work = copy(&["/home/ada/a", "/srv/b/a.txt"], "/home/ada/Pictures");
        assert_eq!(work.clone().checked(), Ok(work.clone()));
        assert_eq!(work.kind.word(), "copy");
        assert_eq!(work.kind.destination(), PathBuf::from("/home/ada/Pictures"));
    }

    /// Verifies: REQ-OPS-1. Technique: partition, boundary. Oracle:
    /// specification.
    #[test]
    fn a_work_with_no_source_too_many_or_a_path_not_plain_is_refused() {
        assert_eq!(copy(&[], "/d").checked(), Err(Error::Empty));
        let many: Vec<String> = (0..=SOURCES).map(|n| format!("/s/{n}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(
            copy(&many, "/d").checked(),
            Err(Error::TooMany(SOURCES + 1))
        );
        assert!(copy(&many[..SOURCES], "/d").checked().is_ok());
        let spread: Vec<String> = (0..=FOLDERS)
            .map(|index| format!("/f{index}/x{index}"))
            .collect();
        let spread: Vec<&str> = spread.iter().map(String::as_str).collect();
        assert_eq!(
            copy(&spread, "/d").checked(),
            Err(Error::Folders(FOLDERS + 1))
        );
        assert!(copy(&spread[..FOLDERS], "/d").checked().is_ok());
        for path in ["relative", "/a/../b", "/a/./b", "/a/.", "/a//b", "/a/", ""] {
            assert_eq!(
                copy(&[path], "/d").checked(),
                Err(Error::Path(PathBuf::from(path))),
                "{path}"
            );
            assert_eq!(
                copy(&["/s"], path).checked(),
                Err(Error::Path(PathBuf::from(path))),
                "{path}"
            );
        }
        let zero = PathBuf::from(OsStr::from_bytes(b"/a\0b"));
        let mut work = copy(&["/s"], "/d");
        let Kind::Copy(inner) = &mut work.kind;
        inner.sources = vec![zero.clone()];
        assert_eq!(work.checked(), Err(Error::Path(zero)));
        let longest = format!("/{}", "a".repeat(PATH - 1));
        assert!(copy(&[&longest], "/d").checked().is_ok());
        let longer = format!("{longest}a");
        assert_eq!(
            copy(&[&longer], "/d").checked(),
            Err(Error::Path(PathBuf::from(&longer)))
        );
        assert_eq!(
            copy(&["/"], "/d").checked(),
            Err(Error::Nameless(PathBuf::from("/")))
        );
    }

    /// Verifies: REQ-OPS-1. Technique: partition. Oracle: specification.
    #[test]
    fn the_folders_handed_are_the_sources_folders_each_once_in_order() {
        let work = copy(&["/b/x", "/a/y", "/b/z", "/c/d/w"], "/d");
        let Kind::Copy(copy) = &work.kind;
        assert_eq!(
            copy.folders(),
            [Path::new("/b"), Path::new("/a"), Path::new("/c/d")]
        );
    }

    /// Verifies: REQ-OPS-1. Technique: partition. Oracle: specification.
    #[test]
    fn two_sources_of_one_name_are_refused_as_they_would_meet() {
        assert_eq!(
            copy(&["/a/x", "/b/y", "/c/x"], "/d").checked(),
            Err(Error::Twice(PathBuf::from("x")))
        );
    }

    /// Verifies: REQ-OPS-1. Technique: boundary. Oracle: specification.
    #[test]
    fn every_word_is_said_and_none_is_longer_than_its_bound() {
        let longest = "w".repeat(WORDS);
        let names = ["its title", "an interruption", "resuming", "discarding"];
        for (index, name) in names.into_iter().enumerate() {
            for (said, taken) in [
                (String::new(), false),
                (longest.clone(), true),
                (format!("{longest}w"), false),
            ] {
                let mut work = copy(&["/s"], "/d");
                let words = &mut work.words;
                *[
                    &mut words.title,
                    &mut words.interrupted,
                    &mut words.resume,
                    &mut words.discard,
                ][index] = said;
                let checked = work.checked();
                assert_eq!(checked.is_ok(), taken, "{name}");
                if !taken {
                    assert_eq!(checked, Err(Error::Word(name)));
                }
            }
        }
    }

    /// Verifies: REQ-OPS-1. Technique: exhaustive. Oracle: relation.
    #[test]
    fn a_conflict_is_read_back_from_the_word_it_is_written_with() {
        for conflict in [Conflict::Refuse, Conflict::Replace] {
            assert_eq!(Conflict::of(conflict.word()), Some(conflict));
        }
        assert_eq!(Conflict::of("keep-both"), None);
    }
}
