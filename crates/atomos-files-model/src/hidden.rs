// SPDX-License-Identifier: GPL-3.0-or-later

//! GIO's `.hidden` list -- the file `.hidden` of a folder, which names the
//! entries of that folder a file manager hides, one a line, as GIO's
//! `read_hidden_file` (`gio/glocalfileinfo.c`, GLib 2.84; from memory,
//! GLib's source could not be read where this was written) reads it for
//! `standard::is-hidden` -- and the one answer every part of Files asks of
//! it: whether a name is hidden in its folder.
//!
//! A line names an entry as GIO takes it: byte for byte, a carriage return
//! or a blank kept as part of the name, the last line without a line feed
//! after it included. A line that cannot name an entry -- an empty one, one
//! with a slash, one longer than `NAME_MAX` ([`LONGEST`]) -- is passed
//! over. A `.hidden` that is no regular file -- a named pipe, a device, a
//! socket, a link -- is read as none, and never waited on.
//!
//! **What a list builds is bounded, as what is read of it is.** A folder's
//! list gives at most [`MOST_NAMES`] names from at most [`LONGEST_FILE`]
//! bytes; what lies past either is passed over -- the entries it names
//! shown -- and said to the journal once a run of the program for each
//! place a folder lies in, by that place alone: the home folder, a folder
//! below it or one outside it, never its path, for the journal leaves the
//! machine (decision 0122) and holds no path below a person's home
//! (REQ-SEC-250); a folder read again and again -- a watched one reread at
//! every change -- says it once, by the flags the program holds for its run
//! ([`Said`]). A call -- a listing, a search, the entries of Recent or
//! Starred -- asks through one set of lists of its own, which holds the
//! lists of at most [`FOLDERS_HELD`] folders and is dropped when the call
//! ends:
//!
//! - a name asked of a folder for the first time is found by reading the
//!   folder's list line by line until it or a bound is met, no name kept
//!   ([`scanned`]);
//! - a folder asked again has its list read into a set of its names once
//!   ([`list`]), which answers every later question of the call; a folder
//!   without a list is read once;
//! - a folder past the [`FOLDERS_HELD`] asked since is given up, the one
//!   asked longest ago first, and read again where it is asked again.
//!
//! So a call holds at most [`FOLDERS_HELD`] x [`MOST_NAMES`] names of
//! [`LONGEST`] bytes at once, and nothing of a list outlives it: a
//! `.hidden` edited since is read afresh by the next call. GIO keeps a
//! folder's list for some seconds across calls (the port's D20: no answer
//! here is older than its call).
//!
//! A trashed file is hidden by its original name alone ([`by_name`]): a
//! `.hidden` among the trashed files is no list of the folder they came
//! from.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read as _};
use std::ops::ControlFlow;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use atomos_journal::message::files::FILES_HIDDEN_LIST_PASSED_OVER;
use atomos_journal::{Journal, Priority};
use atomos_syscall::fs::{Mode, OFlags};

use crate::listing;
use crate::naming::LONGEST;

/// The most names taken from one folder's `.hidden` list, duplicates
/// counted: 1,024. It is an estimate, not a measure: no real `.hidden` was
/// found where this was written (codequality-r20-1 asks the bound as a
/// multiple of the largest found), and a lane that can read GLib's and
/// Nautilus's test data is to count theirs. A list a person writes names
/// the entries of one folder they would rather not see -- a home's few
/// folders they never open, a root's twenty system folders -- some tens of
/// names by that estimate. The bound passes that many times over and holds
/// at most 255 KiB of names' bytes for a folder. A list past it was
/// written by a program, or to fill Files' memory: a mebibyte of names of
/// three bytes made 262,144 names, 17.8 MB a folder held.
pub const MOST_NAMES: usize = 1024;

/// The longest `.hidden` list read, in bytes: [`MOST_NAMES`] names of
/// [`LONGEST`] bytes, each with its line feed -- the most bytes a list
/// within its bound of names needs. A list longer is passed over from the
/// line the bound cuts, that line too.
pub const LONGEST_FILE: usize = MOST_NAMES * (LONGEST + 1);

/// The most folders whose lists one call holds: the folders on the way
/// down to a hit of a search, and the folders of the hits around it, which
/// a ranking by depth brings together; at most 64 x [`MOST_NAMES`] x
/// [`LONGEST`] bytes of names -- just under 16 MiB, beside each name's own
/// string and its place in its set -- at once.
pub const FOLDERS_HELD: usize = 64;

/// The name of the file in a folder that names its hidden entries.
const FILE: &str = ".hidden";

/// Whether an entry named `name` is hidden by its name alone, as GIO's
/// `standard::is-hidden` and `standard::is-backup` say, which upstream takes
/// together: it starts with a dot, or ends with `~`.
#[must_use]
pub fn by_name(name: &OsStr) -> bool {
    let bytes = name.as_bytes();
    bytes.first() == Some(&b'.') || bytes.last() == Some(&b'~')
}

/// The names of one folder's `.hidden` list, at most [`MOST_NAMES`], and
/// whether it held more.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct List {
    /// The names taken.
    names: BTreeSet<OsString>,
    /// Whether what lay past [`MOST_NAMES`] names or [`LONGEST_FILE`] bytes
    /// was passed over.
    passed_over: bool,
}

impl List {
    /// Whether the list names `name`.
    #[must_use]
    pub fn holds(&self, name: &OsStr) -> bool {
        self.names.contains(name)
    }

    /// The names taken, in the order of their bytes.
    pub fn names(&self) -> impl Iterator<Item = &OsStr> {
        self.names.iter().map(OsString::as_os_str)
    }

    /// How many names were taken, duplicates once.
    #[must_use]
    pub fn len(&self) -> usize {
        self.names.len()
    }

    /// Whether no name was taken.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// Whether the list went on past [`MOST_NAMES`] names or
    /// [`LONGEST_FILE`] bytes, the rest passed over.
    #[must_use]
    pub fn passed_over(&self) -> bool {
        self.passed_over
    }
}

/// What a list read for one name says of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scan {
    /// The name is among the names the list gives.
    Named,
    /// The list ended, within its bounds, without it.
    Unnamed,
    /// The list went on past its bounds, the name not among the names
    /// before, and the rest passed over.
    PassedOver,
}

/// The names the `.hidden` list `reader` reads holds, as a call's lists
/// build a folder's set.
#[must_use]
pub fn list(reader: impl BufRead) -> List {
    let mut names = BTreeSet::new();
    let ended = each_name(reader, |name| {
        names.insert(OsStr::from_bytes(name).to_owned());
        ControlFlow::Continue(())
    });
    List {
        names,
        passed_over: ended == Ended::PassedOver,
    }
}

/// What the `.hidden` list `reader` reads says of `name`, read line by line
/// until it or a bound is met, no name kept, as a call's lists answer a
/// folder's first question: the same answer as [`list`]'s.
#[must_use]
pub fn scanned(reader: impl BufRead, name: &OsStr) -> Scan {
    let wanted = name.as_bytes();
    let ended = each_name(reader, |taken| {
        if taken == wanted {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    });
    match ended {
        Ended::Stopped => Scan::Named,
        Ended::Whole => Scan::Unnamed,
        Ended::PassedOver => Scan::PassedOver,
    }
}

/// How [`each_name`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    /// The list ended within its bounds, or stopped reading.
    Whole,
    /// The caller stopped it.
    Stopped,
    /// A name past [`MOST_NAMES`] came, or a byte past [`LONGEST_FILE`],
    /// and was passed over with the rest.
    PassedOver,
}

/// Each name `reader` holds handed to `taken`, in the order of its lines,
/// until `taken` stops, a name past [`MOST_NAMES`] or a byte past
/// [`LONGEST_FILE`] comes, or the list ends: a line that names no entry
/// passed over, and never more than [`LONGEST`] bytes of a line held. A
/// list that stops reading partway holds the names read before.
fn each_name(mut reader: impl BufRead, mut taken: impl FnMut(&[u8]) -> ControlFlow<()>) -> Ended {
    let mut line: Vec<u8> = Vec::with_capacity(LONGEST);
    let mut too_long = false;
    let mut count = 0_usize;
    let mut left = LONGEST_FILE;
    let mut name = |line: &[u8], too_long: bool| -> Option<Ended> {
        if too_long || line.is_empty() || line.contains(&b'/') {
            return None;
        }
        if count == MOST_NAMES {
            return Some(Ended::PassedOver);
        }
        count += 1;
        taken(line).is_break().then_some(Ended::Stopped)
    };
    loop {
        let (used, ends) = match reader.fill_buf() {
            Ok([]) => break,
            Ok(read) => {
                let part = read.split(|&byte| byte == b'\n').next().unwrap_or(read);
                let ends = part.len() < read.len();
                let used = part.len() + usize::from(ends);
                match left.checked_sub(used) {
                    Some(rest) => left = rest,
                    None => return Ended::PassedOver,
                }
                if line.len() + part.len() > LONGEST {
                    too_long = true;
                } else if !too_long {
                    line.extend_from_slice(part);
                }
                (used, ends)
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Ended::Whole,
        };
        reader.consume(used);
        if ends {
            if let Some(ended) = name(&line, too_long) {
                return ended;
            }
            line.clear();
            too_long = false;
        }
    }
    name(&line, too_long).unwrap_or(Ended::Whole)
}

/// The `.hidden` file of the folder `directory` is open on, to be read to
/// one byte past [`LONGEST_FILE`], which says the list goes on, where it is
/// a regular file opened without following a link to it and without
/// waiting: anybody who may write a folder -- `/tmp` -- may make its
/// `.hidden` a named pipe, which a plain `open(2)` waits on until a writer
/// comes, or a link to one (the port's D: GIO's `g_file_load_contents`
/// follows the link and waits). None where it is not there, is a link, a
/// pipe, a device, a socket or a folder.
fn opened(directory: &OwnedFd) -> Option<BufReader<io::Take<File>>> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY;
    let file = File::from(atomos_syscall::fs::openat(directory, FILE, flags, Mode::empty()).ok()?);
    let past = u64::try_from(LONGEST_FILE).map_or(u64::MAX, |bound| bound.saturating_add(1));
    file.metadata()
        .ok()?
        .is_file()
        .then(|| BufReader::new(file.take(past)))
}

/// `folder`'s list, opened through `directory`, or the folder opened by its
/// path; none where there is no list to read.
fn opened_in(folder: &Path, directory: Option<&OwnedFd>) -> Option<BufReader<io::Take<File>>> {
    match directory {
        Some(directory) => opened(directory),
        None => opened(&listing::looked_at(folder).ok()?),
    }
}

/// Where a folder lies, as the journal may name it: by its kind alone,
/// never its path, for the journal leaves the machine (decision 0122) and
/// holds no path below a person's home (REQ-SEC-250).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Place {
    /// The home folder.
    Home,
    /// A folder below the home folder.
    BelowHome,
    /// A folder outside the home folder.
    Outside,
}

impl Place {
    /// Where `folder` lies, the home folder at `home`.
    fn of(folder: &Path, home: &Path) -> Self {
        if folder == home {
            Self::Home
        } else if folder.starts_with(home) {
            Self::BelowHome
        } else {
            Self::Outside
        }
    }

    /// The words the journal says it by.
    const fn word(self) -> &'static str {
        match self {
            Self::Home => "the home folder",
            Self::BelowHome => "a folder below the home folder",
            Self::Outside => "a folder outside the home folder",
        }
    }
}

/// The places a list past its bound was said for: one flag for each,
/// raised by the first list said there and never lowered, so that a place
/// is said once for as long as they last. Only the saying is kept, never a
/// list or an answer: each call still reads its lists afresh.
///
/// One is the program's for its run: Files makes it as it starts and hands
/// it to every listing and search it asks ([`Saying`]), so that a folder
/// read again and again -- a watched one, reread at every change -- is said
/// once a run. It is a value its owner holds, never a global (CONTRIBUTING
/// §5d rule 54).
#[derive(Debug, Default)]
pub struct Said([AtomicBool; 3]);

impl Said {
    /// No place said yet.
    #[must_use]
    pub const fn new() -> Self {
        Self([const { AtomicBool::new(false) }; 3])
    }

    /// Whether `place` is said now for the first time; it counts as said
    /// from then on.
    fn first(&self, place: Place) -> bool {
        let flag = match place {
            Place::Home => &self.0[0],
            Place::BelowHome => &self.0[1],
            Place::Outside => &self.0[2],
        };
        // Ordering: Relaxed -- the flag guards no other memory; the swap
        // alone makes one caller the first.
        !flag.swap(true, Ordering::Relaxed)
    }
}

/// What a listing or a search says a list past its bound by: the person's
/// home folder, which tells where a folder lies, and the places the run has
/// said ([`Said`]).
#[derive(Debug, Clone, Copy)]
pub struct Saying<'a> {
    /// The home folder.
    home: &'a Path,
    /// The places the run has said.
    said: &'a Said,
}

impl<'a> Saying<'a> {
    /// The home folder at `home`, the places said in `said`.
    #[must_use]
    pub const fn new(home: &'a Path, said: &'a Said) -> Self {
        Self { home, said }
    }

    /// The home folder.
    #[must_use]
    pub const fn home(&self) -> &'a Path {
        self.home
    }
}

/// One folder a call asked of: its path, and its list where it was asked
/// more than once.
#[derive(Debug)]
struct Held {
    /// The folder.
    folder: PathBuf,
    /// Its list, read once it was asked a second time.
    list: Option<List>,
}

/// The `.hidden` lists one call asks -- a listing, a search, the entries of
/// Recent or Starred -- each folder's read once it is asked twice, at most
/// [`FOLDERS_HELD`] folders held, and a list past its bound said where its
/// place was not said before ([`Said`]). Dropped when the call ends, so
/// that nothing of a list is kept across calls.
pub(crate) struct Lists<'a> {
    /// The home folder, and the places said.
    saying: Saying<'a>,
    /// Where a list past its bound is said.
    journal: &'a mut dyn Journal,
    /// The folders asked, the one asked last at the end.
    held: Vec<Held>,
    /// The names the lists held now hold.
    names_held: usize,
    /// The most names the lists held at once.
    peak: usize,
    /// How many folders' lists were read into sets.
    sets: usize,
}

impl<'a> Lists<'a> {
    /// No list asked yet; a list past its bound said to `journal` where
    /// `saying`'s places have not its place yet.
    pub(crate) fn new(saying: Saying<'a>, journal: &'a mut dyn Journal) -> Self {
        Self {
            saying,
            journal,
            held: Vec::new(),
            names_held: 0,
            peak: 0,
            sets: 0,
        }
    }

    /// Whether the entry `name` of `folder` is hidden: by its name alone
    /// ([`by_name`]), or by the folder's `.hidden` list -- read through
    /// `directory` where the caller has the folder open, or the folder
    /// opened by its path where not. A list that cannot be opened hides
    /// nothing, as GIO ignores it then.
    pub(crate) fn hides(
        &mut self,
        folder: &Path,
        directory: Option<&OwnedFd>,
        name: &OsStr,
    ) -> bool {
        if by_name(name) {
            return true;
        }
        let Some(at) = self.held.iter().rposition(|held| held.folder == folder) else {
            if self.held.len() == FOLDERS_HELD {
                let given_up = self.held.remove(0);
                self.names_held -= given_up.list.as_ref().map_or(0, List::len);
            }
            let Some(reader) = opened_in(folder, directory) else {
                // No list: nothing to read again while it is held.
                self.held.push(Held {
                    folder: folder.to_path_buf(),
                    list: Some(List::default()),
                });
                return false;
            };
            let scan = scanned(reader, name);
            self.held.push(Held {
                folder: folder.to_path_buf(),
                list: None,
            });
            if scan == Scan::PassedOver {
                self.say_passed_over(folder);
            }
            return scan == Scan::Named;
        };
        let mut held = self.held.remove(at);
        let list = held
            .list
            .take()
            .unwrap_or_else(|| self.set_of(folder, directory));
        let hides = list.holds(name);
        held.list = Some(list);
        self.held.push(held);
        hides
    }

    /// `folder`'s list read into a set, counted among the names held, and
    /// said where it passed names over.
    fn set_of(&mut self, folder: &Path, directory: Option<&OwnedFd>) -> List {
        let read = opened_in(folder, directory).map_or_else(List::default, list);
        self.sets = self.sets.saturating_add(1);
        self.names_held += read.len();
        self.peak = self.peak.max(self.names_held);
        if read.passed_over() {
            self.say_passed_over(folder);
        }
        read
    }

    /// Says, where the place `folder` lies in was not said before, that its
    /// list held more names, or more bytes, than are taken.
    fn say_passed_over(&mut self, folder: &Path) {
        let place = Place::of(folder, self.saying.home);
        if !self.saying.said.first(place) {
            return;
        }
        self.journal.say(
            Priority::Warning,
            &FILES_HIDDEN_LIST_PASSED_OVER,
            format_args!(
                "the .hidden list of {} holds more than {MOST_NAMES} names or {} KiB: what lies \
                 past them is not read, and the entries it names are shown",
                place.word(),
                LONGEST_FILE / 1024
            ),
        );
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::ffi::OsStr;
    use std::fs;
    use std::path::Path;
    use std::sync::atomic::Ordering;

    use atomos_journal::Recording;
    use atomos_journal::message::files::FILES_HIDDEN_LIST_PASSED_OVER;

    use super::{FOLDERS_HELD, LONGEST_FILE, Lists, MOST_NAMES, Place, Said, Saying};

    impl Lists<'_> {
        /// The most names the lists held at once.
        pub(crate) fn peak(&self) -> usize {
            self.peak
        }

        /// How many folders' lists were read into sets.
        pub(crate) fn sets(&self) -> usize {
            self.sets
        }
    }

    impl Said {
        /// How many places are said.
        pub(crate) fn raised(&self) -> usize {
            self.0
                .iter()
                // Ordering: Relaxed -- read after the calls that raised them
                // ended on this thread; no other memory is read by them.
                .filter(|flag| flag.load(Ordering::Relaxed))
                .count()
        }
    }

    /// A `.hidden` list of a mebibyte, every one of the 262,144 names of
    /// three bytes of 64 letters a line: the most names a list of its length
    /// holds, each distinct (codequality-r20-1).
    pub(crate) fn filling() -> Vec<u8> {
        const LETTERS: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";
        let mut text = Vec::new();
        for first in LETTERS {
            for second in LETTERS {
                for third in LETTERS {
                    text.extend_from_slice(&[*first, *second, *third, b'\n']);
                }
            }
        }
        assert_eq!(text.len(), 1 << 20);
        text
    }

    /// Writes `text` as the `.hidden` list of the folder `folder`, made.
    fn hidden_laid(folder: &Path, text: &[u8]) {
        fs::create_dir_all(folder)
            .and_then(|()| fs::write(folder.join(".hidden"), text))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    /// Verifies: REQ-SEC-288. Technique: boundary. Oracle: specification.
    ///
    /// A folder asked for many names has its list read into one set of at
    /// most [`MOST_NAMES`] names however many names it holds, and a folder
    /// asked for one name has none built: the name is found by reading the
    /// list line by line (codequality-r20-1; a count, §5d rule 45). Inputs:
    /// boundary values -- one question, and a thousand of one folder of a
    /// list of a mebibyte of names. Judged by: the sets built and the most
    /// names held at once, counted by the lists.
    #[test]
    fn many_questions_of_a_folder_build_one_bounded_set_and_one_builds_none() {
        let scratch = tempfile::tempdir().expect("a scratch folder");
        let folder = scratch.path().join("received");
        hidden_laid(&folder, &filling());
        let said = Said::new();
        let mut journal = Recording::default();
        let mut once = Lists::new(Saying::new(scratch.path(), &said), &mut journal);
        assert!(once.hides(&folder, None, OsStr::new("AAA")));
        assert!(!once.hides(scratch.path(), None, OsStr::new("AAA")));
        assert_eq!((once.sets(), once.peak()), (0, 0), "a scan builds no set");
        let mut journal = Recording::default();
        let mut many = Lists::new(Saying::new(scratch.path(), &said), &mut journal);
        let hidden = (0..1000)
            .filter(|at| many.hides(&folder, None, OsStr::new(&format!("x{at}"))))
            .count();
        assert_eq!(hidden, 0, "the list's first names all begin with A");
        assert!(many.hides(&folder, None, OsStr::new("AAA")));
        assert!(
            !many.hides(&folder, None, OsStr::new("zzz")),
            "past the bound"
        );
        assert_eq!((many.sets(), many.peak()), (1, MOST_NAMES));
    }

    /// Verifies: REQ-SEC-288. Technique: boundary. Oracle: specification.
    ///
    /// A call holds the lists of at most [`FOLDERS_HELD`] folders, the one
    /// asked longest ago given up first and read again where it is asked
    /// again. Inputs: boundary values -- one folder more than the bound,
    /// each asked twice, then the first asked again. Judged by: the most
    /// names held at once, the sets built, and the first folder's answer.
    #[test]
    fn folders_past_the_bound_are_given_up_the_one_asked_longest_ago_first() {
        let scratch = tempfile::tempdir().expect("a scratch folder");
        let list = b"a\nb\nc\n";
        let folders: Vec<_> = (0..=FOLDERS_HELD)
            .map(|at| scratch.path().join(format!("f{at}")))
            .collect();
        for folder in &folders {
            hidden_laid(folder, list);
        }
        let said = Said::new();
        let mut journal = Recording::default();
        let mut lists = Lists::new(Saying::new(scratch.path(), &said), &mut journal);
        for folder in &folders {
            assert!(lists.hides(folder, None, OsStr::new("a")));
            assert!(lists.hides(folder, None, OsStr::new("b")));
        }
        assert_eq!(lists.peak(), FOLDERS_HELD * 3);
        assert_eq!(lists.sets(), FOLDERS_HELD + 1);
        // The first is asked again: scanned, then read into a set anew.
        assert!(lists.hides(&folders[0], None, OsStr::new("c")));
        assert!(!lists.hides(&folders[0], None, OsStr::new("d")));
        assert_eq!(lists.sets(), FOLDERS_HELD + 2);
        assert_eq!(lists.peak(), FOLDERS_HELD * 3);
    }

    /// Verifies: REQ-SEC-288. Technique: partition. Oracle: specification.
    ///
    /// A list past its bound is said once for each place its folder lies
    /// in by one set of flags, by the place's kind alone -- the home folder,
    /// one below it, one outside it -- never its path (decision 0122),
    /// whether a scan or a set met the bound, and by both bounds, of names
    /// and of bytes. Inputs: equivalence partitioning of places, two folders
    /// below the home. Judged by: the entries said, their words and the
    /// absence of the folders' names from them.
    #[test]
    fn one_set_of_flags_says_a_list_past_its_bound_once_for_each_place() {
        let scratch = tempfile::tempdir().expect("a scratch folder");
        let home = scratch.path().join("home");
        let below = [home.join("Received"), home.join("Other")];
        let outside = scratch.path().join("Elsewhere");
        let past = b"a\n".repeat(MOST_NAMES + 1);
        for folder in [&home, &below[0], &below[1], &outside] {
            hidden_laid(folder, &past);
        }
        let mut journal = Recording::default();
        let said = Said::new();
        {
            let mut lists = Lists::new(Saying::new(&home, &said), &mut journal);
            for folder in [&home, &below[0], &below[1], &outside] {
                assert!(!lists.hides(folder, None, OsStr::new("b")), "scanned");
                assert!(!lists.hides(folder, None, OsStr::new("b")), "a set");
            }
        }
        let entries = journal.of(&FILES_HIDDEN_LIST_PASSED_OVER);
        let places: Vec<bool> = [Place::Home, Place::BelowHome, Place::Outside]
            .iter()
            .zip(&entries)
            .map(|(place, entry)| entry.text.contains(place.word()))
            .collect();
        assert_eq!((entries.len(), places), (3, vec![true; 3]));
        for entry in entries {
            assert!(
                entry.text.contains("more than 1024 names or 256 KiB"),
                "{}",
                entry.text
            );
            assert!(
                !["home", "Received", "Elsewhere", "tmp"]
                    .iter()
                    .any(|name| entry.text.contains(&format!("/{name}"))),
                "{}",
                entry.text
            );
        }
        assert_eq!(Place::of(&home, &home), Place::Home);
    }

    /// Verifies: REQ-SEC-288. Technique: state-transition. Oracle: specification.
    ///
    /// A place said in one call is not said by the next that says by the
    /// same flags, nor by a folder read again at every change of it: the
    /// saying outlives the call, though no list does -- the second call
    /// reads the list afresh (interdiff review, decision 1 (a), ruled in
    /// place of the codequality-r20-1 review's decision 3 (b): the flags a
    /// value the program holds for its run, never a static). Inputs: state
    /// transitions -- a call that says, then calls of the same place and of
    /// another. Judged by: the entries each call said, and the answers.
    #[test]
    fn a_place_said_in_one_call_is_not_said_by_the_next() {
        let scratch = tempfile::tempdir().expect("a scratch folder");
        let home = scratch.path().join("home");
        let watched = home.join("Downloads");
        let past = b"a\n".repeat(MOST_NAMES + 1);
        hidden_laid(&watched, &past);
        let said = Said::new();
        let mut counts = Vec::new();
        for rereading in 0..3 {
            let mut journal = Recording::default();
            let mut lists = Lists::new(Saying::new(&home, &said), &mut journal);
            assert!(lists.hides(&watched, None, OsStr::new("a")), "{rereading}");
            assert!(!lists.hides(&watched, None, OsStr::new("b")), "{rereading}");
            drop(lists);
            counts.push(journal.of(&FILES_HIDDEN_LIST_PASSED_OVER).len());
        }
        assert_eq!(counts, [1, 0, 0]);
        // Another place is still said, once.
        let outside = scratch.path().join("Elsewhere");
        hidden_laid(&outside, &past);
        let mut journal = Recording::default();
        let mut lists = Lists::new(Saying::new(&home, &said), &mut journal);
        assert!(!lists.hides(&outside, None, OsStr::new("b")));
        drop(lists);
        assert_eq!(journal.of(&FILES_HIDDEN_LIST_PASSED_OVER).len(), 1);
    }

    /// Verifies: REQ-SEC-288. Technique: boundary. Oracle: specification.
    ///
    /// A list within its bound of names but past its bound of bytes hides
    /// the names before the byte bound, shows the rest, and is said by both
    /// bounds, never as more names than it holds (codequality-r20-1
    /// review, finding 1). Inputs: boundary values -- 300 names, then blank
    /// lines past [`LONGEST_FILE`], then a name. Judged by: the answers, and
    /// the entry's words.
    #[test]
    fn a_list_past_its_bound_of_bytes_alone_is_said_by_both_bounds() {
        let scratch = tempfile::tempdir().expect("a scratch folder");
        let folder = scratch.path().join("received");
        let mut text: Vec<u8> = (0..300)
            .flat_map(|at| format!("n{at}\n").into_bytes())
            .collect();
        text.resize(LONGEST_FILE + 1, b'\n');
        text.extend_from_slice(b"last\n");
        hidden_laid(&folder, &text);
        let mut journal = Recording::default();
        let said = Said::new();
        let mut lists = Lists::new(Saying::new(scratch.path(), &said), &mut journal);
        assert!(lists.hides(&folder, None, OsStr::new("n0")));
        assert!(lists.hides(&folder, None, OsStr::new("n299")));
        assert!(!lists.hides(&folder, None, OsStr::new("last")));
        drop(lists);
        let entries = journal.of(&FILES_HIDDEN_LIST_PASSED_OVER);
        assert_eq!(entries.len(), 1);
        let words = &entries[0].text;
        assert!(words.contains("more than 1024 names or 256 KiB"), "{words}");
        assert!(!words.contains("names more than"), "{words}");
    }

    /// Verifies: REQ-SEC-288. Technique: fault-injection. Oracle: specification.
    ///
    /// A folder that cannot be opened, or has no list, hides nothing but
    /// the names hidden by themselves. Inputs: fault injection -- a folder
    /// not there, a folder without a list, a list that is a folder. Judged
    /// by: GIO's answer, the list ignored.
    #[test]
    fn a_folder_whose_list_cannot_be_read_hides_nothing_but_its_dotted_names() {
        let scratch = tempfile::tempdir().expect("a scratch folder");
        let listless = scratch.path().join("listless");
        fs::create_dir_all(listless.join(".hidden")).expect("a folder named so");
        let said = Said::new();
        let mut journal = Recording::default();
        let mut lists = Lists::new(Saying::new(scratch.path(), &said), &mut journal);
        for folder in [
            scratch.path().join("gone").as_path(),
            scratch.path(),
            &listless,
        ] {
            for _ in 0..2 {
                assert!(lists.hides(folder, None, OsStr::new(".hidden")));
                assert!(!lists.hides(folder, None, OsStr::new("listless")));
            }
        }
        assert_eq!(lists.peak(), 0);
    }
}
