// SPDX-License-Identifier: Apache-2.0

//! `overview-shaders`: a second start of the overview compiles none of the
//! shaders its first compiled (roadmap M22.802, measurement 0588).
//!
//! Mesa compiles the shaders GTK draws the overview's first picture with at
//! each of its starts, unseen, before the first press of Super (roadmap
//! M22.738); without a place to keep them it compiles them all again at every
//! start, 1.47 times the processor time of a start that finds them kept
//! (measurement 0588). The overview's unit gives Mesa a place of its own to
//! keep them in, a runtime directory of the person's own
//! ([`atomos_programs::overview_shaders`]), which no other process of the
//! person's reaches by a path, bounded in size; the claim reads it where it
//! lies, below `/run/private` ([`atomos_programs::overview_shaders_private`]),
//! for the person at the screen. What Mesa keeps there it writes as it
//! compiles, an entry of its index for each shader ([`Kept::entries`]): a
//! start that compiled nothing adds no entry, and one that compiled a shader
//! adds the shader's. Its bytes alone tell nothing:
//! Mesa writes its database's headers into every file of it as it opens the
//! place, whether it keeps a shader there or not (measurement 0588).
//!
//! The claim empties the place -- what is below it, never through a link
//! ([`emptied`]) --, starts the overview anew through the system's service
//! manager, and reads what the place holds once the start was watched for
//! [`WATCHED`], the overview still running, never where it is a link; it
//! lays a mark of its own in the place ([`MARK`]), starts the overview anew
//! a second time and reads it again, the mark still there ([`judged`]):
//!
//! - **the breaker**, the first start: it found the place empty, so it
//!   compiles every shader and keeps it. Where it kept no entry, the oracle
//!   could not see a compile at all, and the claim fails at once, no second
//!   start asked: Mesa was given no place -- the place is not there --, a
//!   place it cannot write, or one it opened and keeps nothing in;
//! - **the claim**, the second start: it adds no entry to what the first
//!   kept, and fails where it added any;
//! - where the place holds fewer entries or bytes after the second start
//!   than after the first, or the mark is gone -- something emptied the
//!   place between the starts, and a second start that compiled every
//!   shader again could add exactly what the first kept --, where an index
//!   is not of whole entries -- read while Mesa wrote it --, or where the
//!   overview did not run through a window -- a start that ended compiled
//!   nothing more --, the claim is invalid;
//! - and on a machine whose compositor draws by the processor GTK draws
//!   with Cairo and compiles nothing, so the claim is unmet there,
//!   answered on a machine with a GPU.
//!
//! It acts in the person's session -- the overview is gone for the moment
//! of each start -- so it runs only after the seat was quiet
//! ([`crate::guard`]).

use std::os::fd::{AsRawFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_syscall::fs::{Mode, OFlags};
use atomos_syscall_process::Errno;

use crate::claims::renderer;
use crate::command::Settings;
use crate::journal_reader::{BATCH, BATCHES};
use crate::machine::Machine;
use crate::manager::{self, Manager};
use crate::pace::{Pace, Wall};
use crate::record::{Measure, Record, Unit, Verdict};
use crate::session;

/// The claim's word.
pub const CLAIM: &str = "overview-shaders";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 3] = ["M22.802", "0588", "0263"];

/// How long a start of the overview is watched before what Mesa kept is
/// read: its start and its first picture drawn unseen -- every shader of
/// it compiled and kept -- end within a second on the desktop's QEMU
/// machine drawn with virgl, the processor time of a start 0.2 to 0.6 s
/// (measurement 0588), and the window is ten times that. A window, not a
/// wait for an event: a start that compiles nothing says nothing, and the
/// claim is that it compiles nothing.
pub const WATCHED: Duration = Duration::from_secs(10);

/// The file, empty, the claim lays in the place between the two starts:
/// Mesa removes nothing of a place but its own cache's files, so a place
/// without it after the second start was emptied between the starts.
pub const MARK: &str = "overview-shaders-claim";

/// What a claim asks of the system's service manager: the seam its tests
/// replace.
pub trait Starts {
    /// `unit` started anew, its job done.
    ///
    /// # Errors
    ///
    /// [`manager::Error`] where it was not.
    fn restart(&mut self, unit: &str) -> Result<(), manager::Error>;

    /// Whether `unit` runs.
    ///
    /// # Errors
    ///
    /// [`manager::Error`] where the manager was not asked.
    fn running(&mut self, unit: &str) -> Result<bool, manager::Error>;
}

impl Starts for Manager {
    fn restart(&mut self, unit: &str) -> Result<(), manager::Error> {
        Manager::restart(self, unit)
    }

    fn running(&mut self, unit: &str) -> Result<bool, manager::Error> {
        manager::Units::running(self, unit)
    }
}

atomos_error::error! {
    /// Why the claim was not asked to its end; the place is the one of the
    /// person at the screen ([`atomos_programs::overview_shaders_kept`]).
    #[derive(Debug)]
    pub enum Error {
        /// The place could not be emptied before the first start.
        #[error("the overview's place for its shaders could not be emptied")]
        Unemptied(#[source] std::io::Error),
        /// The place could not be read after a start.
        #[error("the overview's place for its shaders could not be read")]
        Unread(#[source] std::io::Error),
        /// The claim's mark could not be laid in the place.
        #[error("the overview's place for its shaders could not be marked")]
        Unmarked(#[source] std::io::Error),
        /// The claim's mark was gone after the second start: the place was
        /// emptied between the starts, and the second may have compiled every
        /// shader again.
        #[error(
            "the overview's place for its shaders lost the claim's mark between the two starts: it \
         was emptied, and the second start may have compiled every shader again"
        )]
        Emptied(#[source] std::io::Error),
        /// The place was a link, not the directory systemd makes: the harness,
        /// as root, reads and writes through no link, whoever laid it.
        #[error(
            "the overview's place for its shaders is a link, not the directory systemd makes: the \
         harness follows none"
        )]
        Linked,
        /// The overview did not run to the end of the window its start was
        /// watched for: a start that ended compiled nothing more.
        #[error(
            "{unit} did not run through the {seconds} s it was watched: a start that ended compiled \
         nothing more"
        )]
        Ended {
            /// The overview's unit.
            unit: String,
            /// The window, in seconds.
            seconds: u64,
        },
        /// The service manager did not start the overview anew, or did not
        /// say whether it runs.
        #[error(transparent)]
        Manager(#[from] manager::Error),
    }
}

/// The name of each index of Mesa's shader cache: its multipart database
/// keeps one in each of its parts' directories,
/// `mesa_shader_cache_db/part<n>/` (Mesa's `src/util/mesa_cache_db.c`,
/// `mesa_cache_db_open`).
pub const INDEX: &str = "mesa_cache.idx";

/// The bytes of an index's header: its magic, 8, its version, a 32-bit
/// number, and its database's identity, a 64-bit one, packed (Mesa's
/// `struct mesa_db_file_header`).
pub const INDEX_HEADER: u64 = 20;

/// The bytes of an index's entry, one for each shader kept: its hash, a
/// 64-bit number, its size, a 32-bit one, its last access and its place in
/// the database, 64-bit each, packed (Mesa's
/// `struct mesa_index_db_file_entry`). Every index of 50 read in
/// measurement 0588 was a header and whole entries.
pub const INDEX_ENTRY: u64 = 28;

/// What the place holds: its files and their bytes, and the entries of
/// Mesa's indexes among them, every directory below it read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Kept {
    /// The files.
    pub files: u64,
    /// Their bytes.
    pub bytes: u64,
    /// The entries of the indexes ([`INDEX`]): the shaders kept.
    pub entries: u64,
    /// The indexes that are no header and whole entries: read while Mesa
    /// wrote them.
    pub torn: u64,
}

impl Kept {
    /// `self` and `other` together.
    fn and(self, other: Self) -> Self {
        Self {
            files: self.files + other.files,
            bytes: self.bytes + other.bytes,
            entries: self.entries + other.entries,
            torn: self.torn + other.torn,
        }
    }

    /// A file of `name` and `bytes`: an index's entries counted where it is
    /// one.
    fn file(name: &std::ffi::OsStr, bytes: u64) -> Self {
        let (entries, torn) = if name == INDEX {
            match bytes.checked_sub(INDEX_HEADER) {
                Some(body) if body % INDEX_ENTRY == 0 => (body / INDEX_ENTRY, 0),
                _ => (0, 1),
            }
        } else {
            (0, 0)
        };
        Self {
            files: 1,
            bytes,
            entries,
            torn,
        }
    }
}

/// What the place under `place` -- a path of the harness's own, the
/// machine's place under its root -- holds; nothing where it is not there.
///
/// # Errors
///
/// [`std::io::Error`] where it or a directory below it is there and could
/// not be read.
pub fn kept(place: &Path) -> Result<Kept, std::io::Error> {
    let mut held = Kept::default();
    let entries = match std::fs::read_dir(place) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(held),
        Err(error) => return Err(error),
    };
    for entry in entries {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            held = held.and(kept(&entry.path())?);
        } else if kind.is_file() {
            held = held.and(Kept::file(&entry.file_name(), entry.metadata()?.len()));
        }
    }
    Ok(held)
}

/// The place under `place` emptied: everything below it removed, the
/// place itself kept, as systemd made it for the overview's unit; a place
/// that is not there is empty as it is -- an image whose overview is given
/// none, which the claim's breaker then finds. Opened as the directory it
/// is, never through a link at its name (`held`), and emptied through
/// that directory alone: the place is the person's to write (through the
/// overview), and the harness runs as root, so a link below it is removed,
/// not what it leads to.
///
/// # Errors
///
/// [`Error::Linked`] where a link is at its name; [`Error::Unemptied`]
/// where it cannot be opened as a directory, or something below it could
/// not be removed.
pub fn emptied(place: &Path) -> Result<(), Error> {
    let opened = held(place).map_err(|why| match why {
        Error::Unread(source) => Error::Unemptied(source),
        other => other,
    })?;
    let Some(opened) = opened else {
        return Ok(());
    };
    let removed = || -> Result<(), std::io::Error> {
        for entry in std::fs::read_dir(opened.path())? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                std::fs::remove_dir_all(entry.path())?;
            } else {
                std::fs::remove_file(entry.path())?;
            }
        }
        Ok(())
    };
    removed().map_err(Error::Unemptied)
}

/// The place under `place` as it stands: opened as the directory it is,
/// never through a link at its name ([`Error::Linked`]), and read, marked
/// and emptied through that directory alone ([`Held::path`]); `None` where
/// it is not there. The place is systemd's below root's `/run/private`,
/// but what is in it is the overview's to write, as a program of the
/// person's may write it through the overview's root (measurement 0588),
/// while the harness runs as root. What lies below the
/// place the reading lists without following a link at the entry's name;
/// a directory swapped for a link between the listing and its reading is
/// counted where the link leads, and nothing there is written.
fn held(place: &Path) -> Result<Option<Held>, Error> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW;
    match atomos_syscall::fs::open(place, flags, Mode::empty()) {
        Ok(directory) => Ok(Some(Held(directory))),
        Err(errno) if errno == Errno::NOENT => Ok(None),
        // Refused: a link at its name, or no directory. Which it was is
        // asked only to say so; nothing is opened by the asking.
        Err(errno) => match std::fs::symlink_metadata(place) {
            Ok(found) if found.file_type().is_symlink() => Err(Error::Linked),
            _ => Err(Error::Unread(errno.into())),
        },
    }
}

/// The place opened by [`held`].
struct Held(OwnedFd);

impl Held {
    /// The directory opened, by its descriptor: the same directory
    /// whatever is laid at the place's name since.
    fn path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.0.as_raw_fd()))
    }
}

/// What `held` holds; nothing where the place was not there.
fn kept_in(held: Option<&Held>) -> Result<Kept, Error> {
    held.map_or(Ok(Kept::default()), |held| {
        kept(&held.path()).map_err(Error::Unread)
    })
}

/// The claim judged from what the place held after the first start, which
/// found it empty, and after the second: as a breaker where the first kept
/// no entry, whatever the second.
#[must_use]
pub fn judged(first: Kept, second: Kept) -> Record {
    let number = |count: u64| i64::try_from(count).unwrap_or(i64::MAX);
    let added = number(second.entries) - number(first.entries);
    let measures = vec![
        Measure::new("second-start-added", added, Unit::Count),
        Measure::new("first-start-entries", number(first.entries), Unit::Count),
        Measure::new("first-start-kept", number(first.bytes), Unit::Bytes),
    ];
    let said = format!(
        "after the first start the place held {} entries, {} bytes in {} files, after the second \
         {} entries, {} bytes in {} files",
        first.entries, first.bytes, first.files, second.entries, second.bytes, second.files
    );
    let (verdict, why) = if first.torn + second.torn > 0 {
        (
            Verdict::Invalid,
            format!(
                "{} of Mesa's indexes were no header and whole entries: read while Mesa wrote \
                 them",
                first.torn + second.torn
            ),
        )
    } else if first.entries == 0 {
        (
            Verdict::Failed,
            "the first start, which found the place empty, kept no entry in it: Mesa was given no \
             place, one it cannot write, or one it keeps nothing in, and no compile could be seen"
                .to_owned(),
        )
    } else if added > 0 {
        (
            Verdict::Failed,
            format!("the second start added {added} entries: it compiled what the first had kept"),
        )
    } else if added < 0 || second.bytes < first.bytes {
        (
            Verdict::Invalid,
            "the place held less after the second start than after the first: something removed \
             what the first kept"
                .to_owned(),
        )
    } else {
        (
            Verdict::Held,
            "the second start compiled none of the shaders the first kept".to_owned(),
        )
    };
    record(verdict, measures, vec![said, why])
}

/// The claim asked of `machine`.
#[must_use]
pub fn run(machine: &Machine, _settings: &Settings) -> Record {
    let compositors = session::compositors(machine);
    match renderer::read(machine, &compositors, (BATCH, BATCHES)) {
        Ok(read) => asked(
            machine,
            renderer::in_software(&read),
            at_the_screen(machine).as_deref(),
            &mut Wall,
        ),
        Err(why) => unasked(Verdict::Invalid, atomos_error::said(&why)),
    }
}

/// The name of the person at `machine`'s screen, the user whose slice the
/// session's compositor runs in ([`crate::apps::person`]), by the
/// machine's password file; none where no compositor runs in a person's
/// slice or the file names nobody of the id.
fn at_the_screen(machine: &Machine) -> Option<String> {
    let uid = crate::apps::person(machine)?;
    let passwords = machine.text("/etc/passwd").ok()?;
    atomos_accounts::passwd::entries(&passwords)
        .find(|entry| entry.uid == uid)
        .map(|entry| entry.name.to_owned())
}

/// The claim asked of `machine`, whose session draws by the processor
/// where `software` says so, of `person` at its screen, each start
/// watched by `clock`.
fn asked(machine: &Machine, software: bool, person: Option<&str>, clock: &mut impl Pace) -> Record {
    if software {
        return unasked(
            Verdict::Unmet,
            "the session draws by the processor, where GTK draws with Cairo and compiles no \
             shader: answered on a machine with a GPU"
                .to_owned(),
        );
    }
    let Some(person) = person else {
        return unasked(
            Verdict::Invalid,
            "no person's session is at the screen, and the overview's place for its shaders is \
             the person's"
                .to_owned(),
        );
    };
    match Manager::system(machine) {
        Ok(mut manager) => observed(machine, person, &mut manager, clock),
        Err(why) => unasked(Verdict::Invalid, atomos_error::said(&why)),
    }
}

/// The two starts of the overview of `person`'s session through `starts`,
/// each watched by `clock`, and what its place held after each, judged.
pub fn observed(
    machine: &Machine,
    person: &str,
    starts: &mut impl Starts,
    clock: &mut impl Pace,
) -> Record {
    match both(
        &machine.path(&atomos_programs::overview_shaders_private(person)),
        starts,
        clock,
    ) {
        Ok((first, second)) => judged(first, second),
        Err(why) => unasked(Verdict::Invalid, atomos_error::said(&why)),
    }
}

/// What the place under `place` held after each of the two starts, the
/// place emptied before the first and marked between them; what it held
/// after the first twice where the first kept no entry or an index torn,
/// which [`judged`] decides alone, no second start asked -- the place may
/// not even be there to mark; why not, where a start or a read did not end
/// so.
fn both(
    place: &Path,
    starts: &mut impl Starts,
    clock: &mut impl Pace,
) -> Result<(Kept, Kept), Error> {
    emptied(place)?;
    started(starts, clock)?;
    let after_first = held(place)?;
    let first = kept_in(after_first.as_ref())?;
    let Some(after_first) = after_first.filter(|_| first.entries > 0 && first.torn == 0) else {
        return Ok((first, first));
    };
    // Made new, never through what is there: the place is the person's to
    // write (through the overview), and the harness runs as root, so a
    // link laid at the mark's name would have root write where it leads.
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(after_first.path().join(MARK))
        .map_err(Error::Unmarked)?;
    drop(after_first);
    started(starts, clock)?;
    let after_second = held(place)?;
    let Some(after_second) = after_second else {
        return Err(Error::Emptied(std::io::Error::from(Errno::NOENT)));
    };
    std::fs::remove_file(after_second.path().join(MARK)).map_err(Error::Emptied)?;
    Ok((first, kept_in(Some(&after_second))?))
}

/// The overview started anew through `starts`, its start watched by
/// `clock`, and still running at the window's end; why not, where it was
/// not started or did not run through it.
fn started(starts: &mut impl Starts, clock: &mut impl Pace) -> Result<(), Error> {
    let unit = atomos_peer::unit::session_part(atomos_programs::SHELL.name, "overview");
    starts.restart(&unit)?;
    clock.pause(WATCHED);
    if starts.running(&unit)? {
        Ok(())
    } else {
        Err(Error::Ended {
            unit,
            seconds: WATCHED.as_secs(),
        })
    }
}

/// The claim's record where it was not asked to its end.
fn unasked(verdict: Verdict, why: String) -> Record {
    record(verdict, Vec::new(), vec![why])
}

/// The claim's record.
fn record(verdict: Verdict, measures: Vec<Measure>, evidence: Vec<String>) -> Record {
    Record {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.map(str::to_owned).to_vec(),
        verdict,
        measures,
        evidence,
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use super::{
        CLAIM, Error, INDEX, INDEX_ENTRY, INDEX_HEADER, Kept, MARK, Starts, WATCHED, asked,
        emptied, judged, kept, observed, run,
    };
    use crate::command::Settings;
    use crate::journal_reader::{BOOT_ID, JOURNALS, MACHINE_ID};
    use crate::machine::Machine;
    use crate::manager::tests::{Played as Answering, played_at};
    use crate::manager::{self, SYSTEM};
    use crate::pace::Pace;
    use crate::record::{Measure, Unit, Verdict};

    /// The person whose session the played overview runs in.
    const PERSON: &str = "ada";

    /// A clock that never moves and counts the waits asked of it.
    #[derive(Default)]
    struct Counted(Vec<Duration>);

    impl Pace for Counted {
        fn now(&mut self) -> i64 {
            0
        }

        fn pause(&mut self, duration: Duration) {
            self.0.push(duration);
        }
    }

    /// What a start of the overview does to its place, as the played
    /// manager starts it, by the start's number from 0.
    type Act = fn(&Path, usize);

    /// A manager whose starts act on the place.
    struct Played {
        /// The place, under the test's root.
        place: PathBuf,
        /// What each start does.
        act: Act,
        /// The starts asked, by unit.
        asked: Vec<String>,
        /// The first start refused, by its number; none refused where
        /// none is.
        refused: Option<usize>,
        /// Whether the overview runs at a window's end; the manager not
        /// asked where it is none.
        runs: Option<bool>,
    }

    impl Played {
        fn new(place: &Path, act: Act) -> Self {
            Self {
                place: place.to_owned(),
                act,
                asked: Vec::new(),
                refused: None,
                runs: Some(true),
            }
        }
    }

    impl Starts for Played {
        fn restart(&mut self, unit: &str) -> Result<(), manager::Error> {
            if self.refused == Some(self.asked.len()) {
                return Err(manager::Error::Job {
                    unit: unit.to_owned(),
                    result: "failed".to_owned(),
                });
            }
            (self.act)(&self.place, self.asked.len());
            self.asked.push(unit.to_owned());
            Ok(())
        }

        fn running(&mut self, _unit: &str) -> Result<bool, manager::Error> {
            self.runs.ok_or(manager::Error::Shape {
                method: "Get",
                what: "variant",
            })
        }
    }

    /// Where Mesa keeps the third part of its database below `place`.
    fn part(place: &Path) -> PathBuf {
        place.join("mesa_shader_cache_db/part3")
    }

    /// The place opened as Mesa opens it: its database's and its index's
    /// headers written where they are not there yet, nothing kept.
    fn opened(place: &Path) {
        let part = part(place);
        std::fs::create_dir_all(&part).expect("made");
        for file in ["mesa_cache.db", INDEX] {
            if !part.join(file).exists() {
                std::fs::write(part.join(file), [9; 20]).expect("written");
            }
        }
    }

    /// `shaders` compiled and kept: the place opened, and each shader's
    /// bytes added to the database and its entry to the index.
    fn compiled(place: &Path, shaders: usize) {
        opened(place);
        let part = part(place);
        for (file, each) in [("mesa_cache.db", 300), (INDEX, 28)] {
            let mut held = std::fs::read(part.join(file)).expect("read");
            held.extend(std::iter::repeat_n(7, shaders * each));
            std::fs::write(part.join(file), held).expect("written");
        }
    }

    /// The first start compiles, the second finds it all and only opens
    /// the place: as Mesa does with a place (measurement 0588: 4 entries
    /// after a first start on virgl, none added by the starts after it).
    fn compiled_once(place: &Path, start: usize) {
        if start == 0 {
            compiled(place, 4);
        } else {
            opened(place);
        }
    }

    /// The second start compiles a shader more.
    fn compiled_again(place: &Path, start: usize) {
        compiled(place, if start == 0 { 4 } else { 1 });
    }

    /// Each start opens the place and keeps nothing in it: its database's
    /// headers alone, many bytes and no entry.
    fn headers_only(place: &Path, _start: usize) {
        opened(place);
    }

    /// No start touches the place.
    fn untouched(_place: &Path, _start: usize) {}

    /// The first start compiles; the place is emptied before the second,
    /// which compiles the same again.
    fn emptied_between(place: &Path, start: usize) {
        if start == 1 {
            emptied(place).expect("emptied");
        }
        compiled(place, 4);
    }

    /// The first start -- the claim asks no second, its mark not laid --
    /// compiles and leaves a link where the claim lays its mark, to a file
    /// beside the place: what a program of the person's could lay there for
    /// root to write through.
    fn marked_already(place: &Path, _start: usize) {
        compiled(place, 4);
        let beside = place.with_file_name("beside");
        std::fs::write(&beside, b"kept").expect("written");
        std::os::unix::fs::symlink(&beside, place.join(MARK)).expect("linked");
    }

    /// The first start -- the claim asks no second, the place not read --
    /// leaves a file where the place is, no directory to read.
    fn unreadable(place: &Path, _start: usize) {
        std::fs::remove_dir(place).expect("removed");
        std::fs::write(place, b"no directory").expect("written");
    }

    /// The first start leaves a link at the place's name, to a directory
    /// beside it holding what a start keeps: what a program of the
    /// person's could lay there for root to read and write through.
    fn linked(place: &Path, _start: usize) {
        let beside = place.with_file_name("linked-to");
        compiled(&beside, 4);
        std::fs::remove_dir_all(place).expect("removed");
        std::os::unix::fs::symlink(&beside, place).expect("linked");
    }

    /// A machine whose overview's place holds what an earlier boot's
    /// starts kept, under `root`: an index of two entries among other
    /// files; whatever an earlier case left at the place taken away first.
    fn laid_out(root: &Path) -> (Machine, PathBuf) {
        let machine = Machine::under(root);
        let place = machine.path(&atomos_programs::overview_shaders_private(PERSON));
        match std::fs::symlink_metadata(&place) {
            Ok(found) if found.is_dir() => std::fs::remove_dir_all(&place).expect("removed"),
            Ok(_) => std::fs::remove_file(&place).expect("removed"),
            Err(_) => {}
        }
        let part0 = place.join("mesa_shader_cache_db/part0");
        std::fs::create_dir_all(&part0).expect("made");
        std::fs::write(part0.join("mesa_cache.db"), [1; 40]).expect("written");
        std::fs::write(part0.join(INDEX), [1; 76]).expect("written");
        std::fs::write(place.join("mesa_shader_cache_db/marker"), [1; 4]).expect("written");
        std::fs::write(place.join("index"), [1; 2]).expect("written");
        (machine, place)
    }

    /// Verifies: what the place holds is counted in every directory below
    /// it, the entries of Mesa's indexes among it -- an index of a header
    /// alone none, one cut inside its header or an entry torn --, a place
    /// not there holds nothing and is empty as it is, one that is no
    /// directory is not read, and emptying keeps the place and removes
    /// what is below it -- a link, not what the link leads to -- and
    /// refuses a link at the place's name. Technique: example
    /// (two levels, a missing place, a file, a link) and boundary (an
    /// index's lengths about its header and an entry). Oracle: the files laid out, and Mesa's packed
    /// structures (`mesa_db_file_header`, `mesa_index_db_file_entry`).
    #[test]
    fn what_the_place_keeps_is_counted_below_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let (_machine, place) = laid_out(directory.path());
        assert_eq!(
            kept(&place).expect("read"),
            Kept {
                files: 4,
                bytes: 122,
                entries: 2,
                torn: 0,
            }
        );
        assert_eq!(
            kept(&place.join("not-there")).expect("read"),
            Kept::default()
        );
        assert!(kept(&place.join("index")).is_err());
        emptied(&place).expect("emptied");
        assert!(place.is_dir(), "the place itself is kept");
        assert_eq!(kept(&place).expect("read"), Kept::default());
        emptied(&place.join("not-there")).expect("empty as it is");
        // A link below the place is removed, and nothing where it leads;
        // one at the place's name is refused.
        let beside = place.with_file_name("beside");
        std::fs::create_dir_all(&beside).expect("made");
        std::fs::write(beside.join("kept"), b"x").expect("written");
        std::os::unix::fs::symlink(&beside, place.join("link")).expect("linked");
        emptied(&place).expect("emptied");
        assert!(std::fs::symlink_metadata(place.join("link")).is_err());
        std::fs::remove_dir(&place).expect("removed");
        std::os::unix::fs::symlink(&beside, &place).expect("linked");
        assert!(matches!(emptied(&place), Err(Error::Linked)));
        assert_eq!(std::fs::read(beside.join("kept")).expect("read"), b"x");
        // A place below a file cannot be emptied.
        assert!(matches!(
            emptied(&beside.join("kept").join("place")),
            Err(Error::Unemptied(_))
        ));
        for (length, entries, torn) in [
            (0, 0, 1),
            (INDEX_HEADER - 1, 0, 1),
            (INDEX_HEADER, 0, 0),
            (INDEX_HEADER + 1, 0, 1),
            (INDEX_HEADER + INDEX_ENTRY - 1, 0, 1),
            (INDEX_HEADER + INDEX_ENTRY, 1, 0),
            (INDEX_HEADER + 4 * INDEX_ENTRY, 4, 0),
            (INDEX_HEADER + 4 * INDEX_ENTRY + 3, 0, 1),
        ] {
            let index = Kept::file(std::ffi::OsStr::new(INDEX), length);
            assert_eq!((index.entries, index.torn), (entries, torn), "{length}");
            assert_eq!((index.files, index.bytes), (1, length));
            let other = Kept::file(std::ffi::OsStr::new("mesa_cache.db"), length);
            assert_eq!((other.entries, other.torn), (0, 0), "{length}");
        }
    }

    /// Verifies: the claim holds where the second start added no entry to
    /// what the first kept; it fails where it added any, or where the first
    /// kept none -- the breaker, which shows the oracle sees a compile, its
    /// database's headers alone included; and it is invalid where what the
    /// first kept went, by entries or by bytes, or an index was torn.
    /// Technique: partition (kept and unchanged, grown, none kept, headers
    /// alone, fewer entries, fewer bytes, torn). Oracle: Mesa keeps every
    /// shader it compiled where it has a place (measurement 0588: 4
    /// entries, 1,325,140 bytes after a first start on virgl, nothing added
    /// by the three starts after it).
    #[test]
    fn a_second_start_that_adds_nothing_holds_and_any_other_does_not() {
        let first = Kept {
            files: 101,
            bytes: 1_325_140,
            entries: 4,
            torn: 0,
        };
        let held = judged(first, first);
        assert_eq!(held.claim, CLAIM);
        assert_eq!(held.verdict, Verdict::Held);
        assert_eq!(
            held.measures,
            [
                Measure::new("second-start-added", 0, Unit::Count),
                Measure::new("first-start-entries", 4, Unit::Count),
                Measure::new("first-start-kept", 1_325_140, Unit::Bytes),
            ]
        );
        assert_eq!(
            held.evidence[0],
            "after the first start the place held 4 entries, 1325140 bytes in 101 files, after \
             the second 4 entries, 1325140 bytes in 101 files"
        );
        let grown = Kept {
            entries: 6,
            bytes: 1_400_000,
            ..first
        };
        let failed = judged(first, grown);
        assert_eq!(failed.verdict, Verdict::Failed);
        assert_eq!(
            failed.evidence[1],
            "the second start added 2 entries: it compiled what the first had kept"
        );
        for none in [
            Kept::default(),
            // Mesa opened the place, its database's headers in every file,
            // and kept nothing.
            Kept {
                files: 101,
                bytes: 2020,
                entries: 0,
                torn: 0,
            },
        ] {
            let breaker = judged(none, none);
            assert_eq!(breaker.verdict, Verdict::Failed, "{none:?}");
            assert!(
                breaker.evidence[1].starts_with("the first start, which found the place empty"),
                "{none:?}"
            );
        }
        for shrunk in [
            Kept {
                entries: 3,
                ..first
            },
            Kept { bytes: 4, ..first },
        ] {
            let record = judged(first, shrunk);
            assert_eq!(record.verdict, Verdict::Invalid, "{shrunk:?}");
            assert!(record.evidence[1].starts_with("the place held less"));
        }
        let torn = judged(first, Kept { torn: 1, ..first });
        assert_eq!(torn.verdict, Verdict::Invalid);
        assert_eq!(
            torn.evidence[1],
            "1 of Mesa's indexes were no header and whole entries: read while Mesa wrote them"
        );
    }

    /// Verifies: the claim empties the place, starts the overview's unit
    /// anew twice, each watched for its window and running at its end,
    /// marks the place between the starts, and judges what each start
    /// kept, the mark not counted; where the first start kept no entry --
    /// headers alone, or no place at all, as on an image that gives the
    /// overview none -- it fails at once, no second start asked. Technique:
    /// state transition (a place kept from before, emptied, written by the
    /// first start alone, by both, opened alone, not there), with a played
    /// manager. Oracle: the unit's name atomos-peer writes, and the files
    /// each start wrote.
    #[test]
    fn the_overview_is_started_anew_twice_its_place_emptied_first() {
        let directory = tempfile::tempdir().expect("a directory");
        let (machine, place) = laid_out(directory.path());
        let mut clock = Counted::default();
        let mut played = Played::new(&place, compiled_once);
        let record = observed(&machine, PERSON, &mut played, &mut clock);
        assert_eq!(record.verdict, Verdict::Held, "{:?}", record.evidence);
        assert_eq!(clock.0, [WATCHED, WATCHED]);
        // The claim's windows are waits, not readings of the clock: the
        // played clock stands where it began.
        assert_eq!(clock.now(), 0);
        let unit = atomos_peer::unit::session_part(atomos_programs::SHELL.name, "overview");
        assert_eq!(played.asked, [unit.clone(), unit.clone()]);
        // What the earlier boot kept was taken away first, and the mark
        // with the second read.
        assert_eq!(
            record.measures[1],
            Measure::new("first-start-entries", 4, Unit::Count)
        );
        assert!(
            record.evidence[0].ends_with("after the second 4 entries, 1352 bytes in 2 files"),
            "{:?}",
            record.evidence
        );
        assert!(!place.join(MARK).exists());

        let (machine, place) = laid_out(directory.path());
        let mut played = Played::new(&place, compiled_again);
        let record = observed(&machine, PERSON, &mut played, &mut clock);
        assert_eq!(record.verdict, Verdict::Failed);
        assert_eq!(
            record.evidence[1],
            "the second start added 1 entries: it compiled what the first had kept"
        );

        for (act, there) in [(headers_only as Act, true), (untouched, false)] {
            let (machine, place) = laid_out(directory.path());
            if !there {
                std::fs::remove_dir_all(&place).expect("removed");
            }
            let mut clock = Counted::default();
            let mut played = Played::new(&place, act);
            let record = observed(&machine, PERSON, &mut played, &mut clock);
            assert_eq!(record.verdict, Verdict::Failed, "{:?}", record.evidence);
            assert!(
                record.evidence[1].starts_with("the first start, which found the place empty"),
                "{:?}",
                record.evidence
            );
            assert_eq!(played.asked, std::slice::from_ref(&unit));
            assert_eq!(clock.0, [WATCHED]);
            assert!(!place.join(MARK).exists());
        }
    }

    /// Verifies: what keeps the claim from its end leaves it invalid, saying
    /// what: a start the manager refuses -- the first or the second --, an
    /// overview that does not run through its window or whose state is not
    /// read, a place emptied between the starts, which the mark tells though
    /// the second start kept as much as the first, a mark that cannot be
    /// laid -- a link there is not written through --, a place that is a
    /// link after a start -- neither read nor marked through --, and a
    /// place that is no directory after a start, or below a file before
    /// the first. Technique: one case per way, with a played manager.
    /// Oracle: the unit's name and the place's.
    #[test]
    fn whatever_keeps_the_claim_from_its_end_leaves_it_invalid_saying_what() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut clock = Counted::default();
        let invalid = |played: &mut Played, clock: &mut Counted| {
            let machine = Machine::under(directory.path());
            let record = observed(&machine, PERSON, played, clock);
            assert_eq!(record.verdict, Verdict::Invalid, "{:?}", record.evidence);
            assert_eq!(record.measures.len(), 0);
            record.evidence[0].clone()
        };
        for refused in [0, 1] {
            let (_machine, place) = laid_out(directory.path());
            let mut played = Played::new(&place, compiled_once);
            played.refused = Some(refused);
            assert_eq!(
                invalid(&mut played, &mut clock),
                "atomos-shell-overview.service's job ended failed"
            );
        }
        let (_machine, place) = laid_out(directory.path());
        let mut stopped = Played::new(&place, compiled_once);
        stopped.runs = Some(false);
        assert_eq!(
            invalid(&mut stopped, &mut clock),
            "atomos-shell-overview.service did not run through the 10 s it was watched: a start \
             that ended compiled nothing more"
        );
        let (_machine, place) = laid_out(directory.path());
        let mut unasked = Played::new(&place, compiled_once);
        unasked.runs = None;
        assert_eq!(
            invalid(&mut unasked, &mut clock),
            "the service manager answered Get with no variant"
        );
        let (_machine, place) = laid_out(directory.path());
        let said = invalid(&mut Played::new(&place, emptied_between), &mut clock);
        assert!(
            said.starts_with("the overview's place for its shaders lost the claim's mark"),
            "{said}"
        );
        let (_machine, place) = laid_out(directory.path());
        let said = invalid(&mut Played::new(&place, marked_already), &mut clock);
        assert!(
            said.starts_with("the overview's place for its shaders could not be marked"),
            "{said}"
        );
        // Nothing written through the link.
        assert_eq!(
            std::fs::read(place.with_file_name("beside")).expect("read"),
            b"kept"
        );
        let (_machine, place) = laid_out(directory.path());
        let said = invalid(&mut Played::new(&place, unreadable), &mut clock);
        assert!(
            said.starts_with("the overview's place for its shaders could not be read"),
            "{said}"
        );
        let (_machine, place) = laid_out(directory.path());
        let said = invalid(&mut Played::new(&place, linked), &mut clock);
        assert!(
            said.starts_with("the overview's place for its shaders is a link, not"),
            "{said}"
        );
        // Nothing marked through the link.
        assert!(!place.with_file_name("linked-to").join(MARK).exists());
        // A place below a file cannot be emptied.
        let (_machine, place) = laid_out(directory.path());
        let around = place.parent().expect("the overview's directory");
        std::fs::remove_dir_all(around).expect("removed");
        std::fs::write(around, b"no directory").expect("written");
        let said = invalid(&mut Played::new(&place, compiled_once), &mut clock);
        assert!(said.contains("could not be emptied"), "{said}");
    }

    /// Verifies: a session drawn by the processor leaves the claim unmet,
    /// asking nothing; a machine whose journal does not read, with no
    /// person's session at its screen -- the place is the person's --, or
    /// with no system's manager to reach -- its journal read, no compositor
    /// saying it draws by the processor --, leaves it invalid; and the
    /// overview is started anew on the system's manager's own socket, asked
    /// whether it runs after it. Technique: partition (software, no
    /// journal, no person, a journal and no manager, a played manager whose
    /// start keeps nothing -- the breaker's arm). Oracle: the compositor's
    /// entries' meaning (decision 0256), journald's own file, and systemd's
    /// private socket.
    #[test]
    fn the_claim_asks_the_system_s_manager_and_only_where_the_gpu_draws() {
        let directory = atomos_testkit::shallow::directory("shaders").expect("a directory");
        let machine = Machine::under(directory.path());
        let mut clock = Counted::default();
        let unmet = asked(&machine, true, Some(PERSON), &mut clock);
        assert_eq!(unmet.verdict, Verdict::Unmet);
        assert!(unmet.evidence[0].starts_with("the session draws by the processor"));

        let unread = run(&machine, &Settings::default());
        assert_eq!(unread.verdict, Verdict::Invalid);
        assert_eq!(unread.evidence.len(), 1);
        assert!(!unread.evidence[0].contains("service manager"));

        // A journal that reads, as journald wrote it, in which no
        // compositor said it draws by the processor: the manager is asked,
        // and none answers here.
        let random = machine.path(BOOT_ID);
        std::fs::create_dir_all(random.parent().expect("a directory")).expect("made");
        std::fs::write(random, "fab35aa1-059f-4d78-8b8d-5abf2eddb9bc\n").expect("written");
        std::fs::create_dir_all(machine.path("/etc")).expect("made");
        std::fs::write(
            machine.path(MACHINE_ID),
            "0fec05e2f2524efb82411d5b5587b4a5\n",
        )
        .expect("written");
        let journal = machine.path(&format!("{}/0fec05e2f2524efb82411d5b5587b4a5", JOURNALS[0]));
        std::fs::create_dir_all(&journal).expect("made");
        std::fs::write(
            journal.join("system.journal"),
            atomos_testkit::journal_files::ARCHIVED,
        )
        .expect("written");
        // No compositor runs in a person's slice here: no person's place
        // to ask, the manager not asked.
        let nobody = run(&machine, &Settings::default());
        assert_eq!(nobody.verdict, Verdict::Invalid);
        assert!(
            nobody.evidence[0].starts_with("no person's session is at the screen"),
            "{:?}",
            nobody.evidence
        );
        let unreached = asked(&machine, false, Some(PERSON), &mut clock);
        assert_eq!(unreached.verdict, Verdict::Invalid);
        assert!(
            unreached.evidence[0].starts_with("the service manager at unix:path="),
            "{:?}",
            unreached.evidence
        );

        std::fs::create_dir_all(machine.path(&atomos_programs::overview_shaders_private(PERSON)))
            .expect("made");
        let served = played_at(&machine, SYSTEM, Answering::Running);
        let kept_nothing = asked(&machine, false, Some(PERSON), &mut clock);
        assert_eq!(kept_nothing.verdict, Verdict::Failed);
        assert_eq!(
            served.join().expect("the played manager"),
            ["Subscribe", "RestartUnit", "GetUnit", "Get"]
        );
        assert_eq!(clock.0, [WATCHED]);
    }
}
