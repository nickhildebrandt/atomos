// SPDX-License-Identifier: GPL-3.0-or-later

//! The record of the windows' layouts in the person's own state directory,
//! `$XDG_STATE_HOME/atomos-compositor`: XDG's place for "the current state
//! of the application that can be reused on a restart (view, layout, open
//! files)". The session's unit binds that directory, and nothing else of
//! the home, into the compositor's confinement, and names it with
//! `--state` (`atomos-modules`' `desktop`).
//!
//! The record is [`FILE`] in it, read once as the compositor starts
//! ([`Keeper::open`]), and written again whenever the layouts change, off
//! the compositor's thread, so that no frame waits for the disk: a thread
//! of its own takes the newest record handed to it and puts it in place of
//! the old by the one way a file's content is replaced
//! (`atomos_syscall_process::replacement`, CONTRIBUTING §5d rule 52):
//! written beside it, unnamed where the file system allows, synced before
//! it is named and its directory after -- the old record or the new one,
//! whole, whatever ends the compositor, the machine's power included.
//! A record is written at most once in [`WRITE_INTERVAL`]: the first after
//! a quiet while at once, those handed within the interval after a write
//! as one, the newest, once it is over -- so that a client that changes
//! its window at every frame costs a write a second, not sixty, and a
//! crash loses no more than the last second's changes. The last one is
//! written before the compositor ends ([`Keeper`]'s `Drop`), without
//! waiting for the interval.
//!
//! The record is opened as no link and without waiting: a link, a named
//! pipe or anything but a file in its place is not read, and is replaced
//! by the next record written.
//!
//! A record that cannot be read is set aside, renamed [`SET_ASIDE`] in
//! place of any earlier one, and said: the windows open as new ones, and
//! the next record written starts again. A record that is not there --
//! the first start -- is no failure. A record that cannot be written is
//! said once, at the first failure of its kind, with every cause; the
//! layouts are kept in memory for the session all the same.

use std::fs::OpenOptions;
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_journal::message::compositor::{
    COMPOSITOR_LAYOUTS_NOT_READ, COMPOSITOR_LAYOUTS_NOT_WRITTEN,
};
use atomos_journal::{Priority, Said};
use atomos_syscall::fs::OFlags;
use atomos_syscall_process::bounded;
use atomos_syscall_process::replacement::{self, Attributes, Existing, Name, Replacement};

use super::{MOST_BYTES, Record, Refused};

/// The record's file in the state directory.
pub const FILE: &str = "windows.json";

/// A record that could not be read, set aside under this name.
pub const SET_ASIDE: &str = "windows.json.unreadable";

/// The least time from one write of the record to the next: what a crash
/// may lose of the layouts' changes, against the disk's wear and power
/// of a write -- up to [`MOST_BYTES`] and two flushes -- at every frame
/// a client changes its window.
pub const WRITE_INTERVAL: Duration = Duration::from_secs(1);

/// What failed in writing a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The new file made beside the record.
    Made,
    /// Its bytes written.
    Written,
    /// It synced, named in place of the record and its directory synced.
    Placed,
}

impl Step {
    /// What the step is, said.
    const fn said(self) -> &'static str {
        match self {
            Self::Made => "a new file could not be made beside it",
            Self::Written => "its bytes could not be written",
            Self::Placed => "it could not be put in place of the last one on the disk",
        }
    }
}

/// The work of the thread that writes the records.
type Writer = Box<dyn FnOnce() + Send + 'static>;

/// What the thread that writes the records tells the compositor's.
#[derive(Debug)]
enum Told {
    /// A line to say.
    Said(Said),
    /// A record written.
    Written,
}

/// The record's file, and the thread that writes it.
#[derive(Debug)]
pub struct Keeper {
    /// Each record to write; dropped, the thread writes the last and ends.
    records: Option<Sender<Vec<u8>>>,
    /// What the thread told.
    told: Receiver<Told>,
    /// The lines said, here and by the thread, not taken yet.
    said: Vec<Said>,
    /// How many records the thread wrote.
    written: u64,
    writer: Option<JoinHandle<()>>,
}

impl Keeper {
    /// The record kept in `directory`, and the keeper that writes it there
    /// from now on: an empty record where there is none yet, or where the
    /// one there could not be read, which is set aside and said
    /// ([`Keeper::take_said`]).
    #[must_use]
    pub fn open(directory: &Path) -> (Record, Self) {
        Self::open_on(directory, WRITE_INTERVAL, |work| {
            std::thread::Builder::new()
                .name(String::from("restoration"))
                .spawn(work)
        })
    }

    /// [`Keeper::open`], writing at most once in `interval`, its thread
    /// started by `spawn`: where that fails, the layouts are kept in
    /// memory alone, and that is said.
    fn open_on(
        directory: &Path,
        interval: Duration,
        spawn: impl FnOnce(Writer) -> Result<JoinHandle<()>, std::io::Error>,
    ) -> (Record, Self) {
        let mut said = Vec::new();
        let record = read(directory, &mut said);
        let (records, taken) = mpsc::channel::<Vec<u8>>();
        let (teller, told) = mpsc::channel();
        let kept = directory.to_owned();
        let work = move || write_each(&kept, &taken, &teller, interval);
        let (records, writer) = match spawn(Box::new(work)) {
            Ok(writer) => (Some(records), Some(writer)),
            Err(error) => {
                said.push((
                    Priority::Warning,
                    &COMPOSITOR_LAYOUTS_NOT_WRITTEN,
                    format!(
                        "the windows' layouts are kept for this session alone: no thread could \
                         be started to write them to {}: {}",
                        directory.join(FILE).display(),
                        atomos_error::said(&error)
                    ),
                ));
                (None, None)
            }
        };
        (
            record,
            Self {
                records,
                told,
                said,
                written: 0,
                writer,
            },
        )
    }

    /// Writes `record` as the newest, on the keeper's thread.
    pub fn write(&self, record: Vec<u8>) {
        if let Some(records) = &self.records {
            // The thread ends only once this sender is dropped, or after a
            // panic, which leaves nothing to tell.
            let _sent = records.send(record);
        }
    }

    /// The lines said since the last call, taken.
    pub fn take_said(&mut self) -> Vec<Said> {
        self.take_told();
        std::mem::take(&mut self.said)
    }

    /// How many records were written so far.
    pub fn written(&mut self) -> u64 {
        self.take_told();
        self.written
    }

    /// What the thread told since, taken.
    fn take_told(&mut self) {
        for told in self.told.try_iter() {
            match told {
                Told::Said(said) => self.said.push(said),
                Told::Written => self.written += 1,
            }
        }
    }
}

impl Drop for Keeper {
    fn drop(&mut self) {
        // The channel closed, the thread writes what it was last handed
        // and ends.
        self.records = None;
        if let Some(writer) = self.writer.take() {
            let _ended = writer.join();
        }
    }
}

/// The record in `directory`, saying in `said` what became of one that
/// could not be read.
fn read(directory: &Path, said: &mut Vec<Said>) -> Record {
    let path = directory.join(FILE);
    let read = match read_bounded(&path) {
        Ok(bytes) => Record::read(&bytes),
        // Read to one byte past the bound and no further: refused as a
        // record of that length is, and set aside as one.
        Err(bounded::Error::Longer { .. }) => Err(Refused::TooLong(MOST_BYTES + 1)),
        Err(error) if error.kind() == Some(ErrorKind::NotFound) => return Record::default(),
        Err(error) => {
            said.push((
                Priority::Warning,
                &COMPOSITOR_LAYOUTS_NOT_READ,
                format!(
                    "the windows open as new ones: their layouts could not be read from {}: {}",
                    path.display(),
                    atomos_error::said(&std::io::Error::from(error))
                ),
            ));
            return Record::default();
        }
    };
    match read {
        Ok(record) => record,
        Err(refused) => {
            let aside = directory.join(SET_ASIDE);
            let set = replacement::moved(Name::path(&path), Name::path(&aside), Existing::Replaced)
                .map_or_else(
                    |error| format!("and could not be set aside: {}", atomos_error::said(&error)),
                    |()| format!("and is set aside as {}", aside.display()),
                );
            said.push((
                Priority::Warning,
                &COMPOSITOR_LAYOUTS_NOT_READ,
                format!(
                    "the windows open as new ones: the record of their layouts, {}, could not be \
                     read, {set}: {}",
                    path.display(),
                    atomos_error::said(&refused)
                ),
            ));
            Record::default()
        }
    }
}

/// The bytes of `path`, read through the one bounded read
/// (`atomos_syscall_process::bounded`) to [`MOST_BYTES`], so that a file of
/// any length costs no more than a record may: opened as no link and
/// without waiting, so that a named pipe there cannot stall the start, and
/// refused where it is no file.
fn read_bounded(path: &Path) -> Result<Vec<u8>, bounded::Error> {
    let unread = |source| bounded::Error::Unread {
        place: None,
        source,
    };
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits().cast_signed())
        .open(path)
        .map_err(unread)?;
    if !file.metadata().map_err(unread)?.file_type().is_file() {
        return Err(unread(std::io::Error::other("it is no file")));
    }
    bounded::read(file, u64::try_from(MOST_BYTES).unwrap_or(u64::MAX))
}

/// Writes each record `taken` hands into `directory`, the newest of those
/// waiting, at most once in `interval`, until its sender is dropped; tells
/// `teller` of each written, and says there the first failure of each step.
fn write_each(
    directory: &Path,
    taken: &Receiver<Vec<u8>>,
    teller: &Sender<Told>,
    interval: Duration,
) {
    let mut failed: Vec<Step> = Vec::new();
    let mut held: Option<Vec<u8>> = None;
    loop {
        let Some(first) = held.take().or_else(|| taken.recv().ok()) else {
            return;
        };
        let newest = taken.try_iter().last().unwrap_or(first);
        // The compositor's thread takes these; gone, nobody is left to
        // tell.
        let _sent = match written(directory, &newest) {
            Ok(()) => {
                failed.clear();
                teller.send(Told::Written)
            }
            Err((step, _)) if failed.contains(&step) => Ok(()),
            Err((step, error)) => {
                failed.push(step);
                teller.send(Told::Said((
                    Priority::Warning,
                    &COMPOSITOR_LAYOUTS_NOT_WRITTEN,
                    format!(
                        "the windows' layouts are kept for this session alone: their record, \
                         {}, could not be written, as {}: {}",
                        directory.join(FILE).display(),
                        step.said(),
                        atomos_error::said(&error)
                    ),
                )))
            }
        };
        // The records handed within the interval wait, the newest kept;
        // the sender dropped, the last is written at once.
        let over = Instant::now() + interval;
        while let Ok(record) = taken.recv_timeout(over.saturating_duration_since(Instant::now())) {
            held = Some(record);
        }
    }
}

/// Writes `record` into `directory` as [`FILE`], whole or not at all, the
/// person's alone to read: a replacement beside it
/// ([`atomos_syscall_process::replacement`]), synced before it takes the
/// name and its directory after.
fn written(directory: &Path, record: &[u8]) -> Result<(), (Step, std::io::Error)> {
    let replacement = Replacement::beside(
        &directory.join(FILE),
        Attributes::mode(0o600),
        Existing::Replaced,
    )
    .map_err(failed_at(Step::Made))?;
    replacement
        .file()
        .write_all(record)
        .map_err(failed_at(Step::Written))?;
    replacement.commit().map_err(failed_at(Step::Placed))
}

/// An error of writing, as the step it failed at.
fn failed_at(step: Step) -> impl FnOnce(std::io::Error) -> (Step, std::io::Error) {
    move |error| (step, error)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use atomos_journal::message::Message;
    use atomos_journal::message::compositor::{
        COMPOSITOR_LAYOUTS_NOT_READ, COMPOSITOR_LAYOUTS_NOT_WRITTEN,
    };
    use atomos_journal::{Priority, Said};
    use atomos_testkit::timeout::Timeout;

    use super::{FILE, Keeper, SET_ASIDE, Step, Told};
    use crate::restoration::{Arrangement, Display, Identity, Layout, MOST_BYTES, Record};

    /// Whether `said` is one entry or more, each an instance of `message`.
    fn all_of(said: &[Said], message: &Message) -> bool {
        !said.is_empty() && said.iter().all(|(_, of, _)| of.id == message.id)
    }

    /// The keeper of `directory`, writing each record as it comes.
    fn opened_writing_at_once(directory: &Path) -> (Record, Keeper) {
        Keeper::open_on(directory, Duration::ZERO, |work| {
            std::thread::Builder::new().spawn(work)
        })
    }

    fn layout() -> Layout {
        Layout {
            display: Display {
                connector: "eDP-1".to_owned(),
                make: "BOE".to_owned(),
                model: "NE135A1M".to_owned(),
            },
            x: 120,
            y: 80,
            width: 900,
            height: 600,
            arrangement: Arrangement::Floating,
            fullscreen: false,
            workspace: 0,
        }
    }

    fn record() -> Record {
        let mut record = Record::default();
        let identity = Identity::application("de.ts13.atomos.Files", None).expect("kept");
        assert!(record.keep(&identity, 0, layout()));
        record
    }

    #[test]
    fn a_record_written_is_read_back_at_the_next_start() {
        let directory = tempfile::tempdir().expect("a directory");
        let (first, keeper) = Keeper::open(directory.path());
        assert_eq!(
            first,
            Record::default(),
            "nothing kept before the first start"
        );
        keeper.write(record().write());
        drop(keeper);
        let (read, mut keeper) = Keeper::open(directory.path());
        assert_eq!(read, record());
        assert_eq!(keeper.take_said(), Vec::new());
        // Nothing but the record is left in the directory.
        let names: Vec<String> = std::fs::read_dir(directory.path())
            .expect("listed")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(names, [FILE]);
    }

    /// A named pipe made at `path`, which an open for reading waits on
    /// until a writer comes.
    fn piped(path: &std::path::Path) {
        atomos_syscall::fs::mknodat(
            atomos_syscall::fs::CWD,
            path,
            atomos_syscall::fs::FileType::Fifo,
            atomos_syscall::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .expect("a named pipe");
    }

    /// The keeper of `directory` ended, its thread with it.
    fn ended(mut keeper: Keeper) -> Keeper {
        drop(keeper.records.take());
        if let Some(writer) = keeper.writer.take() {
            writer.join().expect("ended");
        }
        keeper
    }

    #[test]
    fn a_named_pipe_or_a_link_in_the_record_s_place_is_not_read_and_is_replaced() {
        // Technique: a partition of what lies at the record's name. Oracle:
        // the start goes on -- no read waits for a writer that never comes
        // -- and the next record written stands in its place as a file.
        let directory = tempfile::tempdir().expect("a directory");
        piped(&directory.path().join(FILE));
        let (read, mut keeper) = Keeper::open(directory.path());
        assert_eq!(read, Record::default());
        let said = keeper.take_said();
        assert!(all_of(&said, &COMPOSITOR_LAYOUTS_NOT_READ), "{said:?}");
        assert!(said[0].2.contains("it is no file"), "{said:?}");
        keeper.write(record().write());
        drop(keeper);
        let (read, _) = Keeper::open(directory.path());
        assert_eq!(read, record());

        let linked = tempfile::tempdir().expect("a directory");
        let elsewhere = linked.path().join("elsewhere.json");
        std::fs::write(&elsewhere, record().write()).expect("written");
        std::os::unix::fs::symlink(&elsewhere, linked.path().join(FILE)).expect("linked");
        let (read, mut keeper) = Keeper::open(linked.path());
        assert_eq!(read, Record::default(), "a link is not followed");
        let said = keeper.take_said();
        assert!(all_of(&said, &COMPOSITOR_LAYOUTS_NOT_READ), "{said:?}");
        assert!(said[0].2.contains("could not be read from"), "{said:?}");
        drop(keeper);
        assert_eq!(
            std::fs::read(&elsewhere).expect("left"),
            record().write(),
            "what the link named is left as it was"
        );
    }

    #[test]
    fn a_record_that_cannot_be_made_beside_the_last_is_said() {
        // The state directory gone under the compositor: no new file can be
        // made beside the record, and that is said, once.
        let directory = tempfile::tempdir().expect("a directory");
        let (_, keeper) = Keeper::open(directory.path());
        directory.close().expect("removed");
        keeper.write(record().write());
        let mut keeper = ended(keeper);
        let said = keeper.take_said();
        assert!(all_of(&said, &COMPOSITOR_LAYOUTS_NOT_WRITTEN), "{said:?}");
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].2.contains("a new file could not be made beside it"),
            "{said:?}"
        );
    }

    #[test]
    fn records_handed_together_leave_the_newest() {
        let directory = tempfile::tempdir().expect("a directory");
        let (_, keeper) = Keeper::open(directory.path());
        let mut newest = record();
        for x in 0..50 {
            let mut moved = layout();
            moved.x = x;
            let identity = Identity::application("de.ts13.atomos.Files", None).expect("kept");
            assert!(newest.keep(&identity, 0, moved));
            keeper.write(newest.write());
        }
        drop(keeper);
        let (read, _) = Keeper::open(directory.path());
        assert_eq!(read, newest);
    }

    #[test]
    fn records_handed_within_the_interval_after_a_write_are_written_as_one_at_the_end() {
        let directory = tempfile::tempdir().expect("a directory");
        let (_, keeper) = Keeper::open_on(directory.path(), Timeout::Answer.duration(), |work| {
            std::thread::Builder::new().spawn(work)
        });
        // The first after a quiet while, written at once.
        keeper.write(record().write());
        let first = keeper
            .told
            .recv_timeout(Timeout::Answer.duration())
            .expect("written");
        assert!(matches!(first, Told::Written), "{first:?}");
        // Those handed within the interval wait; the keeper ended, the
        // newest is written at once, once.
        let mut newest = record();
        for x in 0..50 {
            let mut moved = layout();
            moved.x = x;
            let identity = Identity::application("de.ts13.atomos.Files", None).expect("kept");
            assert!(newest.keep(&identity, 0, moved));
            keeper.write(newest.write());
        }
        let mut keeper = ended(keeper);
        assert_eq!(keeper.written(), 1);
        let (read, _) = Keeper::open(directory.path());
        assert_eq!(read, newest);
    }

    #[test]
    fn an_unreadable_record_is_set_aside_and_said() {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::write(directory.path().join(FILE), b"{\"entries\": 3}").expect("written");
        let (read, mut keeper) = Keeper::open(directory.path());
        assert_eq!(read, Record::default());
        let said = keeper.take_said();
        assert!(all_of(&said, &COMPOSITOR_LAYOUTS_NOT_READ), "{said:?}");
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said[0].0, Priority::Warning);
        assert!(said[0].2.contains("is set aside as"), "{said:?}");
        assert!(
            said[0].2.contains("not a record of windows' layouts"),
            "{said:?}"
        );
        assert_eq!(
            std::fs::read(directory.path().join(SET_ASIDE)).expect("set aside"),
            b"{\"entries\": 3}"
        );
        assert!(!directory.path().join(FILE).exists());
    }

    #[test]
    fn a_record_longer_than_any_written_is_refused_unread() {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::write(directory.path().join(FILE), vec![b' '; MOST_BYTES + 10]).expect("written");
        let (read, mut keeper) = Keeper::open(directory.path());
        assert_eq!(read, Record::default());
        let said = keeper.take_said();
        assert!(all_of(&said, &COMPOSITOR_LAYOUTS_NOT_READ), "{said:?}");
        assert!(
            said[0].2.contains(&format!("{} bytes", MOST_BYTES + 1)),
            "read no further than one past the bound: {said:?}"
        );
    }

    #[test]
    fn a_record_that_cannot_be_read_or_written_is_said_once_and_the_rest_goes_on() {
        let directory = tempfile::tempdir().expect("a directory");
        // A directory in the record's place: reading it fails, and so
        // does renaming a file over it.
        std::fs::create_dir(directory.path().join(FILE)).expect("made");
        let (read, mut keeper) = opened_writing_at_once(directory.path());
        assert_eq!(read, Record::default());
        let said = keeper.take_said();
        assert!(all_of(&said, &COMPOSITOR_LAYOUTS_NOT_READ), "{said:?}");
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].2.contains("could not be read from"), "{said:?}");
        // The first failure said; then the same failure again, once the
        // thread has written the first, said no more.
        keeper.write(record().write());
        let first = keeper
            .told
            .recv_timeout(Timeout::Answer.duration())
            .expect("the failure said");
        assert!(
            matches!(&first, Told::Said((_, message, line)) if *message == &COMPOSITOR_LAYOUTS_NOT_WRITTEN
                && line.contains("it could not be put in place of the last one")),
            "{first:?}"
        );
        for _ in 0..3 {
            keeper.write(record().write());
        }
        let mut keeper = ended(keeper);
        assert_eq!(
            keeper.take_said(),
            Vec::new(),
            "one line for one failure, however often"
        );
    }

    #[test]
    fn a_directory_gone_since_the_start_is_said_as_such() {
        let directory = tempfile::tempdir().expect("a directory");
        let gone = directory.path().join("gone");
        std::fs::create_dir(&gone).expect("made");
        let (_, mut keeper) = Keeper::open(&gone);
        std::fs::remove_dir(&gone).expect("removed");
        keeper.write(record().write());
        drop(keeper.records.take());
        if let Some(writer) = keeper.writer.take() {
            writer.join().expect("ended");
        }
        let said = keeper.take_said();
        assert!(all_of(&said, &COMPOSITOR_LAYOUTS_NOT_WRITTEN), "{said:?}");
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].2.contains("a new file could not be made beside it"),
            "{said:?}"
        );
    }

    #[test]
    fn a_record_that_cannot_be_set_aside_is_said_so() {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::write(directory.path().join(FILE), b"[]").expect("written");
        // A directory with something in it where the record would be set
        // aside: no file is renamed over it.
        std::fs::create_dir(directory.path().join(SET_ASIDE)).expect("made");
        std::fs::write(directory.path().join(SET_ASIDE).join("kept"), b"").expect("written");
        let (read, mut keeper) = Keeper::open(directory.path());
        assert_eq!(read, Record::default());
        let said = keeper.take_said();
        assert!(all_of(&said, &COMPOSITOR_LAYOUTS_NOT_READ), "{said:?}");
        assert!(
            said[0].2.contains("and could not be set aside:"),
            "{said:?}"
        );
        assert_eq!(
            std::fs::read(directory.path().join(FILE)).expect("left"),
            b"[]"
        );
    }

    #[test]
    fn without_a_thread_the_layouts_are_kept_in_memory_and_that_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let (_, keeper) = Keeper::open_on(directory.path(), Duration::ZERO, |_| {
            Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
        });
        keeper.write(record().write());
        drop(keeper);
        assert!(!directory.path().join(FILE).exists());
        let (_, mut keeper) = Keeper::open_on(directory.path(), Duration::ZERO, |_| {
            Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
        });
        let said = keeper.take_said();
        assert!(all_of(&said, &COMPOSITOR_LAYOUTS_NOT_WRITTEN), "{said:?}");
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].2.contains("no thread could be started"), "{said:?}");
        drop(keeper);
    }

    #[test]
    fn each_step_of_a_write_says_what_failed() {
        assert_eq!(Step::Made.said(), "a new file could not be made beside it");
        assert_eq!(Step::Written.said(), "its bytes could not be written");
        assert_eq!(
            Step::Placed.said(),
            "it could not be put in place of the last one on the disk"
        );
    }
}
