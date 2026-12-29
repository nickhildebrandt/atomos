// SPDX-License-Identifier: Apache-2.0

//! A state of the file system a test waits for -- a file written, a name
//! taken away, a question put in place -- looked at again each time the
//! kernel says its directory changed (`inotify(7)`), never after a pause
//! (CONTRIBUTING.md §5d rule 44); and a file another thread or process
//! reaches -- a lock it asks for -- counted by the kernel's word that it was
//! opened ([`Openings`]).
//!
//! The directory is watched before the first look, so that a change made
//! between a look and the wait is said all the same; what the kernel says
//! is set aside unread, since the next look is what tells. A directory that
//! cannot be watched because it is gone has nothing left to change in it,
//! and the state is looked at once.
//!
//! A file another process writes as a test reads it -- QEMU's log of a
//! machine's serial line -- is its [`Growth`]: each wait for more ends as
//! the kernel says the file was written to, or its writer ended.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::fs::inotify::{self, CreateFlags, EventFlags, WatchFlags};
use atomos_syscall::process::{PidfdFlags, pidfd_open};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;

use crate::timeout::{Deadline, Timeout};

/// Whether `holds` holds within `within`: looked at once, and again each
/// time the kernel says one of `changes` happened in `directory`.
///
/// # Panics
///
/// Where the kernel refuses the watch -- but for a directory that is gone
/// -- or the wait: what a test cannot go on from.
pub fn until(
    directory: &Path,
    changes: WatchFlags,
    within: Timeout,
    holds: impl FnMut() -> bool,
) -> bool {
    until_by(directory, changes, within.duration(), holds)
}

/// [`until`] with a bound of any length: its tests show a bound of none,
/// which no category is.
fn until_by(
    directory: &Path,
    changes: WatchFlags,
    bound: Duration,
    mut holds: impl FnMut() -> bool,
) -> bool {
    let Some(watch) = Watch::on(directory, changes) else {
        return holds();
    };
    let deadline = Instant::now() + bound;
    while !holds() {
        if !watch.awaited_by(deadline) {
            return false;
        }
    }
    true
}

/// Changes to a file or a directory, watched from when the watch is made
/// -- before what makes them starts -- and waited for later: a read of a
/// file ended (`IN_CLOSE_NOWRITE`), a name made in a directory.
#[derive(Debug)]
pub struct Watch {
    /// The inotify descriptor.
    watch: OwnedFd,
}

impl Watch {
    /// `changes` to `path`, watched from now; none where `path` is gone.
    ///
    /// # Panics
    ///
    /// Where the kernel refuses the watch for another reason.
    #[must_use]
    pub fn on(path: &Path, changes: WatchFlags) -> Option<Self> {
        let watch = inotify::init(CreateFlags::NONBLOCK).expect("an inotify descriptor");
        match inotify::add_watch(&watch, path, changes) {
            Err(Errno::NOENT) => None,
            watched => {
                watched.expect("the path watched");
                Some(Self { watch })
            }
        }
    }

    /// Whether one of its changes happened by `deadline`, since the watch
    /// was made or since the last wait that said one: blocked in `poll(2)`
    /// until the kernel says so. What it said is set aside unread.
    ///
    /// Its bound is a category, never a bare instant (CONTRIBUTING.md
    /// §5d rule 35): this compiles,
    ///
    /// ```
    /// # use std::time::{Duration, Instant};
    /// # use atomos_testkit::watched::Watch;
    /// # use atomos_testkit::timeout::{Deadline, Timeout};
    /// let _waited = |watch: &Watch| watch.awaited(Deadline::after(Timeout::Answer));
    /// ```
    ///
    /// and the same with a bare instant in its place does not:
    ///
    /// ```compile_fail
    /// # use std::time::{Duration, Instant};
    /// # use atomos_testkit::watched::Watch;
    /// # use atomos_testkit::timeout::{Deadline, Timeout};
    /// let _waited = |watch: &Watch| watch.awaited(Instant::now());
    /// ```
    ///
    /// # Panics
    ///
    /// Where the kernel refuses the wait.
    #[must_use]
    pub fn awaited(&self, deadline: Deadline) -> bool {
        self.awaited_by(deadline.instant())
    }

    /// [`Watch::awaited`] by any instant: its tests show a deadline that
    /// has passed, which no category is.
    #[must_use]
    fn awaited_by(&self, deadline: Instant) -> bool {
        let said = crate::polled::within_by(deadline, |left| {
            poll(&mut [PollFd::new(&self.watch, PollFlags::IN)], Some(left))
        })
        .expect("the changes waited for");
        drained(&self.watch);
        said > 0
    }
}

/// What the kernel said on the inotify descriptor `watch`, read and set
/// aside: the next look is what tells.
fn drained(watch: &OwnedFd) {
    let mut events = [0_u8; 4096];
    while atomos_syscall::io::read(watch, &mut events).is_ok_and(|read| read > 0) {}
}

/// Whether a file is at `path` within `within`: looked for once, and again
/// each time the kernel says a name was made in its directory -- created
/// there, or moved in.
///
/// # Panics
///
/// As [`until`]; and where `path` names nothing in a directory.
#[must_use]
pub fn made(path: &Path, within: Timeout) -> bool {
    made_by(path, within.duration())
}

/// [`made`] with a bound of any length: its tests show a bound of none,
/// which no category is.
fn made_by(path: &Path, bound: Duration) -> bool {
    let directory = path.parent().expect("a path in a directory");
    made_in_by(directory, bound, || path.exists())
}

/// Whether `holds` holds within `within`: looked at once, and again each
/// time the kernel says a name was made in `directory` -- created there,
/// or moved in: a wait for one of several files, or for any of a kind.
///
/// # Panics
///
/// As [`until`].
#[must_use]
pub fn made_in(directory: &Path, within: Timeout, holds: impl FnMut() -> bool) -> bool {
    made_in_by(directory, within.duration(), holds)
}

/// [`made_in`] with a bound of any length.
fn made_in_by(directory: &Path, bound: Duration, holds: impl FnMut() -> bool) -> bool {
    until_by(
        directory,
        WatchFlags::CREATE | WatchFlags::MOVED_TO,
        bound,
        holds,
    )
}

/// The openings of one file, told by the kernel from the moment it is
/// watched (`inotify(7)`'s `IN_OPEN`, whoever opens it): what a test waits
/// on where another thread or process is to reach the file -- a lock it asks
/// for, held by the test -- before the test goes on, never a pause after
/// which it is assumed to have. The kernel tells two openings in a row as
/// one where the first was not read yet (`inotify(7)`, "if successive output
/// inotify events produced on the inotify file descriptor are identical
/// ..., then they are coalesced"): a test counts each opening before it lets
/// the next one happen.
#[derive(Debug)]
pub struct Openings {
    /// The descriptor the kernel tells the openings through.
    watch: OwnedFd,
    /// The openings told so far.
    told: usize,
}

impl Openings {
    /// The file at `path`, watched from now: an opening before this is not
    /// counted.
    ///
    /// # Panics
    ///
    /// Where the kernel refuses the watch -- a file that is not there among
    /// the reasons: what a test cannot go on from.
    #[must_use]
    pub fn of(path: &Path) -> Self {
        let watch = inotify::init(CreateFlags::NONBLOCK).expect("an inotify descriptor");
        inotify::add_watch(&watch, path, WatchFlags::OPEN).expect("the file watched");
        Self { watch, told: 0 }
    }

    /// Whether the file was opened `count` times since it was watched,
    /// within `within`: what the kernel told so far, and each opening it
    /// tells until then.
    ///
    /// Its bound is a category, never a bare duration (CONTRIBUTING.md
    /// §5d rule 35): this compiles,
    ///
    /// ```
    /// # use std::time::{Duration, Instant};
    /// # use atomos_testkit::watched::Openings;
    /// # use atomos_testkit::timeout::{Deadline, Timeout};
    /// let _waited = |openings: &mut Openings| openings.reached(1, Timeout::Answer);
    /// ```
    ///
    /// and the same with a bare duration in its place does not:
    ///
    /// ```compile_fail
    /// # use std::time::{Duration, Instant};
    /// # use atomos_testkit::watched::Openings;
    /// # use atomos_testkit::timeout::{Deadline, Timeout};
    /// let _waited = |openings: &mut Openings| openings.reached(1, Duration::ZERO);
    /// ```
    ///
    /// # Panics
    ///
    /// Where the kernel refuses the wait or the read: what a test cannot go
    /// on from.
    pub fn reached(&mut self, count: usize, within: Timeout) -> bool {
        self.reached_by(count, within.duration())
    }

    /// [`Openings::reached`] with a bound of any length: its tests show a
    /// bound of none, which no category is.
    pub(crate) fn reached_by(&mut self, count: usize, within: Duration) -> bool {
        let deadline = Instant::now() + within;
        loop {
            self.read();
            if self.told >= count {
                return true;
            }
            let said = crate::polled::within_by(deadline, |left| {
                poll(&mut [PollFd::new(&self.watch, PollFlags::IN)], Some(left))
            })
            .expect("the file's openings waited for");
            if said == 0 {
                return false;
            }
        }
    }

    /// Every opening the kernel has told and was not read yet, counted, and
    /// nothing else it tells (the watch's end, `IN_IGNORED`, among them).
    ///
    /// # Panics
    ///
    /// Where the kernel refuses the read for anything but having nothing
    /// more to tell.
    fn read(&mut self) {
        let mut buffer = [0_u8; 4096];
        loop {
            let events = match inotify::read_events(&self.watch, &mut buffer) {
                Err(Errno::AGAIN) => return,
                read => read.expect("the file's openings read"),
            };
            self.told += events
                .iter()
                .filter(|event| event.mask.contains(EventFlags::OPEN))
                .count();
        }
    }
}

/// Whether a file is at `path` within `within`, its directories made first
/// where they are not there yet: each name missing on the way, from the
/// one nearest the root, waited for as [`made`] waits -- a directory not
/// made yet can be watched for nothing.
///
/// Its bound is a category, never a bare duration (CONTRIBUTING.md
/// §5d rule 35): this compiles,
///
/// ```
/// # use std::time::{Duration, Instant};
/// # use std::path::Path;
/// # use atomos_testkit::watched::made_with_parents;
/// # use atomos_testkit::timeout::{Deadline, Timeout};
/// let _waited = |path: &Path| made_with_parents(path, Timeout::Answer);
/// ```
///
/// and the same with a bare duration in its place does not:
///
/// ```compile_fail
/// # use std::time::{Duration, Instant};
/// # use std::path::Path;
/// # use atomos_testkit::watched::made_with_parents;
/// # use atomos_testkit::timeout::{Deadline, Timeout};
/// let _waited = |path: &Path| made_with_parents(path, Duration::ZERO);
/// ```
///
/// # Panics
///
/// As [`made`].
#[must_use]
pub fn made_with_parents(path: &Path, within: Timeout) -> bool {
    made_with_parents_by(path, within.duration())
}

/// [`made_with_parents`] with a bound of any length: its tests show a
/// bound of none, which no category is.
#[must_use]
pub(crate) fn made_with_parents_by(path: &Path, within: Duration) -> bool {
    let deadline = Instant::now() + within;
    let missing: Vec<&Path> = path.ancestors().take_while(|at| !at.exists()).collect();
    missing
        .into_iter()
        .rev()
        .all(|at| made_by(at, deadline.saturating_duration_since(Instant::now())))
}

/// A file a test reads as another process writes it -- QEMU writing a
/// machine's serial line to its log, a program its log -- watched so that
/// a wait for more ends as the kernel says the file was written to
/// (`IN_MODIFY`), or made, or as its writer ended (its pidfd readable,
/// `pidfd_open(2)`), never after a while (CONTRIBUTING.md §5d rule 44).
///
/// The watch is made when the growth is, before the caller's first look,
/// so that a write between a look and the wait is said all the same. Until
/// the file is made, its directory is watched for its making. What the
/// kernel says is set aside unread: a look at the file is what tells, and
/// writes the caller has not looked at yet are one wake (`inotify(7)`
/// coalesces an event repeated before it is read).
#[derive(Debug)]
pub struct Growth {
    /// The inotify descriptor: the file's directory, and the file once made.
    watch: OwnedFd,
    /// The file.
    file: PathBuf,
    /// Whether the file itself is watched yet.
    watching: bool,
    /// The writer's pidfd, readable once it has ended; none where no writer
    /// was named, or once its end was said.
    writer: Option<OwnedFd>,
    /// Whether the writer has ended and its end was said: nothing more
    /// will be written.
    ended: bool,
}

impl Growth {
    /// The growth of `file`, watched from now; and `writer`'s end, where
    /// one is named, the process whose writes it waits for.
    ///
    /// # Panics
    ///
    /// Where `file` names nothing in a directory, or the kernel refuses the
    /// watch or the pidfd -- but for a writer that is gone: what a test
    /// cannot go on from.
    #[must_use]
    pub fn watched(file: &Path, writer: Option<u32>) -> Self {
        let watch = inotify::init(CreateFlags::NONBLOCK).expect("an inotify descriptor");
        inotify::add_watch(
            &watch,
            file.parent().expect("a file in a directory"),
            WatchFlags::CREATE | WatchFlags::MOVED_TO,
        )
        .expect("the file's directory watched");
        // A writer whose ID no process has, or that is gone, has ended.
        let (writer, ended) = match writer {
            None => (None, false),
            Some(id) => match i32::try_from(id)
                .ok()
                .and_then(Pid::from_raw)
                .map(|pid| pidfd_open(pid, PidfdFlags::empty()))
            {
                None | Some(Err(Errno::SRCH)) => (None, true),
                Some(opened) => (Some(opened.expect("the writer's pidfd")), false),
            },
        };
        let mut growth = Self {
            watch,
            file: file.to_owned(),
            watching: false,
            writer,
            ended,
        };
        growth.watching = growth.file_watched();
        growth
    }

    /// Whether the file is watched now: made, its writes watched from now.
    fn file_watched(&self) -> bool {
        match inotify::add_watch(&self.watch, &self.file, WatchFlags::MODIFY) {
            Err(Errno::NOENT) => false,
            watched => watched.map(|_| true).expect("the file watched"),
        }
    }

    /// Whether the file was written to or made, or its writer ended, by
    /// `deadline`: blocked in `poll(2)` until the kernel says one of them.
    /// Once the writer's end has been said, nothing more is waited for, and
    /// every later wait answers false at once.
    ///
    /// Its bound is a category, never a bare instant (CONTRIBUTING.md
    /// §5d rule 35): this compiles,
    ///
    /// ```
    /// # use std::time::{Duration, Instant};
    /// # use atomos_testkit::watched::Growth;
    /// # use atomos_testkit::timeout::{Deadline, Timeout};
    /// let _waited = |growth: &mut Growth| growth.awaited(Deadline::after(Timeout::Answer));
    /// ```
    ///
    /// and the same with a bare instant in its place does not:
    ///
    /// ```compile_fail
    /// # use std::time::{Duration, Instant};
    /// # use atomos_testkit::watched::Growth;
    /// # use atomos_testkit::timeout::{Deadline, Timeout};
    /// let _waited = |growth: &mut Growth| growth.awaited(Instant::now());
    /// ```
    ///
    /// # Panics
    ///
    /// Where the kernel refuses the wait.
    pub fn awaited(&mut self, deadline: Deadline) -> bool {
        self.awaited_by(deadline.instant())
    }

    /// [`Growth::awaited`] by any instant: the kit's waits that share one
    /// deadline with a wait of their own on the same instant, and its tests,
    /// which show a deadline that has passed, which no category is.
    pub(crate) fn awaited_by(&mut self, deadline: Instant) -> bool {
        if self.ended {
            return false;
        }
        let (ready, writer_ended) = crate::polled::within_by(deadline, |left| {
            let watch = PollFd::new(&self.watch, PollFlags::IN);
            match &self.writer {
                None => poll(&mut [watch], Some(left)).map(|ready| (ready, false)),
                Some(writer) => {
                    let mut descriptors = [watch, PollFd::new(writer, PollFlags::IN)];
                    let ready = poll(&mut descriptors, Some(left))?;
                    Ok((ready, !descriptors[1].revents().is_empty()))
                }
            }
        })
        .expect("the file's growth waited for");
        if ready == 0 {
            return false;
        }
        if writer_ended {
            self.writer = None;
            self.ended = true;
        }
        drained(&self.watch);
        if !self.watching {
            self.watching = self.file_watched();
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use atomos_syscall::fs::inotify::WatchFlags;
    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use super::{
        Growth, Openings, Watch, made, made_by, made_with_parents, made_with_parents_by, until,
        until_by,
    };
    use crate::timeout::{Deadline, Timeout};

    /// State transitions, oracle `inotify(7)`: a state that holds at the
    /// first look is not waited for; one a thread makes after the watch
    /// wakes the wait by its change; one nothing makes is given up on at its
    /// bound; a directory that is gone is looked at once.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_state_is_looked_at_again_as_its_directory_changes() {
        let directory =
            crate::shallow::directory("watched").expect("a directory of the test's own");
        let at = directory.path().to_owned();
        let file = at.join("written");
        assert!(until_by(
            &at,
            WatchFlags::CLOSE_WRITE,
            Duration::ZERO,
            || true
        ));
        assert!(!until_by(
            &at,
            WatchFlags::CLOSE_WRITE,
            Duration::ZERO,
            || file.exists()
        ));
        // The file is written only once the first look has not found it,
        // so that the wait is woken by the change, not by the first look.
        let mut looks = 0;
        let mut writer = None;
        assert!(until(&at, WatchFlags::CLOSE_WRITE, Timeout::Answer, || {
            looks += 1;
            if looks == 1 {
                let writing = file.clone();
                writer = Some(std::thread::spawn(move || {
                    std::fs::write(writing, "x").expect("written");
                }));
                return false;
            }
            file.exists()
        }));
        writer.expect("started").join().expect("the writer ended");
        assert!(looks >= 2, "looked at again after the change: {looks}");
        let gone = at.join("gone");
        assert!(!until(&gone, WatchFlags::CREATE, Timeout::Answer, || false));
        assert!(until(&gone, WatchFlags::CREATE, Timeout::Answer, || true));
    }

    /// Decision table, oracle `inotify(7)`: a file another thread creates
    /// and one it moves in are each found made; a name nothing makes is
    /// not, at its bound.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_file_created_or_moved_in_is_found_made() {
        let directory = crate::shallow::directory("made").expect("a directory of the test's own");
        let at = directory.path().to_owned();
        let created = at.join("created");
        let target = created.clone();
        let creator = std::thread::spawn(move || std::fs::write(target, "x"));
        assert!(made(&created, Timeout::Answer));
        creator.join().expect("ended").expect("created");
        let aside = at.join("aside");
        std::fs::write(&aside, "x").expect("written aside");
        let arrived = at.join("moved");
        let destination = arrived.clone();
        let renaming = std::thread::spawn(move || {
            moved(
                Name::path(&aside),
                Name::path(&destination),
                Existing::Replaced,
            )
        });
        assert!(made(&arrived, Timeout::Answer));
        renaming.join().expect("ended").expect("moved in");
        assert!(!made_by(&at.join("never"), Duration::ZERO));
    }

    /// Verifies: STD-TEST-12. Technique: fault-injection. Oracle:
    /// specification. A read the kernel refuses for anything but having
    /// nothing more to tell -- a descriptor that is no inotify's, a
    /// directory's, `EISDIR` -- stops the test, named, never waited out as
    /// an opening not yet told.
    #[test]
    #[should_panic(expected = "the file's openings read")]
    fn a_read_the_kernel_refuses_is_said_not_waited_out() {
        let directory =
            crate::shallow::directory("refused").expect("a directory of the test's own");
        let mut openings = Openings {
            watch: std::fs::File::open(directory.path())
                .expect("the directory opened")
                .into(),
            told: 0,
        };
        openings.reached_by(1, Duration::ZERO);
    }

    /// Verifies: STD-TEST-12. Technique: state-transition. Oracle: specification.
    /// `inotify(7)`: an opening before the watch is not counted, and a count
    /// not reached is given up on at its bound; each opening after the watch
    /// is counted, whichever thread opens the file, each read before the
    /// next.
    #[test]
    fn a_file_s_openings_are_counted_from_its_watch() {
        let directory =
            crate::shallow::directory("openings").expect("a directory of the test's own");
        let file = directory.path().join("lock");
        std::fs::write(&file, "").expect("made");
        drop(std::fs::File::open(&file).expect("opened before the watch"));
        let mut openings = Openings::of(&file);
        assert!(!openings.reached_by(1, Duration::ZERO), "not counted");
        let opener = file.clone();
        let opening = std::thread::spawn(move || std::fs::File::open(opener));
        assert!(openings.reached(1, Timeout::Answer));
        opening
            .join()
            .expect("ended")
            .expect("opened by another thread");
        drop(std::fs::File::open(&file).expect("opened again"));
        assert!(openings.reached(2, Timeout::Answer));
    }

    /// State transitions, oracle `inotify(7)`: a file whose directories
    /// another thread makes one after another is found made -- which of
    /// the maker's steps come before the wait's first look and which while
    /// it waits is the scheduler's, and either way the answer is the same;
    /// one already there is found at once; one beneath a directory nothing
    /// makes is not, at its bound.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_file_is_found_made_with_the_directories_made_on_its_way() {
        let directory =
            crate::shallow::directory("parents").expect("a directory of the test's own");
        let at = directory.path().to_owned();
        let file = at.join("one").join("two").join("written");
        let target = file.clone();
        let maker = std::thread::spawn(move || {
            let parent = target.parent().expect("a parent");
            std::fs::create_dir_all(parent)?;
            std::fs::write(&target, "x")
        });
        assert!(made_with_parents(&file, Timeout::Answer));
        maker.join().expect("ended").expect("made");
        assert!(
            made_with_parents_by(&file, Duration::ZERO),
            "there: at once"
        );
        assert!(!made_with_parents_by(
            &at.join("never").join("written"),
            Duration::ZERO
        ));
    }

    /// State transitions of a watch, oracle `inotify(7)`: with nothing
    /// done, a wait ends at its bound, false; a read of the file another
    /// thread ends wakes it; what it said is not said twice; a path that is
    /// gone is no watch.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_read_ended_wakes_a_watch_made_before_it() {
        let directory = crate::shallow::directory("watch").expect("a directory of the test's own");
        let file = directory.path().join("sockets");
        std::fs::write(&file, "header\n").expect("written");
        let watch = Watch::on(&file, WatchFlags::CLOSE_NOWRITE).expect("the file is there");
        assert!(!watch.awaited_by(Instant::now()), "nothing read yet");
        let reading = file.clone();
        let reader = std::thread::spawn(move || std::fs::read_to_string(reading));
        assert!(
            watch.awaited(Deadline::after(Timeout::Answer)),
            "woken by the read's end"
        );
        assert_eq!(
            reader.join().expect("the reader ended").expect("read"),
            "header\n"
        );
        assert!(!watch.awaited_by(Instant::now()), "said once");
        assert!(Watch::on(&directory.path().join("gone"), WatchFlags::CLOSE_NOWRITE).is_none());
    }

    /// State transitions of a file's growth, oracle `inotify(7)`: a file
    /// not made yet wakes the wait as it is made, and its writes from then
    /// each wake it; with nothing written the wait ends at its bound,
    /// false. Each write is made by another thread only once the wait
    /// before it has begun to block, so that the write, not a look, wakes it.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_file_s_growth_wakes_its_wait_from_its_making_on() {
        let directory = crate::shallow::directory("growth").expect("a directory of the test's own");
        let file = directory.path().join("serial.log");
        // Where the file is made whole before it is moved in, made before
        // the watch: nothing done in it is an event of the watched one's.
        let aside = directory.path().join("aside");
        std::fs::create_dir(&aside).expect("a directory aside");
        let mut growth = Growth::watched(&file, None);
        let bound = || Deadline::after(Timeout::Answer);
        assert!(
            !growth.awaited_by(Instant::now()),
            "nothing written: false at the bound"
        );
        let (begun, waiting) = std::sync::mpsc::channel::<()>();
        let written = file.clone();
        let writer = std::thread::spawn(move || {
            waiting.recv().expect("the wait begun");
            // Made whole and moved in: its making is one event, and no
            // write to it the watch could see later.
            let whole = aside.join("serial.log");
            std::fs::write(&whole, "made\n").expect("made aside");
            atomos_syscall_process::replacement::moved(
                atomos_syscall_process::replacement::Name::path(&whole),
                atomos_syscall_process::replacement::Name::path(&written),
                atomos_syscall_process::replacement::Existing::Refused,
            )
            .expect("moved in");
            waiting.recv().expect("the second wait begun");
            let mut appended = std::fs::OpenOptions::new()
                .append(true)
                .open(&written)
                .expect("opened");
            std::io::Write::write_all(&mut appended, b"grown\n").expect("grown");
        });
        begun.send(()).expect("the writer waits");
        assert!(growth.awaited(bound()), "woken by the file's making");
        begun.send(()).expect("the writer waits");
        assert!(growth.awaited(bound()), "woken by the write");
        writer.join().expect("the writer ended");
        assert_eq!(
            std::fs::read_to_string(&file).expect("the file"),
            "made\ngrown\n"
        );
        assert!(!growth.awaited_by(Instant::now()), "nothing more written");
    }

    /// State transitions of the writer, oracle `pidfd_open(2)`: its end
    /// wakes the wait once, for a last look, and every wait after it
    /// answers false at once; a writer gone before the watch has ended
    /// already, and no wait blocks.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_writer_s_end_wakes_the_wait_once_and_no_wait_after_it_blocks() {
        let directory = crate::shallow::directory("ended").expect("a directory of the test's own");
        let file = directory.path().join("serial.log");
        std::fs::write(&file, "").expect("made");
        let mut child = crate::run::command("cat")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("cat runs");
        let mut growth = Growth::watched(&file, Some(child.id()));
        assert!(!growth.awaited_by(Instant::now()), "cat waits on its input");
        drop(child.stdin.take());
        assert!(
            growth.awaited(Deadline::after(Timeout::Answer)),
            "woken by the writer's end"
        );
        let far = Deadline::after(Timeout::Answer);
        assert!(!growth.awaited(far), "ended: nothing more");
        assert!(!far.passed(), "answered at once, not at the bound");
        assert!(
            crate::run::reaped(&mut child, crate::timeout::Timeout::Answer)
                .expect("cat ended")
                .success()
        );
        let mut gone = Growth::watched(&file, Some(child.id()));
        assert!(!gone.awaited(far), "a reaped writer has ended");
        assert!(!far.passed(), "answered at once, not at the bound");
        let mut none = Growth::watched(&file, Some(u32::MAX));
        assert!(!none.awaited(far), "no process has that ID");
    }
}
