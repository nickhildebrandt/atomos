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

use crate::timeout::Deadline;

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
    within: Duration,
    mut holds: impl FnMut() -> bool,
) -> bool {
    let Some(watch) = Watch::on(directory, changes) else {
        return holds();
    };
    let deadline = Instant::now() + within;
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

    /// [`Watch::awaited`] by any instant: the kit's waits that share one
    /// deadline, and its tests, which show a deadline that has passed,
    /// which no category is.
    #[must_use]
    pub(crate) fn awaited_by(&self, deadline: Instant) -> bool {
        let said = crate::polled::within(deadline, |left| {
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
pub fn made(path: &Path, within: Duration) -> bool {
    let directory = path.parent().expect("a path in a directory");
    made_in(directory, within, || path.exists())
}

/// Whether `holds` holds within `within`: looked at once, and again each
/// time the kernel says a name was made in `directory` -- created there,
/// or moved in: a wait for one of several files, or for any of a kind.
///
/// # Panics
///
/// As [`until`].
#[must_use]
pub fn made_in(directory: &Path, within: Duration, holds: impl FnMut() -> bool) -> bool {
    until(
        directory,
        WatchFlags::CREATE | WatchFlags::MOVED_TO,
        within,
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
    /// # Panics
    ///
    /// Where the kernel refuses the wait or the read: what a test cannot go
    /// on from.
    pub fn reached(&mut self, count: usize, within: Duration) -> bool {
        let deadline = Instant::now() + within;
        loop {
            self.read();
            if self.told >= count {
                return true;
            }
            let said = crate::polled::within(deadline, |left| {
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
    /// The inotify descriptor: the files' directories, and each file once
    /// made.
    watch: OwnedFd,
    /// The files, each with whether it is watched itself yet.
    files: Vec<(PathBuf, bool)>,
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
        Self::watched_all(&[file], writer)
    }

    /// The growth of each of `files` one writer writes -- a machine's
    /// serial lines and its daemon's transcript, all QEMU's -- watched from
    /// now, a write to any of them waking the one wait; and `writer`'s end,
    /// as [`Self::watched`].
    ///
    /// # Panics
    ///
    /// As [`Self::watched`], for each of `files`.
    #[must_use]
    pub fn watched_all(files: &[&Path], writer: Option<u32>) -> Self {
        let watch = inotify::init(CreateFlags::NONBLOCK).expect("an inotify descriptor");
        // A directory that is not there makes no file: one of its files
        // never wakes the wait.
        for file in files {
            match inotify::add_watch(
                &watch,
                file.parent().expect("a file in a directory"),
                WatchFlags::CREATE | WatchFlags::MOVED_TO,
            ) {
                Err(Errno::NOENT) => {}
                watched => {
                    watched.expect("the file's directory watched");
                }
            }
        }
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
            files: files
                .iter()
                .map(|file| (file.to_path_buf(), false))
                .collect(),
            writer,
            ended,
        };
        growth.files_watched();
        growth
    }

    /// Each file not watched yet watched where it is made now, its writes
    /// watched from now.
    fn files_watched(&mut self) {
        for (file, watching) in &mut self.files {
            if !*watching {
                *watching =
                    match inotify::add_watch(&self.watch, file.as_path(), WatchFlags::MODIFY) {
                        Err(Errno::NOENT) => false,
                        watched => watched.map(|_| true).expect("the file watched"),
                    };
            }
        }
    }

    /// Whether a file was written to or made, or its writer ended, by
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
        let (ready, writer_ended) = crate::polled::within(deadline, |left| {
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
        self.files_watched();
        true
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use atomos_syscall::fs::inotify::WatchFlags;
    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use super::{Growth, Openings, Watch, made, until};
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
        assert!(until(&at, WatchFlags::CLOSE_WRITE, Duration::ZERO, || true));
        assert!(!until(&at, WatchFlags::CLOSE_WRITE, Duration::ZERO, || {
            file.exists()
        }));
        // The file is written only once the first look has not found it,
        // so that the wait is woken by the change, not by the first look.
        let mut looks = 0;
        let mut writer = None;
        assert!(until(
            &at,
            WatchFlags::CLOSE_WRITE,
            Timeout::Answer.duration(),
            || {
                looks += 1;
                if looks == 1 {
                    let writing = file.clone();
                    writer = Some(std::thread::spawn(move || {
                        std::fs::write(writing, "x").expect("written");
                    }));
                    return false;
                }
                file.exists()
            }
        ));
        writer.expect("started").join().expect("the writer ended");
        assert!(looks >= 2, "looked at again after the change: {looks}");
        let gone = at.join("gone");
        assert!(!until(
            &gone,
            WatchFlags::CREATE,
            Timeout::Answer.duration(),
            || false
        ));
        assert!(until(
            &gone,
            WatchFlags::CREATE,
            Timeout::Answer.duration(),
            || true
        ));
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
        assert!(made(&created, Timeout::Answer.duration()));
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
        assert!(made(&arrived, Timeout::Answer.duration()));
        renaming.join().expect("ended").expect("moved in");
        assert!(!made(&at.join("never"), Duration::ZERO));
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
        openings.reached(1, Duration::ZERO);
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
        assert!(!openings.reached(1, Duration::ZERO), "not counted");
        let opener = file.clone();
        let opening = std::thread::spawn(move || std::fs::File::open(opener));
        assert!(openings.reached(1, Timeout::Answer.duration()));
        opening
            .join()
            .expect("ended")
            .expect("opened by another thread");
        drop(std::fs::File::open(&file).expect("opened again"));
        assert!(openings.reached(2, Timeout::Answer.duration()));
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
                .write(true)
                .open(&written)
                .and_then(|mut file| {
                    std::io::Seek::seek(&mut file, std::io::SeekFrom::End(0)).map(|_| file)
                })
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

    /// Equivalence partitioning of the files one growth watches, oracle
    /// `inotify(7)`: a write to either of two files wakes the one wait, the
    /// second made only after the watch; with nothing written, it ends at
    /// its bound, false.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_write_to_any_of_the_files_watched_wakes_the_one_wait() {
        let directory =
            crate::shallow::directory("growths").expect("a directory of the test's own");
        let serial = directory.path().join("serial.log");
        let transcript = directory.path().join("transcript");
        std::fs::write(&serial, "").expect("made");
        let mut growth = Growth::watched_all(&[&serial, &transcript], None);
        assert!(!growth.awaited_by(Instant::now()), "nothing written yet");
        std::fs::write(&transcript, "1 4 made\n").expect("made");
        assert!(
            growth.awaited(Deadline::after(Timeout::Answer)),
            "woken by the second file's making"
        );
        let mut appended = std::fs::OpenOptions::new()
            .write(true)
            .open(&serial)
            .and_then(|mut file| {
                std::io::Seek::seek(&mut file, std::io::SeekFrom::End(0)).map(|_| file)
            })
            .expect("opened");
        std::io::Write::write_all(&mut appended, b"booting\n").expect("written");
        assert!(
            growth.awaited(Deadline::after(Timeout::Answer)),
            "woken by the first file's write"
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
        assert!(child.wait().expect("cat ended").success());
        let mut gone = Growth::watched(&file, Some(child.id()));
        assert!(!gone.awaited(far), "a reaped writer has ended");
        assert!(!far.passed(), "answered at once, not at the bound");
        let mut none = Growth::watched(&file, Some(u32::MAX));
        assert!(!none.awaited(far), "no process has that ID");
    }
}
