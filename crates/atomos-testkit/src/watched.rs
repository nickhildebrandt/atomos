// SPDX-License-Identifier: Apache-2.0

//! A state of the file system a test waits for -- a file written, a name
//! taken away, a question put in place -- looked at again each time the
//! one watch of the file system, atomos-event-loop's [`FileWatch`] (roadmap
//! M22.622), tells a change in its directory, never after a pause
//! (CONTRIBUTING.md §5d rule 44); and a file another thread or process
//! reaches -- a lock it asks for -- counted by the kernel's word that it was
//! opened ([`Openings`]), which the one watch does not tell yet: an
//! inotify instance of its own, granted by ci/owners.tsv until 03-watchkinds'
//! access watch.
//!
//! The directory is watched before the first look, so that a change made
//! between a look and the wait is said all the same; what the watch tells
//! is set aside unread, since the next look is what tells. Any change of a
//! name in the directory, or of a file's contents or metadata, has the
//! state looked at again. A directory that cannot be watched because it is
//! gone, or that goes while it is watched, has nothing left to change in
//! it: the state is looked at once more, and not waited for.
//!
//! A file another process writes as a test reads it -- a server's log, a
//! name a process it killed tells -- is waited on by the same watch, its
//! file's ([`until_written`]), beside the writer's end, after which nothing
//! more is written: its pidfd, on the same loop.

#![expect(
    clippy::disallowed_types,
    reason = "Openings watches one file's openings (IN_OPEN), its mask named until 03-watchkinds' access watch takes it onto atomos-event-loop's FileWatch (ci/owners.tsv, roadmap M22.622)"
)]

use std::convert::Infallible;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::process::Child;
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_event_loop::{Error, EventLoop, FileChange, FileWatch, Generic, PostAction};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::fs::inotify::{self, CreateFlags, EventFlags, WatchFlags};
use atomos_syscall::process::{PidfdFlags, pidfd_ended, pidfd_open};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;

/// Whether `holds` holds within `within`: looked at once, and again each
/// time the watch of `directory` tells a change in it.
///
/// # Panics
///
/// Where the watch is refused -- but for a directory that is gone -- or
/// the wait: what a test cannot go on from.
pub fn until(directory: &Path, within: Duration, mut holds: impl FnMut() -> bool) -> bool {
    let watch = match FileWatch::directory(directory) {
        Err(Error::Kernel {
            errno: Errno::NOENT,
            ..
        }) => return holds(),
        watched => watched.expect("the directory watched"),
    };
    let mut changes = EventLoop::<bool>::new().expect("a loop to wait on");
    changes
        .handle()
        .insert_source(watch, |change, ended: &mut bool| {
            *ended |= change == FileChange::Ended;
        })
        .expect("the directory's watch waited on");
    let deadline = Instant::now() + within;
    let mut ended = false;
    while !holds() {
        let left = deadline.saturating_duration_since(Instant::now());
        if ended || left.is_zero() {
            return false;
        }
        changes
            .dispatch(Some(left), &mut ended)
            .expect("the directory's changes waited for");
    }
    true
}

/// Whether `holds` holds within `within`: looked at once, and again each
/// time the watch of the file at `path` tells a change to it -- a file
/// made at its name, its contents written ([`FileWatch::file`]) -- or the
/// process `writer` ends, where one is named: the process whose word in the
/// file is waited for, after whose end nothing more comes, looked at once
/// more then and not waited for. Its end is told by its pidfd on the same
/// loop as the watch ([`crate::processes::Followed`]).
///
/// # Panics
///
/// Where the watch is refused -- but for a directory that is gone -- or
/// the writer's pidfd -- but for a writer that has ended -- or the wait:
/// what a test cannot go on from.
pub fn until_written(
    path: &Path,
    writer: Option<u32>,
    within: Duration,
    mut holds: impl FnMut() -> bool,
) -> bool {
    let watch = match FileWatch::file(path) {
        Err(Error::Kernel {
            errno: Errno::NOENT,
            ..
        }) => return holds(),
        watched => watched.expect("the file watched"),
    };
    let mut changes = EventLoop::<bool>::new().expect("a loop to wait on");
    changes
        .handle()
        .insert_source(watch, |change, ended: &mut bool| {
            *ended |= change == FileChange::Ended;
        })
        .expect("the file's watch waited on");
    // Taken after the watch, so that a write before its end is told.
    let mut ended = false;
    if let Some(writer) = writer {
        match crate::processes::Followed::of(writer)
            .expect("the writer's pidfd")
            .descriptor()
        {
            Some(pidfd) => {
                changes
                    .handle()
                    .insert_source(
                        Generic::<_, std::io::Error>::new(pidfd),
                        |_, ended: &mut bool| {
                            *ended = true;
                            Ok(PostAction::Remove)
                        },
                    )
                    .expect("the writer's end waited on");
            }
            None => ended = true,
        }
    }
    let deadline = Instant::now() + within;
    while !holds() {
        let left = deadline.saturating_duration_since(Instant::now());
        if ended || left.is_zero() {
            return false;
        }
        changes
            .dispatch(Some(left), &mut ended)
            .expect("the file's changes waited for");
    }
    true
}

/// Whether a file is at `path` within `within`: looked for once, and again
/// each time the watch of its directory tells a change in it.
///
/// # Panics
///
/// As [`until`]; and where `path` names nothing in a directory.
#[must_use]
pub fn made(path: &Path, within: Duration) -> bool {
    let directory = path.parent().expect("a path in a directory");
    until(directory, within, || path.exists())
}

/// The openings of one file, told by the kernel from the moment it is
/// watched (`inotify(7)`'s `IN_OPEN`, whoever opens it): what a test waits
/// on where another thread or process is to reach the file -- a lock it asks
/// for, held by the test -- before the test goes on, never a pause after
/// which it is assumed to have. Its closings are watched too, and not
/// counted: the kernel tells two events in a row as one where the first was
/// not read yet (`inotify(7)`, "if successive output inotify events
/// produced on the inotify file descriptor are identical ..., then they are
/// coalesced"), so two openings with a closing between are told as two, as
/// a lock tried and let go and tried again opens it; two openings with none
/// between, the first not read yet, are still told as one.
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
        #[expect(
            clippy::disallowed_methods,
            reason = "one file's openings (IN_OPEN) by an inotify instance of its own, granted until 03-watchkinds' access watch takes it onto atomos-event-loop's FileWatch (ci/owners.tsv, roadmap M22.622)"
        )]
        let watch = inotify::init(CreateFlags::NONBLOCK).expect("an inotify descriptor");
        inotify::add_watch(
            &watch,
            path,
            WatchFlags::OPEN | WatchFlags::CLOSE_WRITE | WatchFlags::CLOSE_NOWRITE,
        )
        .expect("the file watched");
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
    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted until 03-watchkinds takes it onto atomos-event-loop's FileWatch, by 2027-03-26 (ci/owners.tsv, decision 0149)"
    )]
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
        let mut opened = 0;
        inotify::drained(&self.watch, |event| {
            if event.mask.contains(EventFlags::OPEN) {
                opened += 1;
            }
        })
        .expect("the file's openings read");
        self.told += opened;
    }
}

/// Whether a file is at `path` within `within`, its directories made first
/// where they are not there yet: each name missing on the way, from the
/// one nearest the root, waited for as [`made`] waits -- a directory not
/// made yet can be watched for nothing.
///
/// # Panics
///
/// As [`made`].
#[must_use]
pub fn made_with_parents(path: &Path, within: Duration) -> bool {
    let deadline = Instant::now() + within;
    let missing: Vec<&Path> = path.ancestors().take_while(|at| !at.exists()).collect();
    missing
        .into_iter()
        .rev()
        .all(|at| made(at, deadline.saturating_duration_since(Instant::now())))
}

/// What became of a wait for a file a process is to make ([`made_by`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Making {
    /// The file is there.
    Made,
    /// The process ended, and the file is not there.
    Ended,
    /// Neither, within the bound.
    Overrun,
}

/// Whether `process` -- a child of the test's, not yet waited for -- made a
/// file at `path` before it ended, within `within`: looked for once, and
/// again each time the watch of its directory tells a change in it -- a
/// name created there, or moved in -- or the process ended, its descriptor
/// (`pidfd_open(2)`) readable, and once more at the bound. Each look asks
/// the process's end first, so that a file made before the end is made. A
/// server that makes its socket's name only once it listens -- OpenSSH's
/// connection master links its socket into place after `listen(2)` -- is
/// waited for so, and one that gives up first is told at once, never at the
/// bound.
///
/// # Panics
///
/// As [`until`]; where `path` names nothing in a directory; and where the
/// kernel gives no descriptor of the process -- one already waited for, of
/// no ID any more -- or refuses the wait: what a test cannot go on from.
#[must_use]
pub fn made_by(path: &Path, process: &Child, within: Duration) -> Making {
    let directory = path.parent().expect("a path in a directory");
    let watch = FileWatch::directory(directory).expect("the directory watched");
    let pid = Pid::from_child(process.id()).expect("a child's ID is a process's");
    let ended_descriptor =
        Rc::new(pidfd_open(pid, PidfdFlags::empty()).expect("a descriptor of the process"));
    let mut changes = EventLoop::<()>::new().expect("a loop to wait on");
    let handle = changes.handle();
    handle
        .insert_source(watch, |_, (): &mut ()| {})
        .expect("the directory's watch waited on");
    handle
        .insert_source(
            Generic::<_, Infallible>::new(Rc::clone(&ended_descriptor)),
            |_, (): &mut ()| Ok(PostAction::Continue),
        )
        .expect("the process's end waited on");
    let deadline = Instant::now() + within;
    loop {
        // The end asked before the file is looked for: a file made before
        // the process ended is there by the look.
        let ended = pidfd_ended(&*ended_descriptor).expect("the process's end asked");
        if path.exists() {
            return Making::Made;
        }
        if ended {
            return Making::Ended;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Making::Overrun;
        }
        changes
            .dispatch(Some(left), &mut ())
            .expect("the directory's changes and the process's end waited for");
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use super::{Making, Openings, made, made_by, made_with_parents, until, until_written};
    use crate::timeout::Timeout;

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
        assert!(until(&at, Duration::ZERO, || true));
        assert!(!until(&at, Duration::ZERO, || file.exists()));
        // The file is written only once the first look has not found it,
        // so that the wait is woken by the change, not by the first look.
        let mut looks = 0;
        let mut writer = None;
        assert!(until(&at, Timeout::Answer.duration(), || {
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
        assert!(!until(&gone, Timeout::Answer.duration(), || false));
        assert!(until(&gone, Timeout::Answer.duration(), || true));
    }

    /// State transitions of a file another writes, oracle `inotify(7)`: a
    /// file made at its name after the watch wakes the wait, and so does a
    /// write to it; with nothing written the wait ends at its bound, false;
    /// a directory that is gone is looked at once.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_file_made_or_written_after_its_watch_wakes_the_wait() {
        let directory =
            crate::shallow::directory("written").expect("a directory of the test's own");
        let file = directory.path().join("kea.out");
        let said = || std::fs::read_to_string(&file).unwrap_or_default();
        assert!(!until_written(&file, None, Duration::ZERO, || said().contains("STARTED")));
        for (written, word) in [("made\n", "made"), ("made\nSTARTED\n", "STARTED")] {
            let mut looks = 0;
            let mut writer = None;
            assert!(until_written(
                &file,
                None,
                Timeout::Answer.duration(),
                || {
                    looks += 1;
                    if looks == 1 {
                        let writing = file.clone();
                        writer = Some(std::thread::spawn(move || {
                            std::fs::write(writing, written).expect("written");
                        }));
                        return false;
                    }
                    said().contains(word)
                }
            ));
            writer.expect("started").join().expect("the writer ended");
            assert!(looks >= 2, "looked at again after the write: {looks}");
        }
        let gone = directory.path().join("gone").join("kea.out");
        assert!(!until_written(
            &gone,
            None,
            Timeout::Answer.duration(),
            || false
        ));
    }

    /// State transitions of the writer, oracle `pidfd_open(2)`: its end
    /// ends the wait after a last look, long before its bound, false; a
    /// writer reaped before the wait has ended already, and is looked for
    /// once.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_writer_s_end_ends_the_wait_after_a_last_look() {
        let directory = crate::shallow::directory("writer").expect("a directory of the test's own");
        let file = directory.path().join("told");
        let mut child = crate::run::command("cat")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("cat runs");
        let mut input = child.stdin.take();
        let mut looks = 0;
        let began = std::time::Instant::now();
        assert!(!until_written(
            &file,
            Some(child.id()),
            Timeout::Answer.duration(),
            || {
                looks += 1;
                // Its input closed after the first look: it ends, writing nothing.
                drop(input.take());
                false
            }
        ));
        assert!(
            began.elapsed() < Timeout::Answer.duration(),
            "ended by its end"
        );
        assert!(looks >= 2, "looked at once more after its end: {looks}");
        assert!(child.wait().expect("cat ended").success());
        let mut looks = 0;
        assert!(!until_written(
            &file,
            Some(child.id()),
            Timeout::Answer.duration(),
            || {
                looks += 1;
                false
            }
        ));
        assert_eq!(looks, 1, "a reaped writer is looked for once");
    }

    /// State transition, oracle `inotify(7)`'s `IN_DELETE_SELF`, told by
    /// the watch as its end: a directory removed while the wait watches it
    /// is looked at once more and not waited for to the bound.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_directory_that_goes_while_it_is_watched_ends_the_wait() {
        let directory = crate::shallow::directory("ending").expect("a directory of the test's own");
        let doomed = directory.path().join("doomed");
        std::fs::create_dir(&doomed).expect("made");
        let mut looks = 0;
        let mut remover = None;
        let began = std::time::Instant::now();
        let held = until(&doomed, Timeout::Answer.duration(), || {
            looks += 1;
            if looks == 1 {
                let removing = doomed.clone();
                remover = Some(std::thread::spawn(move || std::fs::remove_dir(removing)));
            }
            false
        });
        remover
            .expect("started")
            .join()
            .expect("ended")
            .expect("removed");
        assert!(!held);
        assert!(
            looks >= 2,
            "looked at once more as the directory went: {looks}"
        );
        assert!(
            began.elapsed() < Timeout::Answer.duration(),
            "ended by its end"
        );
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

    /// Verifies: STD-TEST-12. Technique: state-transition. Oracle:
    /// specification. `inotify(7)`: a file whose directories another thread
    /// makes one after another is found made -- which of the maker's steps
    /// come before the wait's first look and which while it waits is the
    /// scheduler's, and either way the answer is the same; one already there
    /// is found at once; one beneath a directory nothing makes is not, at
    /// its bound.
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
        assert!(made_with_parents(&file, Timeout::Answer.duration()));
        maker.join().expect("ended").expect("made");
        assert!(made_with_parents(&file, Duration::ZERO), "there: at once");
        assert!(!made_with_parents(
            &at.join("never").join("written"),
            Duration::ZERO
        ));
    }

    /// Decision table, oracle `pidfd_open(2)` and `inotify(7)`: a process
    /// that makes the file and then ends has made it; one that ends without
    /// it is told ended -- at its end: an overrun is the bound's answer --
    /// and one that neither makes it nor ends is given up on at its bound,
    /// and runs on.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_file_a_process_makes_is_told_from_the_process_s_end() {
        let directory =
            crate::shallow::directory("made-by").expect("a directory of the test's own");
        let at = directory.path().to_owned();
        let socket = at.join("socket");
        let mut maker = crate::run::command("touch")
            .arg(&socket)
            .spawn()
            .expect("touch starts");
        assert_eq!(
            made_by(&socket, &maker, Timeout::Answer.duration()),
            Making::Made
        );
        assert!(maker.wait().expect("touch ends").success());
        let never = at.join("never");
        let mut quitter = crate::run::command("true").spawn().expect("true starts");
        assert_eq!(
            made_by(&never, &quitter, Timeout::Answer.duration()),
            Making::Ended
        );
        assert!(quitter.wait().expect("true ends").success());
        let mut waiter = crate::run::command("cat")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .expect("cat starts");
        assert_eq!(made_by(&never, &waiter, Duration::ZERO), Making::Overrun);
        assert_eq!(waiter.try_wait().expect("asked"), None, "it runs on");
        drop(waiter.stdin.take());
        assert!(waiter.wait().expect("cat ends").success());
    }

    /// State transitions, oracle `inotify(7)` and `pidfd_open(2)`: a file
    /// made, and an end, that come after the first look -- each process
    /// waits for its standard input to end, which a thread ends once it is
    /// started, and then starts a program of its own -- are each told by
    /// the kernel's word, not by a look at the bound.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_file_made_or_an_end_after_the_first_look_wakes_the_wait() {
        let directory =
            crate::shallow::directory("made-later").expect("a directory of the test's own");
        let at = directory.path().to_owned();
        let later = at.join("later");
        for (program, path, wanted) in [
            ("touch", later.clone(), Making::Made),
            ("true", at.join("never"), Making::Ended),
        ] {
            let mut waiting = crate::run::command("xargs")
                .arg(program)
                .arg(&later)
                .stdin(std::process::Stdio::piped())
                .spawn()
                .expect("xargs starts");
            let input = waiting.stdin.take();
            let ending = std::thread::spawn(move || drop(input));
            assert_eq!(
                made_by(&path, &waiting, Timeout::Answer.duration()),
                wanted,
                "{program}"
            );
            ending.join().expect("its input ended");
            assert!(waiting.wait().expect("xargs ends").success());
        }
    }
}
