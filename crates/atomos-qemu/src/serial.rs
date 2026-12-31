// SPDX-License-Identifier: Apache-2.0

//! A machine's serial line, followed as QEMU writes its log ([`Log`]): the
//! file held open, each read taking what was appended since the last, and
//! a wait that blocks until the log was written, QEMU ended or another the
//! wait listens to said something -- never a look again after a pause.
//!
//! ## The kernel's word, on the one loop
//!
//! A log's name is watched by atomos-event-loop's [`FileWatch`], the one
//! watch of the file system (decision 0149 as amended 2026-12-27), told
//! each write to it and each file given its name; QEMU's pidfd is ready to
//! read the moment QEMU ends (`pidfd_open(2)`). [`Log::until`] blocks in
//! one dispatch of a loop that holds them all -- the log's watch, the
//! watches of the logs followed beside it, QEMU's pidfd and the
//! descriptors it is told to listen to -- bounded by a deadline: the wait
//! of one machine's watch, which the launch's watch of several machines
//! at once widens to each one's logs and QEMU (`Log::until_any`). The watch
//! is made when the log is followed, before anything of it is read, so
//! that no write after a read goes unsaid: a write the last read took
//! already wakes the wait once more and finds nothing new, which is waited
//! past.
//!
//! ## Read on from where it was
//!
//! QEMU writes the log from its start on, which empties it; the side that
//! starts QEMU makes it empty first, so that a log followed from then on is
//! never cut under its reader: a read takes up where the last ended, and
//! what was read is kept, so that the whole is never read again. A file
//! given the log's name -- renamed over it, or removed and made again -- is
//! followed on from its start, what was read of the one before kept.
//! Its lines are made as each line ends ([`Log::lines`]): a line reaches
//! the log in more than one write -- a UART's, a byte at a time -- and one
//! read before its end is no line yet.
//!
//! Whether the machine halted ([`HALTED`], [`Log::halted`]) is read in each
//! line as it ends: its kernel's last line, after which it says nothing
//! more while QEMU goes on running it.

use std::borrow::Cow;
use std::convert::Infallible;
use std::fs::File;
use std::io::Read as _;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_event_loop::{EventLoop, FileChange, FileWatch, Generic, PostAction};

/// What ended a wait on a log ([`Log::until`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// The log, or one followed beside it, grew: what was appended is read.
    Grew,
    /// A QEMU waited on ended: what it wrote before it did is read, and
    /// nothing more is coming from it.
    Ended,
    /// Another the wait was told to listen to said something
    /// ([`Log::until`]'s `told`): what it said is read away, and what was
    /// appended to the logs meanwhile read too.
    Told,
    /// The deadline came first, nothing appended meanwhile.
    Deadline,
}

/// What Linux says last when the machine halts rather than powers off --
/// `systemctl halt`, or a unit's `FailureAction=halt` -- after which nothing
/// more is said and QEMU, not asked to end, goes on running it.
pub const HALTED: &str = "reboot: System halted";

/// A machine's serial line's log, followed as QEMU writes it.
#[derive(Debug)]
pub struct Log {
    /// The log.
    path: PathBuf,
    /// The file its name held when it was last opened.
    file: File,
    /// Its name watched, in a loop of its own since before anything of it
    /// was read: ready while its watch has something to tell.
    watch: EventLoop<Told>,
    /// Everything read from it so far.
    bytes: Vec<u8>,
    /// How many of [`Self::bytes`] are whole lines: up to the end of the
    /// last line ended.
    lines: usize,
    /// Whether its whole lines hold [`HALTED`].
    halted: bool,
}

/// What a log's watch told since it was last asked, beside what was
/// written to it, which a read takes whatever was told.
#[derive(Debug, Default)]
struct Told {
    /// Another file was given its name, or one was where there was none.
    replaced: bool,
    /// Changes may be missing among those told: the file its name holds is
    /// looked at again.
    lost: bool,
}

/// What woke a wait on a log ([`Log::until`]), besides the logs' watches,
/// which are asked after every wait.
#[derive(Debug, Default)]
struct Woken {
    /// A QEMU's pidfd was ready: that QEMU ended.
    ended: bool,
    /// Which of the descriptors the wait was told to listen to were ready.
    said: Vec<usize>,
}

impl Log {
    /// The log at `path`, followed: watched, opened and read as far as it
    /// is written now. QEMU's log is made before QEMU starts, so it is
    /// there to follow from the start.
    ///
    /// # Errors
    ///
    /// It is not there or cannot be read, or the kernel cannot watch it.
    pub fn followed(path: &Path) -> Result<Self, std::io::Error> {
        let watch = EventLoop::new().map_err(unwatched)?;
        Self::watched(&watch, path)?;
        let mut log = Self {
            path: path.to_owned(),
            file: File::open(path)?,
            watch,
            bytes: Vec::new(),
            lines: 0,
            halted: false,
        };
        log.read()?;
        Ok(log)
    }

    /// The name `path` watched by the loop `watch`: what it tells
    /// gathered, for the next look ([`Self::taken`]).
    ///
    /// # Errors
    ///
    /// The kernel cannot watch it.
    fn watched(watch: &EventLoop<Told>, path: &Path) -> Result<(), std::io::Error> {
        let file = FileWatch::file(path).map_err(unwatched)?;
        watch
            .handle()
            .insert_source(file, |change, told: &mut Told| match change {
                FileChange::Created(_) | FileChange::Replaced(_) => told.replaced = true,
                FileChange::Lost => told.lost = true,
                // A write is read whatever was told; a file renamed away
                // or removed is held open, read on as long as it grows;
                // reads are never asked of a file's watch.
                FileChange::Changed(_)
                | FileChange::MetadataChanged(_)
                | FileChange::ChangesDone(_)
                | FileChange::Moved { .. }
                | FileChange::Deleted(_)
                | FileChange::Read(_)
                | FileChange::Listed
                | FileChange::Ended => {}
            })
            .map_err(unwatched)?;
        Ok(())
    }

    /// Its path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// What was appended since the last read, taken in: whether it ended a
    /// line.
    ///
    /// # Errors
    ///
    /// The log cannot be read.
    pub fn read(&mut self) -> Result<bool, std::io::Error> {
        let before = self.bytes.len();
        self.file.read_to_end(&mut self.bytes)?;
        let Some(end) = self
            .appended(before)
            .iter()
            .rposition(|byte| *byte == b'\n')
        else {
            return Ok(false);
        };
        let end = before + end + 1;
        // Looked for from where the whole lines ended, less what of the
        // marker could lie before it: each byte is looked at about once.
        let from = self.lines.saturating_sub(HALTED.len());
        self.halted = self.halted
            || self.bytes[from..end]
                .windows(HALTED.len())
                .any(|window| window == HALTED.as_bytes());
        self.lines = end;
        Ok(true)
    }

    /// What its watch told since it was last asked, taken in, without a
    /// wait: what was appended read, and a file given its name since read
    /// from its start on, after the rest of the one before.
    ///
    /// # Errors
    ///
    /// What the watch could not read, or the log cannot be read.
    fn taken(&mut self) -> Result<(), std::io::Error> {
        let mut told = Told::default();
        self.watch
            .dispatch(Some(Duration::ZERO), &mut told)
            .map_err(unwatched)?;
        self.read()?;
        if (told.replaced || told.lost) && self.reopened(told.replaced)? {
            self.read()?;
        }
        Ok(())
    }

    /// The file its name holds now opened in the place of the one held,
    /// where it is another -- `replaced` where its watch said so, or else
    /// where it is not the same file: whether it is. A name that holds no
    /// file keeps the one held.
    ///
    /// # Errors
    ///
    /// The file its name holds cannot be opened or looked at.
    fn reopened(&mut self, replaced: bool) -> Result<bool, std::io::Error> {
        use std::os::unix::fs::MetadataExt as _;

        let file = match File::open(&self.path) {
            Ok(file) => file,
            Err(missing) if missing.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        if !replaced {
            let (held, named) = (self.file.metadata()?, file.metadata()?);
            if (held.dev(), held.ino()) == (named.dev(), named.ino()) {
                return Ok(false);
            }
        }
        self.file = file;
        Ok(true)
    }

    /// Until the log or one of `beside` grows, `qemu` -- QEMU's pidfd --
    /// ends, one of `told` says something, or `deadline` comes, whichever
    /// is first, blocked in one dispatch of a loop on them all: what was
    /// appended to each log meanwhile read, and which ended it. Each of
    /// `beside` is another log of the machine's followed on -- its daemon's
    /// transcript. Each of `told` is a descriptor that is readable once
    /// something happened that the caller would look at the log for again
    /// -- a counter (`eventfd(2)`) or a socket of datagrams, set not to
    /// block -- and is read away here until nothing is left, so that it
    /// says the same once.
    ///
    /// # Errors
    ///
    /// What the kernel answered to the wait -- `epoll(7)` refuses a regular
    /// file or a directory among `told` -- to a read of a watch or of one of
    /// `told`, or a log cannot be read.
    pub fn until(
        &mut self,
        beside: &mut [&mut Log],
        qemu: impl AsFd,
        told: &[BorrowedFd<'_>],
        deadline: Instant,
    ) -> Result<Ending, std::io::Error> {
        let mut logs: Vec<&mut Log> = std::iter::once(self)
            .chain(beside.iter_mut().map(|log| &mut **log))
            .collect();
        Self::until_any(&mut logs, &[qemu.as_fd()], told, deadline)
    }

    /// [`Self::until`] of several machines at once -- the launch's watch of
    /// them ([`crate::launch::Launched::watch_over`]): until one of `logs`
    /// grows, one of `qemus` -- each a QEMU's pidfd -- ends, one of `told`
    /// says something, or `deadline` comes, in one dispatch of one loop on
    /// them all. With no log and no QEMU -- a watch begun before the
    /// machines it is for have started -- until one of `told` says
    /// something, or `deadline` comes.
    ///
    /// # Errors
    ///
    /// As [`Self::until`].
    pub(crate) fn until_any(
        logs: &mut [&mut Log],
        qemus: &[BorrowedFd<'_>],
        told: &[BorrowedFd<'_>],
        deadline: Instant,
    ) -> Result<Ending, std::io::Error> {
        let mut wait = EventLoop::<Woken>::new().map_err(unwatched)?;
        let handle = wait.handle();
        // Each a descriptor of the wait's own, which it holds while it
        // waits: the logs' watches, whose loops are ready while they have
        // something to tell, and which are asked after every wait.
        for log in logs.iter() {
            handle
                .insert_source(
                    Generic::<_, Infallible>::new(log.watch.as_fd().try_clone_to_owned()?),
                    |_, _: &mut Woken| Ok(PostAction::Continue),
                )
                .map_err(unwatched)?;
        }
        for qemu in qemus {
            handle
                .insert_source(
                    Generic::<_, Infallible>::new(qemu.try_clone_to_owned()?),
                    |_, woken: &mut Woken| {
                        woken.ended = true;
                        Ok(PostAction::Continue)
                    },
                )
                .map_err(unwatched)?;
        }
        for (other, descriptor) in told.iter().enumerate() {
            handle
                .insert_source(
                    Generic::<_, Infallible>::new(descriptor.try_clone_to_owned()?),
                    move |_, woken: &mut Woken| {
                        woken.said.push(other);
                        Ok(PostAction::Continue)
                    },
                )
                .map_err(unwatched)?;
        }
        loop {
            let mut woken = Woken::default();
            wait.dispatch(
                Some(deadline.saturating_duration_since(Instant::now())),
                &mut woken,
            )
            .map_err(unwatched)?;
            for other in &woken.said {
                if let Some(other) = told.get(*other) {
                    read_away(*other)?;
                }
            }
            let before = logs.iter().map(|log| log.len()).sum::<usize>();
            for log in logs.iter_mut() {
                log.taken()?;
            }
            let after = logs.iter().map(|log| log.len()).sum::<usize>();
            if woken.ended {
                return Ok(Ending::Ended);
            }
            // Told before grown: a word read away is not said again, while
            // what was appended is read either way.
            if !woken.said.is_empty() {
                return Ok(Ending::Told);
            }
            if after > before {
                return Ok(Ending::Grew);
            }
            if Instant::now() >= deadline {
                return Ok(Ending::Deadline);
            }
            // Told of a write a read before took already: waited past.
        }
    }

    /// How many bytes were read so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether nothing was read so far.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The bytes read after the first `from`: none where `from` is beyond
    /// them.
    #[must_use]
    pub fn appended(&self, from: usize) -> &[u8] {
        self.bytes.get(from..).unwrap_or_default()
    }

    /// All of it, as text: lossy, as a console carries whatever a driver
    /// sends, and a byte that is no UTF-8 takes nothing else with it.
    #[must_use]
    pub fn text(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.bytes)
    }

    /// What was said after its first `from` bytes, as text.
    #[must_use]
    pub fn since(&self, from: usize) -> Cow<'_, str> {
        String::from_utf8_lossy(self.appended(from))
    }

    /// How many of the bytes read are whole lines: up to the end of the last
    /// line ended -- what grows only when a line ends.
    #[must_use]
    pub fn whole(&self) -> usize {
        self.lines
    }

    /// Its whole lines, as text: up to the end of the last line ended, the
    /// line still being written left out.
    #[must_use]
    pub fn lines(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.bytes[..self.lines])
    }

    /// Whether the machine halted: [`HALTED`] in its whole lines.
    #[must_use]
    pub fn halted(&self) -> bool {
        self.halted
    }
}

/// The loop's error, as the log's: the kernel's answer where it refused a
/// call, else the loop's own words.
fn unwatched(error: atomos_event_loop::Error) -> std::io::Error {
    match error {
        atomos_event_loop::Error::Kernel { errno, .. } => std::io::Error::from(errno),
        other => std::io::Error::other(other),
    }
}

/// What `descriptor` -- a counter or a socket of datagrams, set not to
/// block -- says, read away until nothing is left:
/// that it said something is all a wait takes from it.
///
/// # Errors
///
/// What the kernel answered to the read but that nothing is left.
fn read_away(descriptor: BorrowedFd<'_>) -> Result<(), std::io::Error> {
    use std::io::ErrorKind;

    let mut said = [0_u8; 4096];
    loop {
        match atomos_syscall::io::read(descriptor, &mut said) {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            Err(errno) => {
                let error = std::io::Error::from(errno);
                match error.kind() {
                    ErrorKind::WouldBlock => return Ok(()),
                    ErrorKind::Interrupted => {}
                    _ => return Err(error),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use atomos_syscall::process::{PidfdFlags, pidfd_open};
    use atomos_syscall_process::process::Pid;
    use atomos_syscall_process::replacement::{self, Attributes, Existing};
    use atomos_testkit::run::Kept;

    use super::{Ending, HALTED, Log};

    /// How long a wait that its event ends is given at the most: far beyond
    /// the moment the event comes (the harness's category, §5d rule 35).
    fn bound() -> Duration {
        atomos_testkit::timeout::Timeout::Answer.duration()
    }

    /// A writer of the log at `path`, played: a thread that appends each
    /// piece it is sent, as QEMU appends what the machine says, and tells
    /// when it has; it ends when its channel does. It is the log's one
    /// writer, so it writes on from the log's end as it found it.
    fn writer(path: &std::path::Path) -> (mpsc::Sender<Vec<u8>>, mpsc::Receiver<()>) {
        use std::io::Seek as _;

        let (say, said) = mpsc::channel::<Vec<u8>>();
        let (wrote, written) = mpsc::channel();
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .expect("the log");
        file.seek(std::io::SeekFrom::End(0)).expect("at its end");
        std::thread::spawn(move || {
            for piece in said {
                file.write_all(&piece).expect("appended");
                if wrote.send(()).is_err() {
                    return;
                }
            }
        });
        (say, written)
    }

    /// A process standing for QEMU, held by its pidfd as `atomos test`
    /// holds QEMU's: opened while it runs, so that it names that process
    /// whatever reuses its ID later.
    struct Qemu {
        /// The process, killed and reaped when it is stopped or dropped.
        kept: Kept,
        /// Its pidfd: ready to read once it has ended.
        process: OwnedFd,
    }

    impl Qemu {
        /// Killed and reaped: ended, as QEMU ends.
        fn stopped(&mut self) {
            self.kept.stop();
        }
    }

    impl AsFd for Qemu {
        fn as_fd(&self) -> BorrowedFd<'_> {
            self.process.as_fd()
        }
    }

    /// A QEMU that runs until it is stopped.
    fn qemu() -> Qemu {
        let kept = Kept::started("sleep", ["600"]).expect("sleep runs");
        let pid = Pid::from_child(kept.id()).expect("a process's ID");
        let process = pidfd_open(pid, PidfdFlags::empty()).expect("its pidfd");
        Qemu { kept, process }
    }

    /// A log made empty, as QEMU's is before it starts, and followed.
    fn made() -> (tempfile::TempDir, std::path::PathBuf, Log) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("serial.log");
        std::fs::write(&path, b"").expect("made");
        let log = Log::followed(&path).expect("followed");
        (directory, path, log)
    }

    /// State transition, oracle `inotify(7)`: a write wakes the wait long
    /// before its bound, and what it appended is read once; a write a read
    /// took already is waited past, to the deadline.
    #[test]
    fn a_write_wakes_the_wait_and_is_read_once() {
        let (_directory, path, mut log) = made();
        let mut qemu = qemu();
        let (say, written) = writer(&path);
        say.send(b"booting\n".to_vec()).expect("the writer listens");
        let began = Instant::now();
        assert_eq!(
            log.until(&mut [], &qemu, &[], began + bound())
                .expect("waited"),
            Ending::Grew
        );
        assert!(
            began.elapsed() < bound(),
            "woken by the write, not the bound"
        );
        written.recv().expect("written");
        assert_eq!(log.text(), "booting\n");
        // Written and read before the wait: its word wakes the wait, which
        // finds nothing new and goes on to the deadline.
        say.send(b"login: ".to_vec()).expect("the writer listens");
        written.recv().expect("written");
        assert!(!log.read().expect("read"), "no line ended");
        assert_eq!(
            log.until(&mut [], &qemu, &[], Instant::now())
                .expect("waited"),
            Ending::Deadline
        );
        assert_eq!(log.text(), "booting\nlogin: ");
        assert_eq!(log.len(), 15);
        assert!(!log.is_empty());
        qemu.stopped();
    }

    /// State transition, oracle `inotify(7)`: a log another file was
    /// renamed over -- a replacement's way of writing -- wakes the wait,
    /// and is followed on from the new file's start, what was read of the
    /// old one kept; a write to the new one wakes the next wait.
    #[test]
    fn a_log_replaced_under_its_name_is_followed_on_in_the_new_file() {
        let (_directory, path, mut log) = made();
        let mut qemu = qemu();
        let (say, written) = writer(&path);
        say.send(b"first boot\n".to_vec())
            .expect("the writer listens");
        written.recv().expect("written");
        drop(say);
        replacement::replace(
            &path,
            Attributes::mode(0o600),
            Existing::Replaced,
            |mut file| file.write_all(b"second boot\n"),
        )
        .expect("renamed over it");
        let began = Instant::now();
        assert_eq!(
            log.until(&mut [], &qemu, &[], began + bound())
                .expect("waited"),
            Ending::Grew
        );
        assert!(
            began.elapsed() < bound(),
            "woken by the replacement, not the bound"
        );
        assert_eq!(log.text(), "first boot\nsecond boot\n");
        let (say, written) = writer(&path);
        say.send(b"login: ".to_vec()).expect("the writer listens");
        written.recv().expect("written");
        assert_eq!(
            log.until(&mut [], &qemu, &[], Instant::now() + bound())
                .expect("waited"),
            Ending::Grew
        );
        assert_eq!(log.since(23), "login: ");
        qemu.stopped();
    }

    /// State transition, oracle `inotify(7)`: a write to a log followed
    /// beside the waited one -- the daemon's transcript beside the console
    /// -- wakes the wait, and is read there.
    #[test]
    fn a_write_to_a_log_beside_wakes_the_wait() {
        let (directory, _path, mut log) = made();
        let mut qemu = qemu();
        let transcript = directory.path().join("transcript.log");
        std::fs::write(&transcript, b"").expect("made");
        let mut beside = Log::followed(&transcript).expect("followed");
        let (say, written) = writer(&transcript);
        say.send(b"TESTD answered\n".to_vec())
            .expect("the writer listens");
        let began = Instant::now();
        assert_eq!(
            log.until(&mut [&mut beside], &qemu, &[], began + bound())
                .expect("waited"),
            Ending::Grew
        );
        assert!(
            began.elapsed() < bound(),
            "woken by the write, not the bound"
        );
        written.recv().expect("written");
        assert_eq!(beside.text(), "TESTD answered\n");
        assert!(log.is_empty(), "the console said nothing");
        qemu.stopped();
    }

    /// Boundary of the deadline: a wait whose deadline has come, nothing
    /// written, nothing ended, nothing said, ends at once, said as the
    /// deadline.
    #[test]
    fn a_wait_with_nothing_to_wake_it_ends_at_its_deadline() {
        let (directory, _path, mut log) = made();
        let mut qemu = qemu();
        let transcript = directory.path().join("transcript.log");
        std::fs::write(&transcript, b"").expect("made");
        let mut beside = Log::followed(&transcript).expect("followed");
        let (said, _saying) = std::os::unix::net::UnixDatagram::pair().expect("a pair");
        said.set_nonblocking(true).expect("not blocking");
        let began = Instant::now();
        assert_eq!(
            log.until(&mut [&mut beside], &qemu, &[said.as_fd()], began)
                .expect("waited"),
            Ending::Deadline
        );
        assert!(began.elapsed() < bound(), "ended at its deadline");
        assert!(log.is_empty() && beside.is_empty());
        qemu.stopped();
    }

    /// State transition, oracle `pidfd_open(2)`: QEMU's end wakes the wait
    /// at once, what it wrote before it ended read; and a wait after it
    /// ends at once again, whatever its deadline.
    #[test]
    fn qemu_s_end_ends_the_wait_at_once_with_what_it_wrote_read() {
        let (_directory, path, mut log) = made();
        let mut qemu = qemu();
        let (say, written) = writer(&path);
        say.send(b"reboot: Power down\n".to_vec())
            .expect("the writer listens");
        written.recv().expect("written");
        qemu.stopped();
        let began = Instant::now();
        assert_eq!(
            log.until(&mut [], &qemu, &[], began + bound())
                .expect("waited"),
            Ending::Ended
        );
        assert!(began.elapsed() < bound(), "woken by the end, not the bound");
        assert_eq!(log.text(), "reboot: Power down\n");
        assert_eq!(
            log.until(&mut [], &qemu, &[], began + bound())
                .expect("waited"),
            Ending::Ended
        );
    }

    /// State transition, oracle `pidfd_open(2)`: a QEMU that ends while a
    /// wait on it stands -- one that ends of itself, as QEMU does as its
    /// machine powers off -- ends the wait, long before its bound.
    #[test]
    fn qemu_ending_while_a_wait_stands_ends_it() {
        let (_directory, _path, mut log) = made();
        let kept = Kept::started("sleep", ["0.2"]).expect("sleep runs");
        let pid = Pid::from_child(kept.id()).expect("a process's ID");
        let mut qemu = Qemu {
            process: pidfd_open(pid, PidfdFlags::empty()).expect("its pidfd"),
            kept,
        };
        let began = Instant::now();
        assert_eq!(
            log.until(&mut [], &qemu, &[], began + bound())
                .expect("waited"),
            Ending::Ended
        );
        assert!(began.elapsed() < bound(), "woken by the end, not the bound");
        qemu.stopped();
    }

    /// Partition of what a wait on several machines is given -- no log and
    /// no QEMU, several QEMUs of which none ended, several of which the
    /// second ended -- oracle `pidfd_open(2)`: the end of any one of them
    /// ends the wait at once, the logs read on; none ended, or none given,
    /// the wait goes on to its deadline.
    #[test]
    fn the_end_of_any_qemu_waited_on_ends_the_wait() {
        let (_directory, _path, mut log) = made();
        let (_beside_directory, beside_path, mut beside) = made();
        assert_eq!(
            Log::until_any(&mut [], &[], &[], Instant::now()).expect("waited"),
            Ending::Deadline
        );
        let (mut first, mut second) = (qemu(), qemu());
        assert_eq!(
            Log::until_any(
                &mut [&mut log, &mut beside],
                &[first.as_fd(), second.as_fd()],
                &[],
                Instant::now()
            )
            .expect("waited"),
            Ending::Deadline
        );
        let (say, written) = writer(&beside_path);
        say.send(b"its last line\n".to_vec()).expect("the writer");
        written.recv().expect("written");
        second.stopped();
        let began = Instant::now();
        assert_eq!(
            Log::until_any(
                &mut [&mut log, &mut beside],
                &[first.as_fd(), second.as_fd()],
                &[],
                began + bound()
            )
            .expect("waited"),
            Ending::Ended
        );
        assert!(began.elapsed() < bound(), "woken by the end, not the bound");
        assert_eq!(
            beside.text(),
            "its last line\n",
            "the log beside it read on"
        );
        first.stopped();
    }

    /// State transition, oracle `epoll(7)` and `unix(7)`: another the wait
    /// is told to listen to -- a socket of datagrams, as the provider's
    /// concentrator says a session's frames by -- wakes it, its datagrams
    /// read away, so that the next wait goes on to its deadline; a write of
    /// the log beside it is read, and the word said first, as it is said
    /// only once.
    #[test]
    fn another_told_wakes_the_wait_and_is_read_away() {
        let (_directory, path, mut log) = made();
        let mut qemu = qemu();
        let (said, saying) = std::os::unix::net::UnixDatagram::pair().expect("a pair");
        said.set_nonblocking(true).expect("not blocking");
        saying.send(b"a frame").expect("sent");
        saying.send(b"another").expect("sent");
        let began = Instant::now();
        assert_eq!(
            log.until(&mut [], &qemu, &[said.as_fd()], began + bound())
                .expect("waited"),
            Ending::Told
        );
        assert!(
            began.elapsed() < bound(),
            "woken by the word, not the bound"
        );
        assert_eq!(
            log.until(&mut [], &qemu, &[said.as_fd()], Instant::now())
                .expect("waited"),
            Ending::Deadline,
            "read away"
        );
        let (say, written) = writer(&path);
        say.send(b"up\n".to_vec()).expect("the writer listens");
        written.recv().expect("written");
        saying.send(b"a frame").expect("sent");
        assert_eq!(
            log.until(&mut [], &qemu, &[said.as_fd()], Instant::now() + bound())
                .expect("waited"),
            Ending::Told
        );
        assert_eq!(log.text(), "up\n", "the write beside it read too");
        qemu.stopped();
    }

    /// Fault injection, oracle `epoll(7)`: another the wait is told to
    /// listen to that cannot be waited on -- a directory, which `epoll(7)`
    /// refuses -- is said, not waited past.
    #[test]
    fn another_told_that_cannot_be_waited_on_is_said() {
        let (directory, _path, mut log) = made();
        let mut qemu = qemu();
        let unreadable = std::fs::File::open(directory.path()).expect("the directory");
        assert_eq!(
            log.until(
                &mut [],
                &qemu,
                &[unreadable.as_fd()],
                Instant::now() + bound()
            )
            .expect_err("refused")
            .kind(),
            std::io::ErrorKind::PermissionDenied
        );
        qemu.stopped();
    }

    /// Equivalence partitioning of a line's end: a line cut by a read is no
    /// line until its end is read, then whole; text that is no UTF-8 is read
    /// with what is not replaced, and with nothing else lost.
    #[test]
    fn a_line_cut_by_a_read_is_a_line_once_its_end_is_read() {
        let (_directory, path, mut log) = made();
        let mut qemu = qemu();
        let (say, written) = writer(&path);
        for (piece, ends) in [
            (b"TESTD summary".as_slice(), false),
            (b" 72\nlog".as_slice(), true),
            (b"in: \xff".as_slice(), false),
        ] {
            say.send(piece.to_vec()).expect("the writer listens");
            written.recv().expect("written");
            assert_eq!(log.read().expect("read"), ends, "{piece:?}");
        }
        assert_eq!(log.lines(), "TESTD summary 72\n");
        assert_eq!(log.whole(), 17);
        assert_eq!(log.text(), "TESTD summary 72\nlogin: \u{fffd}");
        assert_eq!(log.since(17), "login: \u{fffd}");
        assert_eq!(log.appended(log.len()), b"");
        assert_eq!(log.since(usize::MAX), "");
        assert_eq!(log.path(), path);
        qemu.stopped();
    }

    /// State transition: the halt is the kernel's line once it has ended,
    /// however the reads cut it, and never before.
    #[test]
    fn the_halt_is_heard_once_its_line_has_ended() {
        let (_directory, path, mut log) = made();
        let mut qemu = qemu();
        let (say, written) = writer(&path);
        let said = format!("[ 2.5] {HALTED}\n");
        let (cut, rest) = said.split_at(12);
        for piece in [cut, rest.trim_end_matches('\n')] {
            say.send(piece.as_bytes().to_vec())
                .expect("the writer listens");
            written.recv().expect("written");
            log.read().expect("read");
            assert!(!log.halted(), "no line ended");
        }
        say.send(b"\n".to_vec()).expect("the writer listens");
        written.recv().expect("written");
        assert!(log.read().expect("read"));
        assert!(log.halted());
        qemu.stopped();
    }

    /// Fault injection: a log that is not there is not followed, saying so.
    #[test]
    fn a_log_that_is_not_there_is_not_followed() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let refused = Log::followed(&directory.path().join("missing.log")).expect_err("missing");
        assert_eq!(refused.kind(), std::io::ErrorKind::NotFound);
    }
}
