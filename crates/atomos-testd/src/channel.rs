// SPDX-License-Identifier: Apache-2.0

//! Its answers on a port of their own (docs/boot/testd.md, "Its answers on
//! a port of their own"): every line the daemon says to whoever runs the
//! machine -- each answer, each summary, what each command on its line came
//! to -- goes to its standard output, as ever, which the journal keeps and
//! forwards to the console; and, where the machine has the port, to QEMU's
//! virtio console port named `de.ts13.atomos.answers` as well: whole, in
//! order, and nothing else on it.
//!
//! ## Why a port of their own
//!
//! The console is the boot's and every program's: systemd's serial getty on
//! it is started once the boot has been idle five seconds (`Type=idle`),
//! which on a test image is in the middle of the daemon's first round, and
//! it resets the terminal and flushes what the line still held to send --
//! twice, systemd and then agetty. Lines not yet sent were gone, others
//! torn and run together: a summary of 224 answers `ok` over 216 such lines
//! on the console (flakemends, 2026-12-25). A port no other program writes
//! to and no terminal sits on loses nothing: a virtio port is a stream the
//! hypervisor hands on as the guest writes it, and holds the guest back
//! where its other end does not read.
//!
//! ## Never holding anything up
//!
//! A line is handed to a thread of the daemon's own that writes the port
//! ([`Channel`]), so that no claim ever waits for the port's other end. What
//! it has still to write is bounded ([`BACKLOG`]): a line that finds that
//! full is left out, and the next line written says how many were, `TESTD
//! unsent <n>` -- every reader fails a round said meanwhile. The daemon's
//! end and a reboot it asks for wait for what it still has to write, at most
//! [`FINISHING`]: what was left then is what nobody read.
//!
//! A machine without the port is as it was: the daemon says its lines on
//! its standard output alone, and starts no thread.

use std::collections::VecDeque;
use std::io::Write;
use std::sync::{Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use atomos_journal::Priority;

/// The port its answers are written to: QEMU's `virtserialport` of this
/// name, which udev links here.
pub(crate) const PORT: &str = concat!(
    "/dev/virtio-ports/",
    atomos_namespace::reverse_domain!("answers")
);

/// How much it holds, at most, of what it still has to write: four times a
/// round of the largest image's -- about 900 answers of 250 bytes -- so
/// that a reader that comes late still finds the boot's rounds whole.
const BACKLOG: usize = 1 << 20;

/// How long its end, and a reboot it asks for, wait for what it still has to
/// write: a reader drains a mebibyte in milliseconds, and one that reads
/// nothing does not read it later.
const FINISHING: Duration = Duration::from_secs(10);

/// The daemon's channel, where the machine has the port and it was opened.
static OPENED: OnceLock<Channel> = OnceLock::new();

/// Open the port, where the machine has one, and write each line said from
/// now on to it as well, from a thread of its own. Where it has none,
/// nothing; where it cannot be opened, said in the journal, and nothing
/// else. What it still has to write is written as what this returns is
/// dropped -- as the daemon ends -- at most [`FINISHING`] ([`finish`]).
#[must_use]
pub(crate) fn open() -> Finishing {
    opened(std::path::Path::new(PORT), &OPENED);
    Finishing
}

/// The daemon's channel open until this is dropped, which waits for what
/// it still has to write ([`finish`]).
pub(crate) struct Finishing;

impl Drop for Finishing {
    fn drop(&mut self) {
        finish();
    }
}

/// [`open`], of the port at `port`, into `channel`.
fn opened(port: &std::path::Path, channel: &'static OnceLock<Channel>) {
    if std::fs::symlink_metadata(port).is_err() {
        return;
    }
    let file = match std::fs::OpenOptions::new().write(true).open(port) {
        Ok(file) => file,
        Err(error) => {
            crate::say(
                Priority::Warning,
                &format!(
                    "{}, the port its answers are written to, cannot be opened, and they are \
                     said on the console alone: {}",
                    port.display(),
                    atomos_error::said(&error)
                ),
            );
            return;
        }
    };
    let written = channel.get_or_init(|| Channel::new(BACKLOG));
    std::thread::spawn(move || written.write_out(file));
}

/// Say `line`: on its standard output, and on its port where it has one.
pub(crate) fn say(line: &str) {
    said(line, &OPENED);
}

/// [`say`] each of `lines`, in order.
pub(crate) fn say_each(lines: &[String]) {
    for line in lines {
        say(line);
    }
}

/// [`say`], with `channel` for the port's.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn said(line: &str, channel: &OnceLock<Channel>) {
    println!("{line}");
    if let Some(channel) = channel.get() {
        channel.hand(line);
    }
}

/// [`say`] `line` as the last thing before the machine goes down: once what
/// it still has to write on its port is written, or [`FINISHING`] is over.
pub(crate) fn say_last(line: &str) {
    say(line);
    finish();
}

/// Wait until what it still has to write on its port is written, at most
/// [`FINISHING`]: before it ends.
fn finish() {
    finished(&OPENED, FINISHING);
}

/// [`finish`], with `channel` for the port's, waiting at most `within`.
fn finished(channel: &OnceLock<Channel>, within: Duration) {
    if let Some(channel) = channel.get() {
        channel.drained(within);
    }
}

/// What the writer has still to write, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Held {
    /// A line, without its newline.
    Line(String),
    /// How many lines in a row were left out here.
    Unsent(usize),
}

impl Held {
    /// As the port is told it.
    fn written(&self) -> String {
        match self {
            Self::Line(line) => format!("{line}\n"),
            Self::Unsent(count) => format!("{}{count}\n", atomos_test_world::summary::UNSENT),
        }
    }
}

/// What the writer has still to write, and how far it is.
#[derive(Debug, Default)]
struct Backlog {
    held: VecDeque<Held>,
    /// The bytes of the lines held.
    bytes: usize,
    /// Whether the writer is writing one it took.
    writing: bool,
    /// Why the port took no more, once it refused a write: nothing is held
    /// after that.
    ended: Option<String>,
}

/// The lines said, handed to the thread that writes them to the port.
#[derive(Debug)]
struct Channel {
    backlog: Mutex<Backlog>,
    /// Told each time a line is held, written, or the port ended.
    changed: Condvar,
    /// The most bytes of lines held at once.
    bound: usize,
}

impl Channel {
    fn new(bound: usize) -> Self {
        Self {
            backlog: Mutex::default(),
            changed: Condvar::new(),
            bound,
        }
    }

    /// The backlog, whatever a thread did that held it last: what it holds
    /// is whole after every change.
    fn lock(&self) -> MutexGuard<'_, Backlog> {
        self.backlog.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `line` held for the writer -- or, where the backlog has no room for
    /// it, counted unsent there; nothing once the port ended.
    fn hand(&self, line: &str) {
        let mut backlog = self.lock();
        if backlog.ended.is_some() {
            return;
        }
        let bytes = line.len() + 1;
        if backlog.bytes + bytes > self.bound {
            if let Some(Held::Unsent(count)) = backlog.held.back_mut() {
                *count += 1;
            } else {
                backlog.held.push_back(Held::Unsent(1));
            }
        } else {
            backlog.held.push_back(Held::Line(line.to_owned()));
            backlog.bytes += bytes;
        }
        self.changed.notify_all();
    }

    /// Write what is held to `port`, in order, each whole, for as long as
    /// the port takes it: the writer's thread. A refused write ends it, said
    /// in the journal -- a port taken away; a port whose other end closed
    /// refuses nothing, but holds the write back as one never read does,
    /// until the bound leaves lines out.
    fn write_out(&self, mut port: impl Write) {
        loop {
            let next = {
                let mut backlog = self.lock();
                let next = loop {
                    if let Some(next) = backlog.held.pop_front() {
                        break next;
                    }
                    backlog = self
                        .changed
                        .wait(backlog)
                        .unwrap_or_else(PoisonError::into_inner);
                };
                if let Held::Line(line) = &next {
                    backlog.bytes -= line.len() + 1;
                }
                backlog.writing = true;
                next
            };
            let written = port
                .write_all(next.written().as_bytes())
                .and_then(|()| port.flush());
            let mut backlog = self.lock();
            backlog.writing = false;
            if let Err(error) = written {
                let why = atomos_error::said(&error);
                crate::say(
                    Priority::Warning,
                    &format!(
                        "the port its answers are written to refused a write, and nothing more \
                         is written to it: {why}"
                    ),
                );
                backlog.ended = Some(why);
                backlog.held.clear();
                backlog.bytes = 0;
            }
            self.changed.notify_all();
            if backlog.ended.is_some() {
                return;
            }
        }
    }

    /// Wait until everything held is written, the port ended, or `within`
    /// is over: whether everything was written.
    fn drained(&self, within: Duration) -> bool {
        let deadline = Instant::now() + within;
        let mut backlog = self.lock();
        loop {
            if backlog.ended.is_some() {
                return false;
            }
            if backlog.held.is_empty() && !backlog.writing {
                return true;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            backlog = self
                .changed
                .wait_timeout(backlog, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, Read as _, Write};
    use std::os::unix::net::UnixStream;
    use std::sync::OnceLock;
    use std::time::Duration;

    use super::{Channel, Held};

    /// A channel bounded to `bound` bytes, kept for the test's process, as
    /// the daemon's is for its own.
    fn leaked(bound: usize) -> &'static Channel {
        Box::leak(Box::new(Channel::new(bound)))
    }

    /// The lines `n` from `from` on, as the daemon says them.
    fn lines(from: usize, n: usize) -> Vec<String> {
        (from..from + n)
            .map(|n| format!("TESTD ok a:{n} [a:{n}]\t\ttook={n}"))
            .collect()
    }

    /// Verifies: REQ-TEST-843. Technique: scenario. Oracle: specification
    /// (whole and in order).
    #[test]
    fn every_line_reaches_the_port_whole_and_in_the_order_it_was_said() {
        let channel = leaked(super::BACKLOG);
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let writer = std::thread::spawn(move || channel.write_out(ours));
        let said = lines(0, 2000);
        for line in &said {
            channel.hand(line);
        }
        let mut heard = std::io::BufReader::new(theirs);
        for line in &said {
            let mut read = String::new();
            heard.read_line(&mut read).expect("a line");
            assert_eq!(read, format!("{line}\n"));
        }
        assert!(
            channel.drained(atomos_testkit::timeout::Timeout::Answer.duration()),
            "all written"
        );
        // Its other end shut -- the socket's, which a copy of the
        // descriptor a process forked meanwhile holds does not keep open
        // (§5d rule 42): the next write is refused, and the writer ends.
        heard
            .get_ref()
            .shutdown(std::net::Shutdown::Both)
            .expect("shut");
        channel.hand("TESTD ok b:1 [b:1]");
        writer.join().expect("the writer ended");
        assert!(channel.lock().ended.is_some());
        assert!(
            !channel.drained(Duration::ZERO),
            "an ended port drains nothing"
        );
        channel.hand("TESTD ok b:2 [b:2]");
        assert!(channel.lock().held.is_empty(), "nothing held after its end");
    }

    /// A port that takes nothing until it is told to: what a reader that
    /// does not read holds QEMU's port to.
    struct Stalled {
        entered: std::sync::mpsc::Sender<()>,
        open: std::sync::mpsc::Receiver<()>,
        written: std::sync::mpsc::Sender<String>,
    }

    impl Write for Stalled {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            // Said each time a write waits; heard only by the test that
            // waits for the first.
            let _ = self.entered.send(());
            self.open
                .recv()
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))?;
            let _ = self
                .written
                .send(String::from_utf8_lossy(bytes).into_owned());
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Verifies: REQ-TEST-843. Technique: boundary-value, fault-injection.
    /// Oracle: specification (bounded, counted, never held up).
    #[test]
    fn a_reader_that_reads_nothing_holds_nothing_up_and_what_outgrew_the_bound_is_counted() {
        // Room for three lines of 13 bytes and their newlines.
        let channel = leaked(42);
        let (enter, entered) = std::sync::mpsc::channel();
        let (open, opened) = std::sync::mpsc::channel();
        let (wrote, written) = std::sync::mpsc::channel();
        let writer = std::thread::spawn(move || {
            channel.write_out(Stalled {
                entered: enter,
                open: opened,
                written: wrote,
            });
        });
        // The first is taken by the writer, which waits on the port.
        channel.hand("TESTD round 1");
        entered.recv().expect("the writer waits on the port");
        assert!(channel.lock().writing, "the first line taken");
        // Each said at once, nothing waiting for the port: three held, two
        // counted unsent, and one held after the room came back.
        for line in ["TESTD ok a:1 ", "TESTD ok a:2 ", "TESTD ok a:3 "] {
            channel.hand(line);
        }
        channel.hand("TESTD ok a:4 ");
        channel.hand("TESTD ok a:5 ");
        assert_eq!(
            channel.lock().held,
            [
                Held::Line("TESTD ok a:1 ".to_owned()),
                Held::Line("TESTD ok a:2 ".to_owned()),
                Held::Line("TESTD ok a:3 ".to_owned()),
                Held::Unsent(2),
            ]
        );
        assert!(
            !channel.drained(Duration::ZERO),
            "its end waits at most its bound"
        );
        for _ in 0..5 {
            open.send(()).expect("the writer waits");
        }
        let heard: Vec<String> = written.iter().take(5).collect();
        assert_eq!(
            heard,
            [
                "TESTD round 1\n",
                "TESTD ok a:1 \n",
                "TESTD ok a:2 \n",
                "TESTD ok a:3 \n",
                "TESTD unsent 2\n"
            ]
        );
        assert!(channel.drained(atomos_testkit::timeout::Timeout::Answer.duration()));
        channel.hand("TESTD ok a:6 ");
        drop(open);
        writer
            .join()
            .expect("the writer ended at the refused write");
        assert!(channel.lock().ended.is_some());
    }

    /// Verifies: REQ-TEST-843. Technique: partition, fault-injection.
    /// Oracle: specification (a machine without the port is as it was).
    #[test]
    fn a_machine_without_the_port_opens_none_and_one_it_cannot_open_is_said() {
        static NONE: OnceLock<Channel> = OnceLock::new();
        static REFUSED: OnceLock<Channel> = OnceLock::new();
        static PORT: OnceLock<Channel> = OnceLock::new();
        let directory = tempfile::Builder::new()
            .prefix("atomos-testd-channel-")
            .tempdir()
            .expect("a directory of the test's own");
        super::opened(&directory.path().join("absent"), &NONE);
        assert!(NONE.get().is_none(), "no port, no channel");
        // A directory where the port would be: there, and refused.
        super::opened(directory.path(), &REFUSED);
        assert!(REFUSED.get().is_none(), "refused, no channel");
        // A file stands for the port: opened, and written.
        let port = directory.path().join("port");
        std::fs::write(&port, b"").expect("written");
        super::opened(&port, &PORT);
        assert!(PORT.get().is_some(), "opened");
        super::said(
            "TESTD summary 0 answered, 0 failed, 0 elsewhere, 0 unbuilt",
            &PORT,
        );
        super::finished(&PORT, atomos_testkit::timeout::Timeout::Answer.duration());
        let mut written = String::new();
        std::fs::File::open(&port)
            .and_then(|mut file| file.read_to_string(&mut written))
            .expect("read");
        assert_eq!(
            written,
            "TESTD summary 0 answered, 0 failed, 0 elsewhere, 0 unbuilt\n"
        );
    }

    /// Verifies: REQ-TEST-843. Technique: scenario. Oracle: specification.
    #[test]
    fn the_daemon_without_its_port_says_its_lines_on_its_output_alone() {
        // No port in a host's test: said, finished at once, nothing held;
        // the lines on its standard output alone, which the daemon's own
        // run holds (tests/daemon.rs).
        super::say("TESTD round 1");
        super::say_each(&["ZFS after round 1".to_owned()]);
        super::say_last("TESTD rebooting");
        // Its end, as the daemon's channel is dropped.
        drop(super::Finishing);
        assert!(super::OPENED.get().is_none());
    }
}
