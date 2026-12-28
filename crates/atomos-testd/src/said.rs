// SPDX-License-Identifier: Apache-2.0

//! Said on its line (docs/boot/testd.md, "Said on its line"): every line the
//! daemon says -- each answer, each summary, what came of what it was asked
//! -- goes to its unit's journal for people, and, where whoever runs the
//! machine gave it a line, as one record on that line for the harness
//! (`atomos_test_world::record`). Never on the serial console: the kernel
//! and systemd write there where they please, and a line read back from it
//! had another's words in it, or was gone (the 00-testgpu captures of
//! 2026-12-24).
//!
//! The line is the port the daemon is asked on ([`crate::asked`]), opened
//! once for both, the first time the daemon says or reads anything
//! ([`port`]): the port has one opener at a time.
//!
//! ## Never waiting for the line's other end
//!
//! `virtio_console` holds a write back while nobody is on the harness's end
//! of the port, and while the harness reads it slowly or not at all; the
//! daemon's own writer held every claim of the round behind it, for as long
//! as the harness did not read (answersfinish's proof, 2026-12-26: a line
//! said while the other end read nothing had not returned after 30 s). So
//! a record is handed to a thread of the daemon's own that writes the line
//! ([`Channel`]), and no claim waits for the port. What that thread has
//! still to write is bounded ([`BACKLOG`]): a record that finds it full is
//! left out, and where lines were left out, the thread says how many before
//! the next it writes, `TESTD unsent <n>`
//! (`atomos_test_world::summary::UNSENT`), which fails every round said
//! meanwhile for every reader. Before a reboot it asks for, and as it ends,
//! the daemon waits for what is still to be written, at most
//! [`FINISHING`] ([`finish`]): what is left then is what nobody read.
//!
//! A machine without the port is as it was: the journal alone, and no
//! thread.

use std::collections::VecDeque;
use std::sync::{Condvar, Mutex, MutexGuard, Once, OnceLock, PoisonError};
use std::time::{Duration, Instant};

/// The daemon's line, once it was first asked for: the port, or none.
static LINE: OnceLock<Option<std::fs::File>> = OnceLock::new();

/// What the daemon's writer has still to write on its line.
static CHANNEL: Channel = Channel::new(BACKLOG);

/// The daemon's writer started, once, on the first line said where it has
/// a line.
static WRITER: Once = Once::new();

/// How many octets of records the writer holds at most besides the one it
/// writes -- or a single record, however long, where it holds nothing
/// else: four times a round of the largest image's, about 900 answers of
/// 250 octets each, so that a harness that comes late still finds the
/// boot's rounds whole; a reader drains it in milliseconds.
const BACKLOG: usize = 1 << 20;

/// How long the daemon waits, before a reboot it asks for and as it ends,
/// for what its writer has still to write: a reader drains [`BACKLOG`] in
/// milliseconds, and one that reads nothing for this long does not read it
/// later.
const FINISHING: Duration = Duration::from_secs(10);

/// The daemon's line: the port whoever runs the machine gave it, opened the
/// first time it is asked for ([`crate::asked::opened`]) -- none where there
/// is no port, or where it did not open, which is said to the journal.
pub(crate) fn port() -> Option<&'static std::fs::File> {
    LINE.get_or_init(|| {
        opened_or_said(
            std::path::Path::new(crate::asked::PORT),
            crate::asked::ATTEMPTS,
            journal,
        )
    })
    .as_ref()
}

/// The port at `path`, tried `attempts` times ([`crate::asked::opened`]):
/// none where there is none, and none where it did not open -- why said
/// to the journal `journal` gives.
fn opened_or_said<J: std::io::Write>(
    path: &std::path::Path,
    attempts: u32,
    journal: impl Fn() -> J,
) -> Option<std::fs::File> {
    crate::asked::opened(path, attempts).unwrap_or_else(|why| {
        told(
            &[&format!("TESTD unsaid on its line\t{why}")],
            journal,
            None,
        );
        None
    })
}

/// The journal: the daemon's standard output, which its unit hands
/// journald.
#[expect(
    clippy::disallowed_methods,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn journal() -> std::io::StdoutLock<'static> {
    std::io::stdout().lock()
}

/// The daemon's writer, where it has a line: started on the line the first
/// time it is asked for.
fn writer() -> Option<&'static Channel> {
    writing(port(), (&WRITER, &CHANNEL))
}

/// [`writer`]: `channel`'s thread started on `line` once, as `started`
/// says, where there is a line -- the journal its standard output.
fn writing(
    line: Option<&'static std::fs::File>,
    (started, channel): (&'static Once, &'static Channel),
) -> Option<&'static Channel> {
    let line = line?;
    started.call_once(|| {
        let spawned = std::thread::Builder::new()
            .name("said".to_owned())
            .spawn(move || channel.write_out(line, journal));
        unstarted(spawned.err(), channel, journal);
    });
    Some(channel)
}

/// Where the writer's thread did not start, `refused` why: said to the
/// journal `journal` gives, and `channel` ended, so that nothing is held for
/// a writer there is none of, and the daemon goes on with its journal alone.
fn unstarted<J: std::io::Write>(
    refused: Option<std::io::Error>,
    channel: &Channel,
    journal: impl Fn() -> J,
) {
    let Some(error) = refused else {
        return;
    };
    let why = atomos_error::said(&error);
    said_to(
        &journal,
        &format!("TESTD unsaid on its line\tits writer did not start: {why}"),
    );
    channel.lock().ended = Some(why);
}

/// Say `line`: to the journal, and as a record on the daemon's line where
/// it has one, handed to its writer ([`Channel`]), which nothing waits for.
/// A line it says is one line: a line break in what it says -- a command's
/// complaint, say -- is folded into `; `, as a failed command's lines are
/// said (docs/boot/testd.md), in the journal and in the record alike, so
/// that no text the daemon did not write -- a command's output -- ever
/// reads as a line of its own, an answer it never gave.
pub(crate) fn line(line: &str) {
    told(&[line], journal, writer());
}

/// Say an answer, the lines that say it ([`crate::answer::Answer::lines`]):
/// a claim's and, for a suite, each case's after it, each a line of the
/// journal's, and all of them one record, a line each -- the claim and its
/// cases read together and whole, as [`line`] says each.
pub(crate) fn answered(lines: &[String]) {
    told(
        &lines.iter().map(String::as_str).collect::<Vec<_>>(),
        journal,
        writer(),
    );
}

/// Each of `lines` said, as [`line`] says one.
pub(crate) fn lines<'a>(lines: impl IntoIterator<Item = &'a str>) {
    lines.into_iter().for_each(line);
}

/// Wait until the daemon's writer has written all it holds, its line ended,
/// or [`FINISHING`] is over: before a reboot the daemon asks for, and as it
/// ends. At once where it has no writer.
pub(crate) fn finish() {
    finished((&WRITER, &CHANNEL), FINISHING);
}

/// Say `line`, the last before the machine goes down, and [`finish`].
pub(crate) fn last(line: &str) {
    self::line(line);
    finish();
}

/// The daemon running: [`finish`]ed as it is dropped, however the daemon
/// ends -- `main` holds it, so that no way out of it leaves lines its writer
/// still holds behind.
pub(crate) struct Finishing;

impl Drop for Finishing {
    fn drop(&mut self) {
        finish();
    }
}

/// [`finish`] of `channel`, where its writer was `started`, within
/// `within`: whether all it held was written -- or there was no writer.
fn finished((started, channel): (&Once, &Channel), within: Duration) -> bool {
    !started.is_completed() || channel.drained(within)
}

/// `line`, each line break in it folded into `; ` ([`line`]).
fn folded(line: &str) -> std::borrow::Cow<'_, str> {
    if line.contains(['\n', '\r']) {
        line.split(['\n', '\r'])
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join("; ")
            .into()
    } else {
        line.into()
    }
}

/// `lines`, each folded ([`folded`]), written to the journal `journal`
/// gives, each ended and the journal let go, and then handed as one record,
/// a line each, to `onto`, the daemon's writer, where it has one: lines no
/// record carries are said to the journal, never fatal -- the daemon's
/// answers are the journal's as well.
fn told<J: std::io::Write>(lines: &[&str], journal: impl Fn() -> J, onto: Option<&Channel>) {
    let lines: Vec<_> = lines.iter().map(|line| folded(line)).collect();
    {
        // The journal held for these lines alone, never while the record
        // waits for the line.
        let mut journal = journal();
        for line in &lines {
            let _ = writeln!(journal, "{line}");
        }
        let _ = journal.flush();
    }
    let Some(onto) = onto else {
        return;
    };
    match atomos_test_world::record::encoded(&lines.join("\n")) {
        Ok(record) => onto.hand(record),
        Err(error) => said_to(
            &journal,
            &format!("TESTD unsaid on its line\t{}", atomos_error::said(&error)),
        ),
    }
}

/// `line` written to the journal `journal` gives, and the journal let go:
/// held for this line alone.
fn said_to<J: std::io::Write>(journal: &impl Fn() -> J, line: &str) {
    let mut journal = journal();
    let _ = writeln!(journal, "{line}");
    let _ = journal.flush();
}

/// What the writer has still to write, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Held {
    /// A record, as the line is to carry it.
    Record(Vec<u8>),
    /// How many records in a row were left out here.
    Unsent(usize),
}

/// What the writer has still to write, and how far it is.
#[derive(Debug, Default)]
struct Backlog {
    held: VecDeque<Held>,
    /// The octets of the records held.
    octets: usize,
    /// Whether the writer is writing what it took.
    writing: bool,
    /// Why the line took no more, once it refused a write: nothing is held
    /// after that.
    ended: Option<String>,
}

/// The records said, handed to the thread that writes them to the daemon's
/// line: held while the line takes nothing, up to a bound.
#[derive(Debug)]
struct Channel {
    backlog: Mutex<Backlog>,
    /// Told each time a record is held or written, or the line ended.
    changed: Condvar,
    /// The most octets of records held at once, besides a single one.
    bound: usize,
}

impl Channel {
    const fn new(bound: usize) -> Self {
        Self {
            backlog: Mutex::new(Backlog {
                held: VecDeque::new(),
                octets: 0,
                writing: false,
                ended: None,
            }),
            changed: Condvar::new(),
            bound,
        }
    }

    /// The backlog, whatever a thread did that held it last: what it holds
    /// is whole after every change, and no thread panics while it holds it.
    fn lock(&self) -> MutexGuard<'_, Backlog> {
        self.backlog.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `record` held for the writer -- or, where the backlog has no room
    /// for it, counted unsent there; nothing once the line ended. Never
    /// waits for the line.
    fn hand(&self, record: Vec<u8>) {
        let mut backlog = self.lock();
        if backlog.ended.is_some() {
            return;
        }
        if backlog.held.is_empty() || backlog.octets + record.len() <= self.bound {
            backlog.octets += record.len();
            backlog.held.push_back(Held::Record(record));
        } else if let Some(Held::Unsent(count)) = backlog.held.back_mut() {
            *count += 1;
        } else {
            backlog.held.push_back(Held::Unsent(1));
        }
        self.changed.notify_all();
    }

    /// Write what is held to `line`, in order, each record whole, for as
    /// long as the line takes it: the writer's thread. Where records were
    /// left out, the line `TESTD unsent <n>` before the next, on the line
    /// and to the journal `journal` gives. A refused write -- a port taken
    /// away -- ends it, said to the journal; a port whose other end reads
    /// nothing refuses nothing, but holds the write back, until the bound
    /// leaves records out.
    fn write_out<J: std::io::Write>(&self, mut line: impl std::io::Write, journal: impl Fn() -> J) {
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
                if let Held::Record(record) = &next {
                    backlog.octets -= record.len();
                }
                backlog.writing = true;
                self.changed.notify_all();
                next
            };
            let record = match next {
                Held::Record(record) => record,
                Held::Unsent(count) => {
                    let unsent = atomos_test_world::summary::unsent(count);
                    said_to(&journal, &unsent);
                    // A short line, which a record always carries.
                    atomos_test_world::record::encoded(&unsent).unwrap_or_default()
                }
            };
            let written = line.write_all(&record).and_then(|()| line.flush());
            let mut backlog = self.lock();
            backlog.writing = false;
            if let Err(error) = written {
                let why = atomos_error::said(&error);
                said_to(
                    &journal,
                    &format!(
                        "TESTD unsaid on its line\tit refused a write, and nothing more is written to it: {why}"
                    ),
                );
                backlog.ended = Some(why);
                backlog.held.clear();
                backlog.octets = 0;
            }
            self.changed.notify_all();
            if backlog.ended.is_some() {
                return;
            }
        }
    }

    /// Wait until everything held is written, the line ended, or `within`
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
            #[expect(
                clippy::disallowed_methods,
                reason = "the daemon's end waits for its writer's word that what it held is written, within its bound (FINISHING): a product's wait by its nature"
            )]
            let waited = self.changed.wait_timeout(backlog, left);
            backlog = waited.unwrap_or_else(PoisonError::into_inner).0;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Seek as _, Write as _};
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::Duration;

    use atomos_test_world::record;
    use atomos_testkit::timeout::Timeout;

    use super::{Channel, Held, finish, line, opened_or_said, port, told};

    /// A journal of the test's own: what is written to it, kept.
    #[derive(Clone, Default)]
    struct Kept(Arc<Mutex<Vec<u8>>>);

    impl Kept {
        /// What was written to it, as text.
        fn said(&self) -> String {
            String::from_utf8(self.0.lock().expect("kept").clone()).expect("text")
        }
    }

    impl std::io::Write for Kept {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("kept").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A channel bounded to `bound` octets, kept for the test's process, as
    /// the daemon's is for its own.
    fn leaked(bound: usize) -> &'static Channel {
        Box::leak(Box::new(Channel::new(bound)))
    }

    /// The record of `line`.
    fn record_of(line: &str) -> Vec<u8> {
        record::encoded(line).expect("a record")
    }

    /// The lines of the whole records in `octets`, read as every reader
    /// reads the daemon's line.
    fn lines_in(octets: &[u8]) -> Vec<String> {
        let reading = record::read(octets);
        assert!(reading.damaged.is_empty(), "{:?}", reading.damaged);
        reading
            .lines
            .iter()
            .map(|line| (*line).to_owned())
            .collect()
    }

    /// A socket whose other end reads nothing, filled until it takes no
    /// octet more: the next write waits, as a write to the port does while
    /// the harness does not read it.
    fn filled() -> (UnixStream, UnixStream) {
        let (ours, theirs) = UnixStream::pair().expect("a line");
        ours.set_nonblocking(true).expect("nonblocking");
        for size in [4096, 1] {
            let chunk = vec![b'x'; size];
            loop {
                match (&ours).write(&chunk) {
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(error) => panic!("filled: {}", atomos_error::said(&error)),
                }
            }
        }
        ours.set_nonblocking(false).expect("blocking");
        (ours, theirs)
    }

    /// Verifies: REQ-TEST-843. Technique: fault-injection. Oracle: observation (each line said returns while the port's other end reads nothing).
    /// The proof the block began with (answersfinish, 2026-12-26): the
    /// writer before it, which wrote each record as the line was said, held
    /// the daemon's first line here until the reader's end went, red at
    /// 30 s (`answersfinish-proof-stall.log`). The writer's thread waits on
    /// the port now, and every line said returns -- the journal's among
    /// them -- with more than the bound left out and counted.
    #[test]
    fn a_reader_that_reads_nothing_keeps_no_line_of_the_daemon_s_waiting() {
        let (ours, theirs) = filled();
        // Room for two records of these lines.
        let bound = 2 * record_of("TESTD ok a:0 [a:0]").len();
        let channel = leaked(bound);
        let journal = Kept::default();
        let writer = {
            let journal = journal.clone();
            std::thread::spawn(move || channel.write_out(ours, move || journal.clone()))
        };
        // The first taken by the writer, which waits on the port with it.
        told(&["TESTD ok a:0 [a:0]"], || journal.clone(), Some(channel));
        taken(channel);
        let (said, returned) = mpsc::channel();
        let daemon = {
            let journal = journal.clone();
            std::thread::spawn(move || {
                for n in 1..5 {
                    told(
                        &[&format!("TESTD ok a:{n} [a:{n}]")],
                        || journal.clone(),
                        Some(channel),
                    );
                }
                let _ = said.send(());
            })
        };
        assert_eq!(
            atomos_testkit::waited::received(&returned, Timeout::Answer),
            Ok(()),
            "the daemon waited for its port's other end"
        );
        daemon.join().expect("the daemon's lines said");
        // Two held, two counted.
        assert_eq!(
            channel.lock().held,
            [
                Held::Record(record_of("TESTD ok a:1 [a:1]")),
                Held::Record(record_of("TESTD ok a:2 [a:2]")),
                Held::Unsent(2),
            ]
        );
        assert!(
            journal.said().ends_with("TESTD ok a:4 [a:4]\n"),
            "the journal has them all"
        );
        assert!(
            !channel.drained(Duration::ZERO),
            "an end waits at most its bound"
        );
        // The reader comes: past what filled the line, what was held, then
        // how many were left out.
        let unsent = record_of("TESTD unsent 2");
        let (read, reading) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut theirs = theirs;
            let mut heard = Vec::new();
            while !heard.ends_with(&unsent) {
                let mut chunk = [0; 4096];
                match theirs.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => heard.extend_from_slice(&chunk[..read]),
                }
            }
            let _ = read.send(heard);
            theirs
        });
        let heard = atomos_testkit::waited::received(&reading, Timeout::Answer)
            .expect("the writer said what it held and what it left out");
        let records = heard
            .iter()
            .position(|octet| *octet == record::SEPARATOR)
            .expect("a record");
        assert_eq!(
            lines_in(&heard[records..]),
            [
                "TESTD ok a:0 [a:0]",
                "TESTD ok a:1 [a:1]",
                "TESTD ok a:2 [a:2]",
                "TESTD unsent 2"
            ]
        );
        assert!(channel.drained(Timeout::Answer.duration()), "all written");
        assert!(
            journal.said().ends_with("TESTD unsent 2\n"),
            "{}",
            journal.said()
        );
        // The reader gone: the next write refused, and the writer ends. Shut
        // down, not only closed -- a child another test forks meanwhile may
        // hold a copy of the socket until it execs, and a write to a socket
        // whose other end is held open waits on, as this test once did when
        // run beside the rest.
        reader
            .join()
            .expect("the reader ended")
            .shutdown(std::net::Shutdown::Both)
            .expect("shut down");
        channel.hand(record_of("TESTD ok a:5 [a:5]"));
        writer
            .join()
            .expect("the writer ended at the refused write");
        assert!(channel.lock().ended.is_some());
    }

    /// Once the writer of `channel` has taken what it writes, within a
    /// bound.
    fn taken(channel: &Channel) {
        let backlog = channel.lock();
        let (backlog, waited) = atomos_testkit::waited::notified(
            &channel.changed,
            backlog,
            Timeout::Answer,
            |backlog| !backlog.writing,
        )
        .expect("the backlog");
        assert!(!waited.timed_out(), "the writer took nothing: {backlog:?}");
    }

    /// A line whose other end takes what it is told to, a write at a time,
    /// and says what it took.
    struct Stalled {
        entered: mpsc::Sender<()>,
        open: mpsc::Receiver<()>,
        written: mpsc::Sender<Vec<u8>>,
    }

    impl std::io::Write for Stalled {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let _ = self.entered.send(());
            self.open
                .recv()
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))?;
            let _ = self.written.send(bytes.to_vec());
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Verifies: REQ-TEST-843. Technique: boundary, fault-injection. Oracle: specification (an end waits at most its bound, from when it began).
    #[test]
    fn an_end_waits_its_bound_while_the_writer_goes_on_writing_and_never_ends() {
        // Each write the writer finishes wakes the end that waits, and one
        // more record is held before it: it never ends, and the end's first
        // deadline holds through every wake -- a deadline begun again at
        // each would wait for ever.
        let channel = leaked(super::BACKLOG);
        let (enter, entered) = mpsc::channel();
        let (open, opened) = mpsc::channel();
        let (wrote, written) = mpsc::channel();
        let writer = std::thread::spawn(move || {
            channel.write_out(
                Stalled {
                    entered: enter,
                    open: opened,
                    written: wrote,
                },
                Kept::default,
            );
        });
        channel.hand(record_of("TESTD round 1"));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let feeder = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let mut n = 0;
                // The writer in a write, one more held, then the write let
                // through: something is always held or being written.
                while atomos_testkit::waited::received(&entered, Timeout::Answer).is_ok()
                    && !stop.load(std::sync::atomic::Ordering::SeqCst)
                {
                    n += 1;
                    channel.hand(record_of(&format!("TESTD ok a:{n} [a:{n}]")));
                    if open.send(()).is_err() {
                        break;
                    }
                    let _ = written.try_recv();
                }
                drop(open);
                n
            })
        };
        let (ended, end) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = ended.send(channel.drained(Duration::from_millis(200)));
        });
        let drained = atomos_testkit::waited::received(&end, Timeout::Answer)
            .expect("the end waited no longer than its bound");
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(!drained, "a writer that never ends never drained");
        let wakes = feeder.join().expect("the feeder ended");
        assert!(wakes > 0, "the writer wrote while the end waited");
        writer
            .join()
            .expect("the writer ended at the refused write");
    }

    /// Verifies: REQ-TEST-843. Technique: boundary, fault-injection. Oracle: specification (whole and in order; what outgrew the bound counted where it went missing; a refused write ends the writer).
    #[test]
    fn what_outgrew_the_bound_is_counted_where_it_went_missing_and_the_rest_comes_in_order() {
        let one = record_of("TESTD ok a:1 [a:1]").len();
        // Room for two records; a record alone fits whatever its length.
        let channel = leaked(2 * one);
        let (enter, entered) = mpsc::channel();
        let (open, opened) = mpsc::channel();
        let (wrote, written) = mpsc::channel();
        let journal = Kept::default();
        let writer = {
            let journal = journal.clone();
            std::thread::spawn(move || {
                channel.write_out(
                    Stalled {
                        entered: enter,
                        open: opened,
                        written: wrote,
                    },
                    move || journal.clone(),
                );
            })
        };
        channel.hand(record_of("TESTD round 1"));
        atomos_testkit::waited::received(&entered, Timeout::Answer)
            .expect("the writer waits on the line");
        assert!(channel.lock().writing, "the first taken");
        for n in 1..=5 {
            channel.hand(record_of(&format!("TESTD ok a:{n} [a:{n}]")));
        }
        assert_eq!(
            channel.lock().held,
            [
                Held::Record(record_of("TESTD ok a:1 [a:1]")),
                Held::Record(record_of("TESTD ok a:2 [a:2]")),
                Held::Unsent(3),
            ]
        );
        for _ in 0..4 {
            open.send(()).expect("the writer waits");
        }
        let heard: Vec<u8> = (0..4)
            .flat_map(|_| {
                atomos_testkit::waited::received(&written, Timeout::Answer).expect("written")
            })
            .collect();
        assert_eq!(
            lines_in(&heard),
            [
                "TESTD round 1",
                "TESTD ok a:1 [a:1]",
                "TESTD ok a:2 [a:2]",
                "TESTD unsent 3"
            ]
        );
        assert!(channel.drained(Timeout::Answer.duration()));
        // An empty backlog takes a record longer than its bound.
        let long = format!("TESTD ok a:long [a:1]\t{}", "x".repeat(4 * one));
        channel.hand(record_of(&long));
        open.send(()).expect("the writer waits");
        assert_eq!(
            lines_in(
                &atomos_testkit::waited::received(&written, Timeout::Answer).expect("written")
            ),
            [long.as_str()]
        );
        // The line refuses the next write: said, and nothing more held.
        channel.hand(record_of("TESTD ok a:6 [a:6]"));
        drop(open);
        writer
            .join()
            .expect("the writer ended at the refused write");
        assert!(channel.lock().ended.is_some());
        assert!(
            journal.said().contains(
                "TESTD unsaid on its line\tit refused a write, and nothing more is written to it: "
            ),
            "{}",
            journal.said()
        );
        assert!(
            !channel.drained(Duration::ZERO),
            "an ended line drains nothing"
        );
        channel.hand(record_of("TESTD ok a:7 [a:7]"));
        assert!(channel.lock().held.is_empty(), "nothing held after its end");
    }

    /// Verifies: REQ-TEST-2. Technique: partition. Oracle: specification (no port, the journal alone).
    #[test]
    fn a_machine_without_the_port_has_no_line_and_what_is_said_is_the_journal_s() {
        // No machine this test runs on has the daemon's port.
        assert!(port().is_none());
        line("TESTD round 2");
        assert!(port().is_none(), "asked once, and the answer kept");
        // No writer to wait for: nothing held, whatever the end, the last
        // line before a reboot or the daemon's end by its guard.
        finish();
        super::last("TESTD rebooting");
        drop(super::Finishing);
        assert!(!super::WRITER.is_completed(), "no writer started");
        assert!(super::finished(
            (&super::WRITER, &super::CHANNEL),
            Duration::ZERO
        ));
    }

    /// Verifies: REQ-TEST-843. Technique: fault-injection. Oracle: specification (a writer that did not start is said, and nothing is held for it).
    #[test]
    fn a_writer_that_did_not_start_is_said_and_the_journal_goes_on_alone() {
        let channel = leaked(super::BACKLOG);
        let journal = Kept::default();
        super::unstarted(None, channel, || journal.clone());
        assert_eq!(
            (journal.said(), channel.lock().ended.clone()),
            (String::new(), None)
        );
        let refused = std::io::Error::from(std::io::ErrorKind::OutOfMemory);
        super::unstarted(Some(refused), channel, || journal.clone());
        assert!(
            journal
                .said()
                .starts_with("TESTD unsaid on its line\tits writer did not start: "),
            "{}",
            journal.said()
        );
        assert!(channel.lock().ended.is_some());
        told(&["TESTD ok a [b:1]"], || journal.clone(), Some(channel));
        assert!(channel.lock().held.is_empty(), "nothing held for no writer");
        assert!(journal.said().ends_with("TESTD ok a [b:1]\n"));
    }

    /// Verifies: REQ-TEST-2. Technique: partition. Oracle: specification (one record a line, a line break folded in both).
    #[test]
    fn a_line_goes_to_the_journal_and_as_one_record_on_the_line() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut file = std::fs::File::options()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(directory.path().join("line"))
            .expect("a file standing for the port");
        let channel = leaked(super::BACKLOG);
        let journal = Kept::default();
        let writer = {
            let file = file.try_clone().expect("the port's writer");
            let journal = journal.clone();
            std::thread::spawn(move || channel.write_out(file, move || journal.clone()))
        };
        told(
            &["TESTD rebooting failed\tfailed:\r\nonce\n"],
            || journal.clone(),
            Some(channel),
        );
        told(
            &["TESTD summary 1 answered"],
            || journal.clone(),
            Some(channel),
        );
        assert!(channel.drained(Timeout::Answer.duration()));
        assert_eq!(
            journal.said(),
            "TESTD rebooting failed\tfailed:; once\nTESTD summary 1 answered\n"
        );
        file.rewind().expect("rewound");
        let mut written = Vec::new();
        file.read_to_end(&mut written).expect("read back");
        assert_eq!(
            lines_in(&written),
            [
                "TESTD rebooting failed\tfailed:; once",
                "TESTD summary 1 answered"
            ]
        );
        drop(writer);
    }

    /// Verifies: REQ-TEST-2. Technique: partition. Oracle: specification (docs/boot/testd.md, "A suite's cases", read by the one reader, `atomos_test_world::answer`).
    #[test]
    fn a_suite_s_answer_and_each_of_its_cases_reach_the_reader_whole() {
        // The daemon's writer and the harness's reader, each the real one:
        // the claim's answer and every case read back as the answers they
        // are, each value whole -- `took` above all, which a line folded
        // into its cases' ran into (the 347b01ad5b effect run, `suited`).
        use atomos_test_world::answer::{Answer as Line, Speaker, Verdict};

        use crate::answer::Answer;
        use crate::answer::suite::{Said, Suite};

        let claim = crate::claim::Claim {
            id: "tests:suite".to_owned(),
            live: false,
            origin: "tests.report:9:7".to_owned(),
            kind: "command-reports".to_owned(),
            fields: Vec::new(),
        };
        let case = |name: &str, verdict, message: &str, took| Said {
            id: atomos_test_world::answer::case(&claim.id, name, 1),
            verdict,
            message: message.to_owned(),
            took: Some(took),
        };
        let answer = Answer::Reported(Box::new(Suite {
            answer: Answer::Failed("1 of 2 cases failed, the first login page".to_owned()),
            cases: vec![
                case("api health", Verdict::Ok, "", 12),
                case("login page", Verdict::Failed, "expected 200", 93),
            ],
        }));
        let said = answer.lines(
            Speaker::Machine,
            &claim,
            (
                None,
                std::time::Duration::from_millis(42),
                1_798_134_594_000,
            ),
        );
        let directory = tempfile::tempdir().expect("a directory");
        let mut file = std::fs::File::options()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(directory.path().join("line"))
            .expect("a file standing for the port");
        let channel = leaked(super::BACKLOG);
        let journal = Kept::default();
        let writer = {
            let file = file.try_clone().expect("the port's writer");
            let journal = journal.clone();
            std::thread::spawn(move || channel.write_out(file, move || journal.clone()))
        };
        told(
            &said.iter().map(String::as_str).collect::<Vec<_>>(),
            || journal.clone(),
            Some(channel),
        );
        assert!(channel.drained(Timeout::Answer.duration()));
        file.rewind().expect("rewound");
        let mut written = Vec::new();
        file.read_to_end(&mut written).expect("read back");
        let reading = atomos_test_world::record::read(&written);
        assert!(reading.damaged.is_empty() && reading.pending == 0);
        let read: Vec<Line> = reading
            .said()
            .lines()
            .map(|line| Line::read(line).unwrap_or_else(|| panic!("an answer: {line:?}")))
            .collect();
        let line = |verdict, id: &str, reason: &str, took| Line {
            reason: reason.to_owned(),
            took: Some(took),
            ..Line::new(Speaker::Machine, verdict, id, "tests.report:9:7")
        };
        // The claim's own line carries its kind, what was asked and when.
        let claimed = Line {
            kind: Some("command-reports".to_owned()),
            asked: Some(atomos_test_world::answer::Said::asked(
                &claim.kind,
                &claim.fields,
                atomos_cryptography::digest::content,
            )),
            at: Some(1_798_134_594_000),
            // Failed as its report says: another answer (M3.226).
            outcome: Some(atomos_test_world::answer::Outcome::Otherwise),
            ..line(
                Verdict::Failed,
                "tests:suite",
                "1 of 2 cases failed, the first login page",
                42,
            )
        };
        assert_eq!(
            read,
            [
                claimed,
                line(Verdict::Ok, "tests:suite/api%20health", "", 12),
                line(
                    Verdict::Failed,
                    "tests:suite/login%20page",
                    "expected 200",
                    93
                ),
            ]
        );
        // The journal's, for a person: the same lines, each its own.
        assert_eq!(journal.said(), format!("{}\n", said.join("\n")));
        drop(writer);
    }

    /// Verifies: REQ-TEST-843. Technique: scenario. Oracle: specification (one writer a line, started once; its end waits for what it holds, and is at once without one).
    #[test]
    fn a_line_gets_one_writer_whose_end_waits_for_what_it_holds() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("line");
        let file: &'static std::fs::File = Box::leak(Box::new(
            std::fs::File::options()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(&path)
                .expect("a file standing for the port"),
        ));
        let started: &'static std::sync::Once = Box::leak(Box::new(std::sync::Once::new()));
        let channel = leaked(super::BACKLOG);
        assert!(
            super::writing(None, (started, channel)).is_none(),
            "no line, no writer"
        );
        assert!(
            super::finished((started, channel), Duration::ZERO),
            "no writer: nothing to wait for"
        );
        for line in [
            "TESTD round 1",
            "TESTD summary 0 answered, 0 failed, 0 elsewhere, 0 unbuilt",
        ] {
            let writer = super::writing(Some(file), (started, channel)).expect("a writer");
            told(&[line], Kept::default, Some(writer));
        }
        assert!(started.is_completed());
        assert!(super::finished(
            (started, channel),
            Timeout::Answer.duration()
        ));
        assert_eq!(
            lines_in(&std::fs::read(&path).expect("written")),
            [
                "TESTD round 1",
                "TESTD summary 0 answered, 0 failed, 0 elsewhere, 0 unbuilt"
            ]
        );
    }

    /// Verifies: REQ-TEST-2. Technique: partition. Oracle: specification (no port, the journal alone).
    #[test]
    fn a_daemon_without_a_line_says_it_to_the_journal_alone() {
        let journal = Kept::default();
        told(&["TESTD ok a [b:1]"], || journal.clone(), None);
        assert_eq!(journal.said(), "TESTD ok a [b:1]\n");
    }

    /// Verifies: REQ-TEST-2. Technique: boundary. Oracle: specification (a line no record carries, said to the journal).
    #[test]
    fn a_line_longer_than_a_record_carries_is_said_to_the_journal() {
        let channel = leaked(super::BACKLOG);
        let long = "x".repeat(record::LONGEST + 1);
        let journal = Kept::default();
        told(&[&long], || journal.clone(), Some(channel));
        let said = journal.said();
        assert!(
            said.ends_with(
                "TESTD unsaid on its line\ta line of 1048577 octets is longer than a record \
                 carries (1048576)\n"
            ),
            "{}",
            &said[said.len() - 120..]
        );
        assert!(channel.lock().held.is_empty(), "nothing handed");
    }

    /// Verifies: REQ-TEST-2. Technique: fault-injection. Oracle: specification (why, said to the journal).
    #[test]
    fn a_line_that_did_not_open_is_said_to_the_journal_and_the_daemon_goes_on_without() {
        let directory = tempfile::tempdir().expect("a directory");
        let journal = Kept::default();
        // A directory opens for no writing.
        assert!(opened_or_said(directory.path(), 1, || journal.clone()).is_none());
        let said = journal.said();
        assert!(
            said.starts_with(&format!(
                "TESTD unsaid on its line\t{} did not open: ",
                directory.path().display()
            )),
            "{said}"
        );
        let journal = Kept::default();
        assert!(opened_or_said(&directory.path().join("absent"), 1, || journal.clone()).is_none());
        assert!(journal.said().is_empty(), "no port is nothing to say");
    }
}
