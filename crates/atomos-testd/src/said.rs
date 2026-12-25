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
//! ([`port`]): the port has one opener at a time. It is the process's, as
//! standard output is, and held while a record is written, so that no two
//! of the daemon's threads write into each other's record.

use std::io::Write as _;
use std::sync::{Mutex, OnceLock};

/// The daemon's line, once it was first asked for: the port, or none.
static LINE: OnceLock<Option<std::fs::File>> = OnceLock::new();

/// Held while a record is written on the line.
static WRITING: Mutex<()> = Mutex::new(());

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

/// Say `line`: to the journal, and as a record on the daemon's line where
/// it has one. A line it says is one line: a line break in what it says --
/// a command's complaint, say -- is folded into `; `, as a failed command's
/// lines are said (docs/boot/testd.md), in the journal and in the record
/// alike, so that no text the daemon did not write -- a command's output --
/// ever reads as a line of its own, an answer it never gave.
///
/// The journal first, and let go before the record: a record waits while
/// nobody is on the harness's end of the port, or while it drains slowly,
/// and neither a person reading the journal nor another of the daemon's
/// threads writing to its standard output is kept waiting for it.
pub(crate) fn line(line: &str) {
    told(&[line], journal, port());
}

/// Each of `lines` said, as [`line`] says one.
pub(crate) fn lines<'a>(lines: impl IntoIterator<Item = &'a str>) {
    lines.into_iter().for_each(line);
}

/// Say an answer, the lines that say it ([`crate::answer::Answer::lines`]):
/// a claim's and, for a suite, each case's after it, each a line of the
/// journal's, and all of them one record, a line each -- the claim and its
/// cases read together and whole, as [`line`] says each.
pub(crate) fn answered(lines: &[String]) {
    told(
        &lines.iter().map(String::as_str).collect::<Vec<_>>(),
        journal,
        port(),
    );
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
/// gives, each ended, the journal let go, and then as one record on `onto`
/// where the daemon has a line, a line each, held while it is written
/// ([`WRITING`]): what it could not write is said to the journal, never
/// fatal -- the daemon's answers are the journal's as well.
fn told<J: std::io::Write>(lines: &[&str], journal: impl Fn() -> J, onto: Option<&std::fs::File>) {
    let lines: Vec<_> = lines.iter().map(|line| folded(line)).collect();
    {
        // The journal held for these lines alone, never while the record
        // waits for the port.
        let mut journal = journal();
        for line in &lines {
            let _ = writeln!(journal, "{line}");
        }
        let _ = journal.flush();
    }
    let Some(onto) = onto else {
        return;
    };
    let written = atomos_test_world::record::encoded(&lines.join("\n"))
        .map_err(|error| atomos_error::said(&error))
        .and_then(|record| {
            // No thread panics while it holds the line: `write_all` does
            // not, so a poisoned lock still holds whole records.
            let _held = WRITING
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut onto = onto;
            onto.write_all(&record)
                .map_err(|error| atomos_error::said(&error))
        });
    if let Err(why) = written {
        let mut journal = journal();
        let _ = writeln!(journal, "TESTD unsaid on its line\t{why}");
        let _ = journal.flush();
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Seek as _, Write as _};
    use std::sync::{Arc, Mutex, mpsc};

    use atomos_testkit::timeout::Timeout;

    use super::{journal, line, opened_or_said, port, told};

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

    /// Verifies: REQ-TEST-2. Technique: fault-injection. Oracle: observation (another thread's journal line written while a record waits).
    /// The port's harness end full and read by nobody -- a record's write
    /// waits for room there -- and the daemon's journal, its standard
    /// output, still taken and written by another of its threads: the
    /// journal is let go before the record is written (review finding 4,
    /// 2026-12-25).
    #[test]
    fn a_record_that_waits_for_the_port_keeps_no_journal_line_waiting() {
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().expect("a line");
        // Filled until it takes no octet more: the next write waits.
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
        let port = std::fs::File::from(std::os::fd::OwnedFd::from(ours));
        // The record's writer, which tells once it holds the journal: the
        // daemon's own, its standard output.
        let (holding, held) = mpsc::channel();
        let (written, waited) = mpsc::channel();
        let writer = std::thread::spawn(move || {
            told(
                &["TESTD ok waiting [a:1]"],
                || {
                    let journal = journal();
                    let _ = holding.send(());
                    journal
                },
                Some(&port),
            );
            let _ = written.send(());
        });
        atomos_testkit::waited::received(&held, Timeout::Answer)
            .expect("the record's writer took the journal");
        let (said, other) = mpsc::channel();
        let another = std::thread::spawn(move || {
            told(&["TESTD ok another [a:2]"], journal, None);
            let _ = said.send(());
        });
        assert_eq!(
            atomos_testkit::waited::received(&other, Timeout::Answer),
            Ok(()),
            "another thread's journal line was kept waiting by a record waiting for the port"
        );
        assert!(
            waited.try_recv().is_err(),
            "the record waits for room on the port"
        );
        // The harness's end gone: the record's write refused, which it says
        // to the journal, and its writer ends.
        drop(theirs);
        assert_eq!(
            atomos_testkit::waited::received(&waited, Timeout::Answer),
            Ok(())
        );
        writer.join().expect("the record's writer ended");
        another.join().expect("the other ended");
    }

    /// Verifies: REQ-TEST-2. Technique: partition. Oracle: specification (no port, the journal alone).
    #[test]
    fn a_machine_without_the_port_has_no_line_and_what_is_said_is_the_journal_s() {
        // No machine this test runs on has the daemon's port.
        assert!(port().is_none());
        line("TESTD round 2");
        assert!(port().is_none(), "asked once, and the answer kept");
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
        let journal = Kept::default();
        told(
            &["TESTD rebooting failed\tfailed:\r\nonce\n"],
            || journal.clone(),
            Some(&file),
        );
        told(
            &["TESTD summary 1 answered"],
            || journal.clone(),
            Some(&file),
        );
        assert_eq!(
            journal.said(),
            "TESTD rebooting failed\tfailed:; once\nTESTD summary 1 answered\n"
        );
        file.rewind().expect("rewound");
        let mut written = Vec::new();
        file.read_to_end(&mut written).expect("read back");
        let reading = atomos_test_world::record::read(&written);
        assert_eq!(
            reading.lines,
            [
                "TESTD rebooting failed\tfailed:; once",
                "TESTD summary 1 answered"
            ]
        );
        assert!(reading.damaged.is_empty() && reading.pending == 0);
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
            (None, std::time::Duration::from_millis(42)),
        );
        let directory = tempfile::tempdir().expect("a directory");
        let mut file = std::fs::File::options()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(directory.path().join("line"))
            .expect("a file standing for the port");
        let journal = Kept::default();
        told(
            &said.iter().map(String::as_str).collect::<Vec<_>>(),
            || journal.clone(),
            Some(&file),
        );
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
        assert_eq!(
            read,
            [
                line(
                    Verdict::Failed,
                    "tests:suite",
                    "1 of 2 cases failed, the first login page",
                    42
                ),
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
    }

    /// Verifies: REQ-TEST-2. Technique: partition. Oracle: specification (no port, the journal alone).
    #[test]
    fn a_daemon_without_a_line_says_it_to_the_journal_alone() {
        let journal = Kept::default();
        told(&["TESTD ok a [b:1]"], || journal.clone(), None);
        assert_eq!(journal.said(), "TESTD ok a [b:1]\n");
    }

    /// Verifies: REQ-TEST-2. Technique: fault-injection. Oracle: specification (the failure said to the journal).
    #[test]
    fn a_record_that_cannot_be_written_is_said_to_the_journal() {
        // A file opened for reading alone refuses every write.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("line");
        std::fs::write(&path, b"").expect("written");
        let line = std::fs::File::open(&path).expect("opened");
        let journal = Kept::default();
        told(&["TESTD ok a [b:1]"], || journal.clone(), Some(&line));
        let said = journal.said();
        assert!(
            said.starts_with("TESTD ok a [b:1]\nTESTD unsaid on its line\t"),
            "{said}"
        );
        // A line longer than a record carries is said so too.
        let long = "x".repeat(atomos_test_world::record::LONGEST + 1);
        let journal = Kept::default();
        told(&[&long], || journal.clone(), Some(&line));
        let said = journal.said();
        assert!(
            said.ends_with(
                "TESTD unsaid on its line\ta line of 1048577 octets is longer than a record \
                 carries (1048576)\n"
            ),
            "{}",
            &said[said.len() - 120..]
        );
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
