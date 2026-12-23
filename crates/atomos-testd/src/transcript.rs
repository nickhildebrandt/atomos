// SPDX-License-Identifier: Apache-2.0

//! The daemon's transcript (docs/boot/testd.md, "Its transcript"): every
//! line the daemon says, said on its standard output -- the unit gives it
//! to the journal and the console, for people -- and written as a numbered
//! record ([`atomos_test_answer::transcript`]) on the port its judge reads,
//! where whoever runs the machine gave it one: never torn by the kernel's
//! lines, which share the console and not the port.
//!
//! The port is found by its name as the kernel gives it
//! (`/sys/class/virtio-ports/<port>/name`) and opened by the node the kernel
//! makes for it (`/dev/<port>`), so that no rule of udev's has to have run
//! first. The guest's driver lets one process hold a port open at a time,
//! and the daemon opens it once, as it begins, and holds it to its end --
//! not inherited by what it runs, as the standard library opens every file
//! (`O_CLOEXEC`) -- so that it is the port's one writer. Each record is
//! written whole under one lock, so that two threads' records never mix.
//!
//! The transcript is a value, never the process's: the daemon makes the
//! one of its port as it begins and hands it to whatever says a line, and a
//! test makes its own, so that what one test says never lands in
//! another's.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

/// The name of the port, as QEMU's `virtserialport` names it
/// (`atomos_qemu::machine::TRANSCRIPT_PORT`).
pub(crate) const NAME: &str = atomos_namespace::reverse_domain!("transcript");

/// Where the kernel lists each virtio-serial port with its name.
const PORTS: &str = "/sys/class/virtio-ports";

/// Where the kernel makes each port's node.
const NODES: &str = "/dev";

/// A transcript: what says a line is handed the one it says it into. The
/// daemon makes the one of its port as it begins ([`Transcript::begun`]) and
/// hands it to everything that says a line; a test makes its own, so that
/// no test's lines land in another's. One with no port says its lines on
/// the standard output alone ([`Transcript::default`]).
#[derive(Default)]
pub(crate) struct Transcript {
    /// The port, once found and opened, and the number its next record
    /// takes; none where there is no port, or once a record could not be
    /// written to it.
    port: Mutex<Option<Port>>,
}

/// The open port and the number of its next record.
struct Port {
    /// The port, or a test's stand-in for it.
    written: Box<dyn std::io::Write + Send>,
    /// The number the next record takes: 1 for the first of this start.
    next: u64,
}

/// The node of the port called `name`, as the kernel lists it under `ports`
/// and makes it under `nodes`: none where no port is called so -- whoever
/// runs the machine gave it none.
fn node(ports: &Path, nodes: &Path, name: &str) -> Option<PathBuf> {
    std::fs::read_dir(ports)
        .ok()?
        .filter_map(Result::ok)
        .find(|port| {
            std::fs::read_to_string(port.path().join("name"))
                .is_ok_and(|named| named.trim_end_matches('\n') == name)
        })
        .map(|port| nodes.join(port.file_name()))
}

impl Transcript {
    /// The transcript of this start: the port opened, its records to be
    /// numbered from 1. Where the machine has no such port nothing is
    /// written but the standard output; where it has one that does not
    /// open, why is said there.
    pub(crate) fn begun() -> Self {
        Self::begun_at(Path::new(PORTS), Path::new(NODES))
    }

    /// [`Transcript::begun`], the ports listed under `ports` and their nodes
    /// made under `nodes`.
    fn begun_at(ports: &Path, nodes: &Path) -> Self {
        let Some(node) = node(ports, nodes, NAME) else {
            return Self::default();
        };
        match std::fs::OpenOptions::new().write(true).open(&node) {
            Ok(port) => Self::on(Box::new(port)),
            Err(why) => {
                console(&format!(
                    "TESTD transcript unwritten\t{}: {why}",
                    node.display()
                ));
                Self::default()
            }
        }
    }

    /// The transcript on `written`: the port, or a test's stand-in.
    fn on(written: Box<dyn std::io::Write + Send>) -> Self {
        Self {
            port: Mutex::new(Some(Port { written, next: 1 })),
        }
    }

    /// Say `text`, a line or several: on the standard output, and each line
    /// as a record of the transcript where it has a port. A record that
    /// cannot be written ends the transcript -- a record lost would leave
    /// its judge a gap it could not tell from one never said -- and why is
    /// said on the standard output; the judge finds the transcript ended
    /// there. Each record is written whole under the transcript's lock, so
    /// that two threads' records never mix.
    pub(crate) fn say(&self, text: &str) {
        let mut port = self.port.lock().unwrap_or_else(PoisonError::into_inner);
        for line in atomos_test_answer::transcript::lines(text) {
            console(line);
            let Some(open) = port.as_mut() else {
                continue;
            };
            let number = open.next;
            let record = atomos_test_answer::transcript::record(number, line);
            match open.written.write_all(record.as_bytes()) {
                Ok(()) => open.next += 1,
                Err(why) => {
                    *port = None;
                    console(&format!("TESTD transcript ended\trecord {number}: {why}"));
                }
            }
        }
    }

    /// Lines written to it, each said into it as it ends ([`Lines`]).
    pub(crate) fn lines(&self) -> Lines<'_> {
        Lines {
            transcript: self,
            begun: Vec::new(),
        }
    }
}

/// What is written to it said into its transcript ([`Transcript::say`]) a
/// line at a time, as each line ends: for what writes its lines to a writer,
/// the places [`crate::full`] fills among them. A line not ended when it is
/// dropped is said then.
pub(crate) struct Lines<'transcript> {
    /// The transcript each line is said into.
    transcript: &'transcript Transcript,
    /// What was written of a line not yet ended.
    begun: Vec<u8>,
}

impl std::io::Write for Lines<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.begun.extend_from_slice(bytes);
        while let Some(end) = self.begun.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = self.begun.drain(..=end).collect();
            self.transcript.say(&String::from_utf8_lossy(&line));
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for Lines<'_> {
    fn drop(&mut self) {
        if !self.begun.is_empty() {
            self.transcript.say(&String::from_utf8_lossy(&self.begun));
        }
    }
}

/// `line` on the standard output alone.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn console(line: &str) {
    println!("{line}");
}

#[cfg(test)]
impl Transcript {
    /// A transcript of a test's own, and what was said into it so far, line
    /// by line, as its judge reads it back
    /// ([`atomos_test_answer::transcript::read`]).
    pub(crate) fn kept() -> (Self, impl Fn() -> String) {
        let kept = tests::Kept::default();
        let transcript = Self::on(Box::new(kept.clone()));
        let said = move || {
            let written = kept.written.lock().expect("kept").clone();
            atomos_test_answer::transcript::read(&written)
                .expect("whole records")
                .said()
                .to_owned()
        };
        (transcript, said)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::{Transcript, node};

    /// A port that keeps what is written to it, or refuses every write.
    #[derive(Clone, Default)]
    pub(super) struct Kept {
        pub(super) written: Arc<Mutex<Vec<u8>>>,
        refuses: bool,
    }

    impl std::io::Write for Kept {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.refuses {
                return Err(std::io::Error::other("the host's end is gone"));
            }
            self.written.lock().expect("kept").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A port whose host stops reading once `room` bytes are written, as a
    /// virtio port's writer waits while the host's end is full: the write
    /// past it says so on `full`, and waits until the test sends on `read`.
    struct Slow {
        kept: Kept,
        room: usize,
        full: Option<std::sync::mpsc::Sender<()>>,
        read: std::sync::mpsc::Receiver<()>,
    }

    impl std::io::Write for Slow {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let held = self.kept.written.lock().expect("kept").len();
            if held + bytes.len() > self.room
                && let Some(full) = self.full.take()
            {
                full.send(()).expect("told");
                self.read.recv().expect("read again");
            }
            std::io::Write::write(&mut self.kept, bytes)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn the_port_is_found_by_the_name_the_kernel_gives_it() {
        // Oracle: the kernel's layout, /sys/class/virtio-ports/<port>/name
        // and /dev/<port> (drivers/char/virtio_console.c).
        let ports = tempfile::tempdir().expect("a directory");
        for (port, name) in [
            ("vport1p1", "de.ts13.atomos.testd"),
            ("vport1p2", "de.ts13.atomos.transcript"),
        ] {
            std::fs::create_dir(ports.path().join(port)).expect("a port");
            std::fs::write(ports.path().join(port).join("name"), format!("{name}\n"))
                .expect("its name");
        }
        assert_eq!(
            node(ports.path(), std::path::Path::new("/dev"), super::NAME),
            Some(std::path::PathBuf::from("/dev/vport1p2"))
        );
        assert_eq!(
            node(
                ports.path(),
                std::path::Path::new("/dev"),
                "de.ts13.atomos.clock"
            ),
            None,
            "a port not given"
        );
        assert_eq!(
            node(
                &ports.path().join("none"),
                std::path::Path::new("/dev"),
                super::NAME
            ),
            None,
            "a machine with no virtio-serial port at all"
        );
    }

    #[test]
    fn every_line_said_is_a_record_numbered_from_one_that_its_judge_reads_back() {
        // Oracle: the one reader, atomos_test_answer::transcript::read.
        let kept = Kept::default();
        let transcript = Transcript::on(Box::new(kept.clone()));
        transcript.say("TESTD round 1");
        transcript.say("TESTD ok a:b [x]\t\ttook=1\nTESTD summary 1 answered, 0 failed\n");
        {
            use std::io::Write as _;
            let mut lines = transcript.lines();
            write!(lines, "TESTD full / 4096\nTESTD full").expect("written");
            lines.flush().expect("flushed");
            write!(lines, " done").expect("written");
        }
        transcript.say("TESTD way 9.9.9.9 wan");
        let written = kept.written.lock().expect("kept").clone();
        assert!(
            written.starts_with(b"1 13 TESTD round 1\n2 "),
            "{written:?}"
        );
        assert_eq!(
            atomos_test_answer::transcript::read(&written)
                .and_then(atomos_test_answer::transcript::Transcript::ended)
                .expect("whole"),
            "TESTD round 1\nTESTD ok a:b [x]\t\ttook=1\nTESTD summary 1 answered, 0 failed\n\
             TESTD full / 4096\nTESTD full done\nTESTD way 9.9.9.9 wan\n"
        );
    }

    #[test]
    fn a_port_its_host_does_not_read_holds_the_daemon_until_it_does_and_loses_no_line() {
        // Fault injection: the host's end full -- it reads nothing once 4096
        // bytes are written, for as long as the test holds it. Oracle: the
        // one reader -- every line said, numbered, none dropped: the daemon
        // waits on a full port, and never goes past a line silently.
        let kept = Kept::default();
        let (full, filled) = std::sync::mpsc::channel();
        let (read, reading) = std::sync::mpsc::channel();
        let transcript = Transcript::on(Box::new(Slow {
            kept: kept.clone(),
            room: 4096,
            full: Some(full),
            read: reading,
        }));
        let lines: Vec<String> = (1..=200)
            .map(|n| format!("TESTD ok a:{n} [x:1]\t\ttook=1\tasked={}", "q".repeat(48)))
            .collect();
        std::thread::scope(|scope| {
            let saying = scope.spawn(|| lines.iter().for_each(|line| transcript.say(line)));
            filled.recv().expect("the port filled");
            assert!(!saying.is_finished(), "it went on past a full port");
            read.send(()).expect("read again");
            saying.join().expect("said");
        });
        let expected: String = lines
            .iter()
            .flat_map(|line| [line.as_str(), "\n"])
            .collect();
        assert_eq!(
            atomos_test_answer::transcript::read(&kept.written.lock().expect("kept"))
                .and_then(atomos_test_answer::transcript::Transcript::ended),
            Ok(expected)
        );
    }

    #[test]
    fn two_transcripts_said_into_at_once_each_hold_their_own_lines_and_no_other_s() {
        // The breaker of a transcript the process shares: two sayers on two
        // threads at once, as two tests of one binary are. Oracle: the one
        // reader -- each holds its own lines, numbered from 1, and none of
        // the other's.
        let (one, other) = (Kept::default(), Kept::default());
        let (first, second) = (
            Transcript::on(Box::new(one.clone())),
            Transcript::on(Box::new(other.clone())),
        );
        let said = |word: &str| -> Vec<String> {
            (1..=100).map(|n| format!("TESTD {word} {n}")).collect()
        };
        std::thread::scope(|scope| {
            scope.spawn(|| said("round").iter().for_each(|line| first.say(line)));
            scope.spawn(|| said("rebooting").iter().for_each(|line| second.say(line)));
        });
        for (kept, word) in [(one, "round"), (other, "rebooting")] {
            let expected: String = said(word)
                .iter()
                .flat_map(|line| [line.as_str(), "\n"])
                .collect();
            assert_eq!(
                atomos_test_answer::transcript::read(&kept.written.lock().expect("kept"))
                    .and_then(atomos_test_answer::transcript::Transcript::ended),
                Ok(expected),
                "{word}"
            );
        }
    }

    #[test]
    fn a_record_the_port_refuses_ends_the_transcript() {
        // The breaker: the port refuses a write. Nothing is written after it,
        // so that no later record stands where the refused one is missing.
        let transcript = Transcript::on(Box::new(Kept {
            refuses: true,
            ..Kept::default()
        }));
        transcript.say("TESTD round 1");
        assert!(transcript.port.lock().expect("the port").is_none(), "ended");
        // Said on the standard output alone from now on.
        transcript.say("TESTD summary 0 answered, 0 failed");
        assert!(transcript.port.lock().expect("the port").is_none());
    }

    #[test]
    fn a_start_without_the_port_says_its_lines_on_its_standard_output_alone() {
        let transcript = Transcript::default();
        transcript.say("TESTD summary 0 answered, 0 failed");
        assert!(transcript.port.lock().expect("the port").is_none());
    }

    #[test]
    fn a_start_begins_on_the_port_the_kernel_lists_and_says_why_where_it_does_not_open() {
        // Technique: equivalence partitioning: no such port, a port whose
        // node opens, one whose node does not. A file stands in for the
        // node.
        let ports = tempfile::tempdir().expect("a directory");
        let nodes = tempfile::tempdir().expect("a directory");
        let transcript = Transcript::begun_at(ports.path(), nodes.path());
        assert!(
            transcript.port.lock().expect("the port").is_none(),
            "no port given"
        );
        std::fs::create_dir(ports.path().join("vport2p1")).expect("a port");
        std::fs::write(
            ports.path().join("vport2p1/name"),
            "de.ts13.atomos.transcript\n",
        )
        .expect("its name");
        let transcript = Transcript::begun_at(ports.path(), nodes.path());
        assert!(
            transcript.port.lock().expect("the port").is_none(),
            "its node not made"
        );
        std::fs::write(nodes.path().join("vport2p1"), "").expect("its node");
        let transcript = Transcript::begun_at(ports.path(), nodes.path());
        transcript.say("TESTD round 1");
        drop(transcript);
        assert_eq!(
            std::fs::read_to_string(nodes.path().join("vport2p1")).expect("written"),
            "1 13 TESTD round 1\n"
        );
    }
}
