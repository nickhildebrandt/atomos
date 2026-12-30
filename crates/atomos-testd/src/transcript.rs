// SPDX-License-Identifier: Apache-2.0

//! The daemon's transcript (docs/boot/testd.md, "Its transcript"): every
//! line the daemon says, said on its standard output -- the unit gives it
//! to the journal and the console, for people -- and written as a numbered
//! record ([`atomos_test_world::transcript`]) on the port its judge reads,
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

/// The port, once [`begin`] found and opened it, and the number its next
/// record takes.
static PORT: Mutex<Option<Port>> = Mutex::new(None);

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

/// Begin the transcript of this start: the port opened, its records to be
/// numbered from 1. Where the machine has no such port nothing is written
/// but the standard output; where it has one that does not open, why is
/// said there.
pub(crate) fn begin() {
    begin_at(Path::new(PORTS), Path::new(NODES));
}

/// [`begin`], the ports listed under `ports` and their nodes made under
/// `nodes`.
fn begin_at(ports: &Path, nodes: &Path) {
    let Some(node) = node(ports, nodes, NAME) else {
        return;
    };
    match std::fs::OpenOptions::new().write(true).open(&node) {
        Ok(port) => begin_on(Box::new(port)),
        Err(why) => console(&format!(
            "TESTD transcript unwritten\t{}: {why}",
            node.display()
        )),
    }
}

/// Begin the transcript on `written`: the port, or a test's stand-in.
fn begin_on(written: Box<dyn std::io::Write + Send>) {
    *PORT.lock().unwrap_or_else(PoisonError::into_inner) = Some(Port { written, next: 1 });
}

/// Say `text`, a line or several: on the standard output, and each line as
/// a record of the transcript where it was begun. A record that cannot be
/// written ends the transcript -- a record lost would leave its judge a
/// gap it could not tell from one never said -- and why is said on the
/// standard output; the judge finds the transcript ended there.
pub(crate) fn say(text: &str) {
    let mut port = PORT.lock().unwrap_or_else(PoisonError::into_inner);
    for line in atomos_test_world::transcript::lines(text) {
        console(line);
        let Some(open) = port.as_mut() else {
            continue;
        };
        let number = open.next;
        let record = atomos_test_world::transcript::record(number, line);
        match open.written.write_all(record.as_bytes()) {
            Ok(()) => open.next += 1,
            Err(why) => {
                *port = None;
                console(&format!("TESTD transcript ended\trecord {number}: {why}"));
            }
        }
    }
}

/// What is written to it said ([`say`]) a line at a time, as each line
/// ends: for what writes its lines to a writer, the places
/// [`crate::full`] fills among them. A line not ended when it is dropped
/// is said then.
#[derive(Debug, Default)]
pub(crate) struct Lines {
    /// What was written of a line not yet ended.
    begun: Vec<u8>,
}

impl std::io::Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.begun.extend_from_slice(bytes);
        while let Some(end) = self.begun.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = self.begun.drain(..=end).collect();
            say(&String::from_utf8_lossy(&line));
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for Lines {
    fn drop(&mut self) {
        if !self.begun.is_empty() {
            say(&String::from_utf8_lossy(&self.begun));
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
mod tests {
    use std::sync::{Arc, Mutex};

    use super::{PORT, begin_on, node, say};

    /// A port that keeps what is written to it, or refuses every write.
    #[derive(Clone, Default)]
    struct Kept {
        written: Arc<Mutex<Vec<u8>>>,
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
        // Oracle: the one reader, atomos_test_world::transcript::read.
        let _turn = crate::tests::TRANSCRIPT_TURN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let kept = Kept::default();
        begin_on(Box::new(kept.clone()));
        say("TESTD round 1");
        say("TESTD ok a:b [x]\t\ttook=1\nTESTD summary 1 answered, 0 failed\n");
        {
            use std::io::Write as _;
            let mut lines = super::Lines::default();
            write!(lines, "TESTD full / 4096\nTESTD full").expect("written");
            lines.flush().expect("flushed");
            write!(lines, " done").expect("written");
        }
        say("TESTD way 9.9.9.9 wan");
        *PORT.lock().expect("the port") = None;
        let written = kept.written.lock().expect("kept").clone();
        assert!(
            written.starts_with(b"1 13 TESTD round 1\n2 "),
            "{written:?}"
        );
        assert_eq!(
            atomos_test_world::transcript::read(&written)
                .and_then(atomos_test_world::transcript::Transcript::ended)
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
        let _turn = crate::tests::TRANSCRIPT_TURN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let kept = Kept::default();
        let (full, filled) = std::sync::mpsc::channel();
        let (read, reading) = std::sync::mpsc::channel();
        begin_on(Box::new(Slow {
            kept: kept.clone(),
            room: 4096,
            full: Some(full),
            read: reading,
        }));
        let lines: Vec<String> = (1..=200)
            .map(|n| format!("TESTD ok a:{n} [x:1]\t\ttook=1\tasked={}", "q".repeat(48)))
            .collect();
        let saying = {
            let lines = lines.clone();
            std::thread::spawn(move || lines.iter().for_each(|line| say(line)))
        };
        filled.recv().expect("the port filled");
        assert!(!saying.is_finished(), "it went on past a full port");
        read.send(()).expect("read again");
        saying.join().expect("said");
        *PORT.lock().expect("the port") = None;
        let expected: String = lines
            .iter()
            .flat_map(|line| [line.as_str(), "\n"])
            .collect();
        assert_eq!(
            atomos_test_world::transcript::read(&kept.written.lock().expect("kept"))
                .and_then(atomos_test_world::transcript::Transcript::ended),
            Ok(expected)
        );
    }

    #[test]
    fn a_record_the_port_refuses_ends_the_transcript() {
        // The breaker: the port refuses a write. Nothing is written after it,
        // so that no later record stands where the refused one is missing.
        let _turn = crate::tests::TRANSCRIPT_TURN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        begin_on(Box::new(Kept {
            refuses: true,
            ..Kept::default()
        }));
        say("TESTD round 1");
        assert!(PORT.lock().expect("the port").is_none(), "ended");
        // Said on the standard output alone from now on.
        say("TESTD summary 0 answered, 0 failed");
        assert!(PORT.lock().expect("the port").is_none());
    }

    #[test]
    fn a_start_without_the_port_says_its_lines_on_its_standard_output_alone() {
        let _turn = crate::tests::TRANSCRIPT_TURN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *PORT.lock().expect("the port") = None;
        say("TESTD summary 0 answered, 0 failed");
        assert!(PORT.lock().expect("the port").is_none());
    }

    #[test]
    fn a_start_begins_on_the_port_the_kernel_lists_and_says_why_where_it_does_not_open() {
        // Technique: equivalence partitioning: no such port, a port whose
        // node opens, one whose node does not. A file stands in for the
        // node.
        let _turn = crate::tests::TRANSCRIPT_TURN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ports = tempfile::tempdir().expect("a directory");
        let nodes = tempfile::tempdir().expect("a directory");
        super::begin_at(ports.path(), nodes.path());
        assert!(PORT.lock().expect("the port").is_none(), "no port given");
        std::fs::create_dir(ports.path().join("vport2p1")).expect("a port");
        std::fs::write(
            ports.path().join("vport2p1/name"),
            "de.ts13.atomos.transcript\n",
        )
        .expect("its name");
        super::begin_at(ports.path(), nodes.path());
        assert!(
            PORT.lock().expect("the port").is_none(),
            "its node not made"
        );
        std::fs::write(nodes.path().join("vport2p1"), "").expect("its node");
        super::begin_at(ports.path(), nodes.path());
        say("TESTD round 1");
        *PORT.lock().expect("the port") = None;
        assert_eq!(
            std::fs::read_to_string(nodes.path().join("vport2p1")).expect("written"),
            "1 13 TESTD round 1\n"
        );
    }
}
