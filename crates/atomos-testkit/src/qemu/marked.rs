// SPDX-License-Identifier: Apache-2.0

//! A machine stopped by the host's word once it has said its marker whole:
//! for a guest whose script ends by saying it, reading a line from its
//! console and powering off.

use std::time::{Duration, Instant};

use super::{Machine, Said};

impl Machine {
    /// Wait until the machine has said `marker` on a line of its own -- and
    /// with it every line before -- then type the line it waits for before
    /// it powers off, wait until it has stopped, and return what it said.
    ///
    /// For a guest whose script ends by saying `marker`, reading a line from
    /// its console (`read -r _ < /dev/console`) and powering off: the kernel
    /// writes its own last words straight to the port as it stops, past what
    /// the console still holds to send, so a guest that powered off as soon
    /// as it had said its last line could lose that line or cut it in two.
    /// The machine stops on the host's word, which comes only once the host
    /// has read everything up to the marker. A machine that never says it is
    /// not waited for again: what it said is returned at once. The patience
    /// is spent once, over both waits.
    #[must_use]
    pub fn finished_after(&mut self, marker: &str, patience: Duration) -> Said {
        let begun = Instant::now();
        // Its whole lines alone are read ([`Machine::try_waiting_for`]): a
        // marker on a line cut short is not said yet.
        if self
            .try_waiting_for(patience, |said| said.holds_all(&[marker]))
            .is_err()
        {
            return self.said();
        }
        // A guest that powered off by itself as it said the marker hears
        // nothing: its QEMU is gone, and with it the line's other end.
        self.typed_unless_ended("");
        self.finished(patience.saturating_sub(begun.elapsed()))
    }

    /// `line` typed where QEMU still listens: a line QEMU closed as it ended
    /// -- the guest powered off by itself -- takes nothing, and that is no
    /// failure, as a machine that stopped needs no word.
    fn typed_unless_ended(&self, line: &str) {
        use std::io::{ErrorKind, Write as _};
        let closed = |error: &std::io::Error| {
            matches!(
                error.kind(),
                ErrorKind::BrokenPipe | ErrorKind::ConnectionReset
            )
        };
        self.line
            .as_ref()
            .expect("QEMU opened the serial line before it ended")
            .write_all(format!("{line}\r").as_bytes())
            .or_else(|error| if closed(&error) { Ok(()) } else { Err(error) })
            .expect("the line is typed, or closed as QEMU ended");
    }
}

#[cfg(test)]
mod tests {
    use crate::qemu::tests::ended_before_its_line;

    /// Verifies: REQ-TEST-652. Technique: partition. Oracle: specification
    /// (what is typed on the line, and what is returned).
    ///
    /// The partition: a machine that said its marker on a whole line is told
    /// to stop -- a line typed on its serial line -- and what it said is
    /// returned whole; one whose marker is still a line cut short, or that
    /// never said it, is told nothing and not waited for again; one that
    /// powered off by itself, its line closed, takes the word without a
    /// failure.
    #[test]
    fn a_machine_is_told_to_stop_only_once_its_marker_has_come_whole() {
        use std::io::Read as _;
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let patience = crate::timeout::Timeout::Boot.duration();
        // Never said, or said on a line cut short: told nothing -- a word
        // typed on a machine without a line would fail the test -- and
        // returned at once, as its QEMU has ended.
        for said in ["PROBE handover 1\n", "PROBE handover 1\nPROBE do"] {
            let mut machine = ended_before_its_line(temporary.path(), said);
            let started = std::time::Instant::now();
            assert_eq!(
                machine.finished_after("PROBE done", patience).console(),
                said
            );
            assert!(started.elapsed() < crate::timeout::Timeout::Answer.duration());
        }
        // Said whole: the empty line typed, and everything said returned.
        let said = "PROBE cmdline console=ttyS0 a long line\nPROBE done\nreboot: Power down\n";
        let mut machine = ended_before_its_line(temporary.path(), said);
        let (ours, mut theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
        machine.line = Some(ours);
        assert_eq!(
            machine.finished_after("PROBE done", patience).console(),
            said
        );
        drop(machine);
        let mut typed = String::new();
        theirs.read_to_string(&mut typed).expect("what was typed");
        assert_eq!(typed, "\r");
        // Said whole by a machine that powered off by itself, its QEMU gone
        // and the line's other end with it: nothing typed, nothing failed.
        let mut machine = ended_before_its_line(temporary.path(), said);
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
        drop(theirs);
        machine.line = Some(ours);
        assert_eq!(
            machine.finished_after("PROBE done", patience).console(),
            said
        );
    }
}
