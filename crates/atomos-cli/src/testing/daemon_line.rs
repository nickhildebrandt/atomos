// SPDX-License-Identifier: Apache-2.0

//! A machine's line to its test daemon (docs/boot/testd.md, "Asked on its
//! line", "Said on its line"): the virtio console port `de.ts13.atomos.testd`,
//! a socket QEMU listens on outside the machine. What the daemon is asked is
//! written on it; what it says comes back on it, a record a line
//! ([`atomos_test_world::record`]), which QEMU writes to the line's log as it
//! hands it to this end -- the log a run reads the daemon's answers from.
//!
//! The line itself is the launch's ([`atomos_qemu::launch::Launched::asked`],
//! [`atomos_qemu::launch::Launched::tell`]): connected as the machine starts
//! -- the machine's end waits to write while nobody is connected to the
//! socket (Linux's `virtio_console` holds a write until the host's end is
//! open) -- drained for its life, and shut down with the machine. What is
//! here is what a run makes of its log.
//!
//! What of the log is no record fails the read, said with where it lies and
//! why: the daemon is the line's only writer, so damage is a reset or a
//! defect, and a line it hid -- `TESTD failed ...` among them -- would
//! otherwise read as never said. A record not whole at the end is not said
//! yet while QEMU runs, and is damage once QEMU has ended. The one stretch
//! excused is the one a reset `atomos test` itself causes may leave, which
//! it declares as it causes it ([`Line::resetting`]), reckoned as the test
//! kit reckons it ([`atomos_test_world::lost`]); a reboot the daemon asks
//! for itself ends its records whole, and declares nothing.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error, bail};
use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};
use atomos_test_world::{lost, record};

/// What a machine's daemon says on its line, as QEMU logs it, and the resets
/// `atomos test` caused on it.
#[derive(Debug)]
pub(super) struct Line {
    /// QEMU's log of everything said on it.
    log: PathBuf,
    /// The log's length as each reset `atomos test` caused was declared, in
    /// the order they were: each excuses the one stretch it may leave.
    resets: Vec<usize>,
}

impl Line {
    /// The line whose log is `log`.
    pub(super) fn logged(log: PathBuf) -> Self {
        Self {
            log,
            resets: Vec::new(),
        }
    }

    /// QEMU's log of the line, watched for what QEMU writes to it
    /// (`inotify(7)`): a descriptor readable once it was written, set not to
    /// block, which a wait on the machine's console is told to listen to
    /// ([`atomos_qemu::serial::Log::until`]). The log is made before QEMU
    /// starts ([`atomos_qemu::machine::Machine::started`]), so it is there to
    /// watch from the start; where it is not -- a stand-in's line -- it is
    /// made empty, as QEMU appends to it.
    ///
    /// # Errors
    ///
    /// It cannot be made, or the kernel cannot watch it.
    pub(super) fn watched(&self) -> Result<OwnedFd, std::io::Error> {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log)?;
        let written = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)?;
        inotify::add_watch(&written, &self.log, WatchFlags::MODIFY)?;
        Ok(written)
    }

    /// QEMU's log of everything said on it.
    pub(super) fn log(&self) -> &Path {
        &self.log
    }

    /// A reset `atomos test` is about to cause -- its hypervisor's reset
    /// button pressed -- declared before it is asked for, as the reset may
    /// cut the record in flight whether or not the hypervisor's answer
    /// comes back: the log's length now, after which the one stretch the
    /// reset may leave is excused.
    pub(super) fn resetting(&mut self) {
        let length = std::fs::metadata(&self.log).map_or(0, |log| log.len());
        self.resets
            .push(usize::try_from(length).unwrap_or(usize::MAX));
    }

    /// Everything the daemon of the machine `name` has said on it so far,
    /// each line whole and ended -- where QEMU `ended`, nothing more to
    /// come.
    ///
    /// # Errors
    ///
    /// Its log cannot be read, or holds what is no record -- or, where QEMU
    /// `ended`, a record not whole at its end -- that no reset `atomos
    /// test` declared ([`Self::resetting`]) explains: each such stretch,
    /// where it lies and why.
    pub(super) fn said(&self, name: &str, ended: bool) -> Result<String, Error> {
        let bytes = match std::fs::read(&self.log) {
            Ok(bytes) => bytes,
            // Not made yet: QEMU makes it as it starts.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", self.log.display()));
            }
        };
        let reading = record::read(&bytes);
        let refused: Vec<String> = lost::unaccounted(&reading, bytes.len(), ended, &self.resets)
            .iter()
            .map(ToString::to_string)
            .collect();
        if !refused.is_empty() {
            bail!(
                "{name}'s daemon said what is no record on its line, in {}, which no reset the \
                 test caused explains:\n  {}",
                self.log.display(),
                refused.join("\n  ")
            );
        }
        Ok(reading.said())
    }

    /// Every whole record's line in its log, whatever else it holds: what
    /// the daemon said last, for an error that says why a wait ended.
    pub(super) fn whole(&self) -> String {
        record::read(&std::fs::read(&self.log).unwrap_or_default()).said()
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::path::Path;

    use super::Line;

    /// `lines` as the daemon says them on its line: a record each.
    pub(in crate::testing) fn records(lines: &[&str]) -> Vec<u8> {
        lines
            .iter()
            .flat_map(|line| atomos_test_world::record::encoded(line).expect("short"))
            .collect()
    }

    /// `lines` said by the daemon after what it said before, as QEMU logs
    /// them in `log`.
    pub(in crate::testing) fn say(log: &Path, lines: &[&str]) {
        written(log, &records(lines));
    }

    /// `bytes` written on the line after what was written before, as QEMU
    /// logs them in `log`.
    pub(in crate::testing) fn written(log: &Path, bytes: &[u8]) {
        use std::io::Write as _;
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log)
            .and_then(|mut file| file.write_all(bytes))
            .expect("said");
    }

    /// What `log` says the daemon said, read as a run reads it -- where
    /// QEMU `ended` -- or why it cannot be read, in words.
    fn read(line: &Line, ended: bool) -> Result<String, String> {
        line.said("gw", ended)
            .map_err(|error| atomos_error::said(error.as_ref()))
    }

    /// The first words of every error a damaged log is read with.
    fn refused_in(log: &Path) -> String {
        format!(
            "gw's daemon said what is no record on its line, in {}, which no reset the test \
             caused explains:",
            log.display()
        )
    }

    /// Verifies: REQ-TEST-3. Technique: fault-injection. Oracle: specification (damage fails the read, naming each stretch and why; the hidden line never reads as unsaid).
    #[test]
    fn a_record_its_checksum_refuses_fails_the_read_rather_than_hide_the_line_it_carried() {
        // Requirement: a reading that would back a negative check -- "x
        // did not fail" -- is an error where a record on the daemon's line
        // is damaged, never a reading without the line. Technique: fault
        // injection -- whole records, then one carrying `TESTD failed x`
        // whose payload its checksum refuses, then whole records; later
        // octets of another writer. Oracle: docs/boot/testd.md, "Said on
        // its line": the whole records alone say x never failed, and the
        // read fails naming the log, each stretch and why.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let log = temporary.path().join("testd.log");
        let mut bytes = records(&["TESTD ok a:one [a:1]"]);
        let mut failed = records(&["TESTD failed x [machine:3]\tit is not"]);
        let last = failed.len() - 2;
        failed[last] ^= 1;
        let from = bytes.len();
        bytes.extend_from_slice(&failed);
        let to = bytes.len();
        bytes.extend_from_slice(&records(&["TESTD summary 1 answered"]));
        written(&log, &bytes);
        let whole = atomos_test_world::record::read(&bytes).said();
        assert_eq!(whole, "TESTD ok a:one [a:1]\nTESTD summary 1 answered\n");
        assert!(!whole.contains("TESTD failed x"), "the line it hid");
        let line = Line::logged(log.clone());
        let refused = format!(
            "{}\n  octets {from} to {to}: a payload its checksum refuses",
            refused_in(&log)
        );
        for ended in [false, true] {
            assert_eq!(read(&line, ended), Err(refused.clone()), "ended: {ended}");
        }
        // Octets of another writer as well: each stretch, in its order.
        written(&log, b"stray");
        say(&log, &["TESTD ok a:three [a:3]"]);
        assert_eq!(
            read(&line, false),
            Err(format!(
                "{refused}\n  octets {} to {}: octets that begin no record",
                bytes.len(),
                bytes.len() + 5
            ))
        );
        // What it said last, for an error, is every whole record.
        assert_eq!(line.whole(), whole + "TESTD ok a:three [a:3]\n");
        assert_eq!(line.log(), log);
    }

    /// Verifies: REQ-TEST-3. Technique: fault-injection. Oracle: specification (a declared reset excuses the one stretch it may leave, a second one fails).
    #[test]
    fn a_reset_the_test_declared_excuses_the_one_record_it_cut_at_any_octet_and_no_second() {
        // Requirement: damage fails the read unless a reset `atomos test`
        // declared causes it, and then that one stretch alone. Technique:
        // fault injection -- the record in flight cut at every octet, a
        // short one (its header or payload taking the next record's octets
        // for its own) and one longer than all that follows (cut short),
        // then the next boot's records; then the same cut again, with no
        // reset declared for it. Oracle: the record's reader, the cut
        // record's stretch -- excused once, a second refused.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let before = records(&["TESTD ok a:one [a:1]"]);
        let overrunning = format!("TESTD ok a:two [a:{}]", "9".repeat(200));
        let next = ["TESTD booted 2", "TESTD summary 1 answered"];
        for in_flight in [
            records(&["TESTD ok a:two [a:2]"]),
            records(&[overrunning.as_str()]),
        ] {
            for at in 1..in_flight.len() {
                let log = temporary
                    .path()
                    .join(format!("{at}.{}.log", in_flight.len()));
                written(&log, &before);
                let mut line = Line::logged(log.clone());
                line.resetting();
                written(&log, &in_flight[..at]);
                // Cut, nothing after it yet: not said yet while QEMU runs,
                // and the reset's where QEMU ended there.
                for ended in [false, true] {
                    assert_eq!(
                        read(&line, ended),
                        Ok("TESTD ok a:one [a:1]\n".to_owned()),
                        "cut at {at}"
                    );
                }
                say(&log, &next);
                assert_eq!(
                    read(&line, true),
                    Ok(
                        "TESTD ok a:one [a:1]\nTESTD booted 2\nTESTD summary 1 answered\n"
                            .to_owned()
                    ),
                    "cut at {at}"
                );
                // The same cut again: no reset of the test's explains it.
                let second = before.len() + at + records(&next).len();
                written(&log, &in_flight[..at]);
                say(&log, &["TESTD ok a:three [a:3]"]);
                let why = read(&line, false).expect_err("a second cut");
                assert!(
                    why.starts_with(&format!(
                        "{}\n  octets {second} to {}: ",
                        refused_in(&log),
                        second + at
                    )) && why.matches("\n  octets").count() == 1,
                    "cut at {at}: {why}"
                );
            }
        }
    }

    /// Verifies: REQ-TEST-3. Technique: partition. Oracle: specification (a reset excuses only what a cut comes to, only after it was declared).
    #[test]
    fn a_reset_excuses_neither_another_writer_s_octets_nor_damage_before_it() {
        // Partition of the damage beside a declared reset: octets of
        // another writer after it, and a record cut short before it.
        // Oracle: the read fails, naming that stretch.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let one = records(&["TESTD ok a:one [a:1]"]);
        let log = temporary.path().join("stray.log");
        written(&log, &one);
        let mut line = Line::logged(log.clone());
        line.resetting();
        written(&log, b"stray");
        say(&log, &["TESTD ok a:two [a:2]"]);
        assert_eq!(
            read(&line, false),
            Err(format!(
                "{}\n  octets {} to {}: octets that begin no record",
                refused_in(&log),
                one.len(),
                one.len() + 5
            ))
        );
        let log = temporary.path().join("before.log");
        let cut = &records(&[&format!("TESTD ok a:two [a:{}]", "9".repeat(200))])[..40];
        written(&log, &one);
        written(&log, cut);
        say(&log, &["TESTD ok a:three [a:3]"]);
        let mut line = Line::logged(log.clone());
        line.resetting();
        say(&log, &["TESTD ok a:four [a:4]"]);
        assert_eq!(
            read(&line, true),
            Err(format!(
                "{}\n  octets {} to {}: a record cut short, another begun after it",
                refused_in(&log),
                one.len(),
                one.len() + cut.len()
            ))
        );
    }

    /// Verifies: REQ-TEST-3. Technique: boundary. Oracle: specification (a record not whole at the end: not said yet while QEMU runs, damage once it ended).
    #[test]
    fn a_record_not_whole_at_the_end_is_waited_for_while_qemu_runs_and_fails_once_it_ended() {
        // Boundary: the log ending within a record, QEMU running and ended;
        // the rest of it come. And a log not made yet, and one that cannot
        // be read. Oracle: the read, as REQ-TEST-3 says it.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let log = temporary.path().join("testd.log");
        let one = records(&["TESTD ok a:one [a:1]"]);
        let two = records(&["TESTD summary 1 answered"]);
        written(&log, &one);
        written(&log, &two[..10]);
        let line = Line::logged(log.clone());
        assert_eq!(read(&line, false), Ok("TESTD ok a:one [a:1]\n".to_owned()));
        assert_eq!(
            read(&line, true),
            Err(format!(
                "{}\n  octets {} to {}: a record not whole where the machine's QEMU has ended",
                refused_in(&log),
                one.len(),
                one.len() + 10
            ))
        );
        written(&log, &two[10..]);
        assert_eq!(
            read(&line, true),
            Ok("TESTD ok a:one [a:1]\nTESTD summary 1 answered\n".to_owned())
        );
        // Not made yet: nothing said. A log that cannot be read: an error.
        let unmade = Line::logged(temporary.path().join("unmade.log"));
        assert_eq!(read(&unmade, true), Ok(String::new()));
        let why = read(&Line::logged(temporary.path().to_owned()), false)
            .expect_err("a directory is no log");
        assert!(
            why.starts_with(&format!("reading {}: ", temporary.path().display())),
            "{why}"
        );
    }
}
