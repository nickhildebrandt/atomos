// SPDX-License-Identifier: Apache-2.0

//! A machine's line to its test daemon (docs/boot/testd.md, "Asked on its
//! line", "Said on its line"): the virtio console port `de.ts13.atomos.testd`,
//! a socket QEMU listens on outside the machine. What the daemon is asked is
//! written on it; what it says comes back on it, a record a line
//! ([`atomos_test_world::record`]), which QEMU writes to the line's log as it
//! hands it to this end -- the log a run reads the daemon's answers from.
//!
//! The machine's end waits to write while nobody is connected to the socket
//! (Linux's `virtio_console` holds a write until the host's end is open), so
//! the line is connected as the machine starts -- its socket listening from
//! before QEMU starts, made and handed to it
//! ([`atomos_qemu::machine::Machine::started`]) -- by a thread of its own,
//! which reads it -- and throws away what it reads, the log holding it --
//! for as long as QEMU keeps it open: a daemon whose line nobody read
//! would leave out of it what outgrew its writer's bound, and say how many
//! (`TESTD unsent`, docs/boot/testd.md, "Said on its line").
//!
//! What of the log is no record fails the read, said with where it lies and
//! why: the daemon is the line's only writer, so damage is a reset or a
//! defect, and a line it hid -- `TESTD failed ...` among them -- would
//! otherwise read as never said. A record not whole at the end is not said
//! yet while QEMU runs, and is damage once QEMU has ended. The one stretch
//! excused is the one a reset `atomos test` itself causes may leave, which
//! it declares as it causes it ([`Line::resetting`]), reckoned as the test
//! kit reckons it ([`atomos_test_world::lost`]); a reboot the daemon asks
//! for itself ends its records whole -- it waits for its writer first, a
//! bounded time -- and declares nothing. Every round the daemon summed up
//! is held to its summary as it is read ([`atomos_test_world::summary`]):
//! one whose answers do not add up fails the read too, as does one its
//! writer left lines out of.

use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, sync_channel};

use anyhow::{Context as _, Error, bail};
use atomos_error::said;
use atomos_qemu::directory::Directory;
use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};
use atomos_test_world::{lost, record, summary};

/// A machine's line to its test daemon, connected, or being connected, by a
/// thread of its own.
#[derive(Debug)]
pub(super) struct Line {
    /// The port's socket.
    socket: PathBuf,
    /// QEMU's log of everything said on it.
    log: PathBuf,
    /// The end the daemon is asked on, once its thread handed it over -- or
    /// why that thread could not connect.
    end: Option<Result<UnixStream, String>>,
    /// What the thread hands over: once, the end or why there is none.
    handed: Receiver<Result<UnixStream, String>>,
    /// The log's length as each reset `atomos test` caused was declared, in
    /// the order they were: each excuses the one stretch it may leave.
    resets: Vec<usize>,
}

impl Line {
    /// The line on `socket` in `directory`, the run's, said into `log`:
    /// connected at once by a thread of its own -- the socket listens from
    /// before QEMU starts -- and read until QEMU closes it.
    ///
    /// # Errors
    ///
    /// `directory` cannot be opened.
    pub(super) fn connected(
        directory: &Path,
        socket: PathBuf,
        log: PathBuf,
    ) -> Result<Self, Error> {
        let opened = Directory::open(directory)
            .with_context(|| format!("opening {}", directory.display()))?;
        let (hand, handed) = sync_channel(1);
        let at = socket.clone();
        std::thread::spawn(move || {
            let connected = opened
                .address(&at)
                .map_err(std::io::Error::from)
                .and_then(UnixStream::connect)
                .and_then(|reading| Ok((reading.try_clone()?, reading)));
            match connected {
                Ok((writing, mut reading)) => {
                    // Read and thrown away while the machine is not dropped:
                    // what the daemon said is in the log already.
                    if hand.send(Ok(writing)).is_ok() {
                        let _ = std::io::copy(&mut reading, &mut std::io::sink());
                    }
                }
                Err(error) => {
                    let _ = hand.send(Err(said(&error)));
                }
            }
        });
        Ok(Self {
            socket,
            log,
            end: None,
            handed,
            resets: Vec::new(),
        })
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
        let written = inotify::init(CreateFlags::NONBLOCK)?;
        inotify::add_watch(&written, &self.log, WatchFlags::MODIFY)?;
        Ok(written)
    }

    /// QEMU's log of everything said on it.
    pub(super) fn log(&self) -> &Path {
        &self.log
    }

    /// Its end as far as its thread has come, waited for where `waiting`:
    /// none while the thread still connects -- or, where `waiting`, where it
    /// ended without a word.
    fn end(&mut self, waiting: bool) -> Option<&mut Result<UnixStream, String>> {
        if self.end.is_none() {
            self.end = if waiting {
                self.handed.recv().ok()
            } else {
                self.handed.try_recv().ok()
            };
        }
        self.end.as_mut()
    }

    /// Say `line` to the daemon of the machine `name`: once its line is
    /// connected, which it is waited for.
    ///
    /// # Errors
    ///
    /// The line could not be connected, or it cannot be written.
    pub(super) fn tell(&mut self, name: &str, line: &str) -> Result<(), Error> {
        let socket = self.socket.display().to_string();
        match self.end(true) {
            Some(Ok(stream)) => stream
                .write_all(format!("{line}\n").as_bytes())
                .with_context(|| format!("saying {line:?} to {name}'s daemon")),
            Some(Err(why)) => bail!("the line to {name}'s daemon at {socket}: {why}"),
            None => bail!("the line to {name}'s daemon at {socket}: it was never connected"),
        }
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
    /// where it lies and why. Or a round the daemon summed up does not add
    /// up to its summary ([`summary::differences`]): each count that
    /// differs, with both numbers and how many are missing, and the lines
    /// its writer left out (REQ-TEST-846).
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
        let said = reading.said();
        let unsummed: Vec<String> = summary::differences(&said)
            .iter()
            .map(ToString::to_string)
            .collect();
        if !unsummed.is_empty() {
            bail!(
                "{name}'s daemon's answers do not add up to what it summed up, in {}:\n  {}",
                self.log.display(),
                unsummed.join("\n  ")
            );
        }
        Ok(said)
    }

    /// Every whole record's line in its log, whatever else it holds: what
    /// the daemon said last, for an error that says why a wait ended; and
    /// whether it had summed up its answers in a boot whose clean end the
    /// console shows (`super::ended`), which no damage elsewhere in the
    /// log changes.
    ///
    /// # Errors
    ///
    /// The log could not be read: what the daemon said is then unknown,
    /// never nothing.
    pub(super) fn whole(&self) -> Result<String, std::io::Error> {
        Ok(record::read(&std::fs::read(&self.log)?).said())
    }

    /// What the daemon of the machine `name` has said on it, read for a
    /// watch, as [`Self::said`] reads it.
    ///
    /// # Errors
    ///
    /// The line could not be connected, or as [`Self::said`].
    pub(super) fn heard(&mut self, name: &str, ended: bool) -> Result<String, Error> {
        let socket = self.socket.display().to_string();
        if let Some(Err(why)) = self.end(false) {
            bail!("the line to {name}'s daemon at {socket}: {why}");
        }
        self.said(name, ended)
    }
}

/// A line let go is closed, at whatever point its thread has come: an end
/// handed over -- taken or still in the channel -- is shut down, which ends
/// the thread's read of it; a thread that hands over after the line was let
/// go finds nobody to hand to, and closes its end itself. Never a
/// connection left open and read for ever beside a machine nobody holds.
impl Drop for Line {
    fn drop(&mut self) {
        if self.end.is_none() {
            self.end = self.handed.try_recv().ok();
        }
        if let Some(Ok(stream)) = &self.end {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::path::{Path, PathBuf};

    use atomos_qemu::directory::Directory;
    use atomos_testkit::timeout::Timeout;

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

    /// A daemon's line whose log is `log`, as a test stands for it: no
    /// thread connects it, and nothing hands it over.
    pub(in crate::testing) fn unconnected(log: PathBuf) -> Line {
        let (_, handed) = std::sync::mpsc::sync_channel(1);
        Line {
            socket: PathBuf::from("/nowhere/asked.sock"),
            log,
            end: None,
            handed,
            resets: Vec::new(),
        }
    }

    /// A daemon's line on `socket` whose log is `log`, its end `asking`
    /// connected already, as a test stands for it: no thread reads it, the
    /// test's own daemon saying into `log` what QEMU would log.
    pub(in crate::testing) fn connected_to(
        socket: PathBuf,
        log: PathBuf,
        asking: std::os::unix::net::UnixStream,
    ) -> Line {
        let (_, handed) = std::sync::mpsc::sync_channel(1);
        Line {
            socket,
            log,
            end: Some(Ok(asking)),
            handed,
            resets: Vec::new(),
        }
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

    /// Verifies: REQ-TEST-846. Technique: fault-injection. Oracle: specification (a round short of its summary fails the read, naming the machine, both numbers and how many are missing; a whole one reads).
    #[test]
    fn a_round_short_of_what_its_summary_counts_fails_the_read_naming_both_numbers() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let log = temporary.path().join("testd.log");
        let whole = [
            "TESTD booted one",
            "TESTD round 1",
            "TESTD ok a:one [a:1]",
            "TESTD failed a:two [a:2]\tit is not",
            "TESTD summary 1 answered, 1 failed, 0 elsewhere, 0 unbuilt, 0 unjudged",
        ];
        say(&log, &whole);
        let line = unconnected(log.clone());
        assert_eq!(read(&line, false), Ok(format!("{}\n", whole.join("\n"))));
        // The next round lost its failed answer on the way, and its writer
        // left two lines out.
        say(
            &log,
            &[
                "TESTD round 2",
                "TESTD ok a:one [a:1]",
                "TESTD unsent 2",
                "TESTD summary 1 answered, 1 failed, 0 elsewhere, 0 unbuilt, 0 unjudged",
            ],
        );
        assert_eq!(
            read(&line, false),
            Err(format!(
                "gw's daemon's answers do not add up to what it summed up, in {}:\n  `TESTD \
                 summary 1 answered, 1 failed, 0 elsewhere, 0 unbuilt, 0 unjudged` counts 1 \
                 failed, and its line carried 0: 1 missing\n  the round of `TESTD summary 1 \
                 answered, 1 failed, 0 elsewhere, 0 unbuilt, 0 unjudged` is 2 line(s) short: the \
                 daemon's writer left them out of its line, which nobody read until what it \
                 still had to write outgrew its bound",
                log.display()
            ))
        );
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
        let mut line = unconnected(log.clone());
        let refused = format!(
            "{}\n  octets {from} to {to}: a payload its checksum refuses",
            refused_in(&log)
        );
        for ended in [false, true] {
            assert_eq!(read(&line, ended), Err(refused.clone()), "ended: {ended}");
            let watched = line.heard("gw", ended).expect_err("damaged");
            assert_eq!(atomos_error::said(watched.as_ref()), refused);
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
        assert_eq!(
            line.whole().expect("its log read"),
            whole + "TESTD ok a:three [a:3]\n"
        );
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
                let mut line = unconnected(log.clone());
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
        let mut line = unconnected(log.clone());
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
        let mut line = unconnected(log.clone());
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
        let line = unconnected(log.clone());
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
        let unmade = unconnected(temporary.path().join("unmade.log"));
        assert_eq!(read(&unmade, true), Ok(String::new()));
        let why = read(&unconnected(temporary.path().to_owned()), false)
            .expect_err("a directory is no log");
        assert!(
            why.starts_with(&format!("reading {}: ", temporary.path().display())),
            "{why}"
        );
    }

    /// Verifies: REQ-TEST-3. Technique: scenario. Oracle: observation (what the socket's peer wrote is read, more than the socket holds).
    #[test]
    fn the_line_to_its_daemon_is_connected_as_it_starts_and_read_for_its_life() {
        // Requirement: the daemon's end waits to write while nobody is
        // connected, so the line is connected at once and drained. Technique:
        // a stand-in QEMU's end of the port -- under a deep cache, the line
        // of a machine of the longest name, reached through the run's
        // directory's descriptor -- which writes far more than a socket holds
        // before anything is said to it. Oracle: the write ends, and what is
        // said afterwards arrives.
        use std::io::{BufRead as _, Write as _};
        let temporary = tempfile::Builder::new()
            .prefix("atomos-drained-")
            .tempdir()
            .expect("a directory of the test's own");
        let run = atomos_testkit::qemu::deeper_than_an_address(temporary.path());
        std::fs::create_dir_all(&run).expect("made");
        let at = run.as_path();
        let socket = at.join(format!("{}.asked.sock", "m".repeat(63)));
        let directory = Directory::open(at).expect("the run's directory");
        let listener =
            std::os::unix::net::UnixListener::bind(directory.address(&socket).expect("an address"))
                .expect("the line");
        let mut line =
            Line::connected(at, socket.clone(), at.join("testd.log")).expect("connecting");
        let (stream, _) = listener
            .accept()
            .expect("connected before anything is said");
        // Written from a thread of its own, its end waited for within a
        // bound: a line nobody reads holds the write for ever.
        let many = records(&["TESTD ok a:one [a:1]"]).repeat(1 << 16);
        assert!(many.len() > 1 << 20);
        let mut writing = stream.try_clone().expect("cloned");
        let (done, written) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send(writing.write_all(&many).is_ok());
        });
        assert_eq!(
            atomos_testkit::waited::received(&written, Timeout::Answer),
            Ok(true),
            "read as it was written"
        );
        line.tell("gw", "ask").expect("said");
        let mut heard = String::new();
        std::io::BufReader::new(stream)
            .read_line(&mut heard)
            .expect("a line");
        assert_eq!(heard, "ask\n");
        assert!(matches!(line.end(false), Some(Ok(_))));
        // A line that is never connected -- its socket outside the run's
        // directory -- is said so, by a watch and by a tell alike.
        let mut line = Line::connected(
            at,
            PathBuf::from("/elsewhere/asked.sock"),
            at.join("testd.log"),
        )
        .expect("connecting");
        let refused = line
            .tell("gw", "ask")
            .expect_err("never connected")
            .to_string();
        assert!(
            refused.starts_with("the line to gw's daemon at /elsewhere/asked.sock: ")
                && refused.contains("/elsewhere/asked.sock is not in"),
            "{refused}"
        );
        let watched = atomos_error::said(
            line.heard("gw", false)
                .expect_err("never connected")
                .as_ref(),
        );
        assert_eq!(watched, refused);
        // A thread that ended without a word: never connected.
        assert_eq!(
            unconnected(at.join("testd.log"))
                .tell("gw", "ask")
                .expect_err("nothing handed")
                .to_string(),
            "the line to gw's daemon at /nowhere/asked.sock: it was never connected"
        );
        assert!(
            Line::connected(&at.join("missing"), socket, at.join("testd.log")).is_err(),
            "no directory to reach its socket through"
        );
    }

    /// What its end reads until the other end closes, within a bound: none
    /// where it stays open.
    fn read_to_its_end(stream: std::os::unix::net::UnixStream) -> Option<Vec<u8>> {
        use std::io::Read as _;
        let (done, read) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut stream = stream;
            let mut bytes = Vec::new();
            let _ = done.send(stream.read_to_end(&mut bytes).map(|_| bytes).ok());
        });
        atomos_testkit::waited::received(&read, Timeout::Answer)
            .ok()
            .flatten()
    }

    /// The connection the line's thread makes on `listener`, accepted within
    /// a bound: none where nothing connected.
    fn accepted(
        listener: std::os::unix::net::UnixListener,
    ) -> Option<std::os::unix::net::UnixStream> {
        let (done, accepted) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send(listener.accept().map(|(stream, _)| stream).ok());
        });
        atomos_testkit::waited::received(&accepted, Timeout::Answer)
            .ok()
            .flatten()
    }

    /// Verifies: REQ-TEST-3. Technique: scenario. Oracle: observation (the port's end closed unread, never read for ever).
    #[test]
    fn a_line_let_go_before_it_was_connected_is_closed_once_it_is() {
        // State transition: the machine let go while its line's thread may
        // not have connected yet -- the socket listening, as QEMU's does
        // before the line is made, and nothing accepted. Whichever comes
        // first, the thread's hand-over or the let-go, the port's end is
        // closed unread, rather than read for ever. The orders are not the
        // test's to choose: each is the line's to hold, and both are held.
        for _ in 0..64 {
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            let at = temporary.path();
            let socket = at.join("gw.asked.sock");
            let listener = std::os::unix::net::UnixListener::bind(&socket).expect("the line");
            drop(Line::connected(at, socket, at.join("testd.log")).expect("connecting"));
            let stream = accepted(listener).expect("connected, the socket listening");
            assert_eq!(read_to_its_end(stream), Some(Vec::new()), "closed unread");
        }
    }

    /// Verifies: REQ-TEST-3. Technique: scenario. Oracle: observation (the port's end closed once the line is let go).
    #[test]
    fn a_line_let_go_after_its_end_was_handed_over_is_closed() {
        // State transition: connected, its end handed over and used, then
        // the machine let go. Oracle: the port's end reads to its end --
        // what was said, then nothing more -- not held open by the
        // thread's read.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let at = temporary.path();
        let socket = at.join("gw.asked.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("the line");
        let mut line = Line::connected(at, socket, at.join("testd.log")).expect("connecting");
        let stream = accepted(listener).expect("connected");
        line.tell("gw", "ask").expect("said while it is open");
        drop(line);
        assert_eq!(
            read_to_its_end(stream),
            Some(b"ask\n".to_vec()),
            "what was said, and closed"
        );
    }

    /// Verifies: REQ-TEST-3. Technique: partition. Oracle: observation (the system's word for a closed port, with what was said and to whom).
    #[test]
    fn a_line_its_qemu_closed_refuses_what_is_said_on_it_saying_why() {
        // Partition: a line connected, then closed at QEMU's end. Oracle:
        // the tell refused, naming what was said and to whom, with the
        // system's word for it.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let at = temporary.path();
        let socket = at.join("gw.asked.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("the line");
        let mut line = Line::connected(at, socket, at.join("testd.log")).expect("connecting");
        let (stream, _) = listener.accept().expect("connected");
        line.tell("gw", "ask").expect("said while it is open");
        drop(stream);
        let refused = atomos_error::said(line.tell("gw", "ask").expect_err("closed").as_ref());
        assert!(
            refused.starts_with("saying \"ask\" to gw's daemon: Broken pipe"),
            "{refused}"
        );
    }
}
