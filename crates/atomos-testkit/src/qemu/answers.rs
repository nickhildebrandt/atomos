// SPDX-License-Identifier: Apache-2.0

//! What the test daemon of a machine says on its own line (docs/boot/
//! testd.md, "Said on its line"), read from the log QEMU keeps of it, and
//! what it is told there: every answer whole, never from the serial line
//! other writers share.

use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};
use atomos_syscall::process::{PidfdFlags, pidfd_open};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;

use super::unheard::HALTED;
use super::{Answered, Machine, whole_lines};
use crate::timeout::Timeout;

/// How a wait for the daemon's answers is in the test's record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Recorded {
    /// As the machine is waited for: its phase, and each change it says.
    AsWaited,
    /// Inside the phase of a line told the daemon, which it keeps.
    Told,
}

impl Machine {
    /// Every claim answered again, in a round of its own (docs/boot/testd.md,
    /// "Asked on its line"): what the daemon said from the round's line to its
    /// summary's ([`Self::answered`]), which the round's answers are in.
    ///
    /// # Panics
    ///
    /// Where it was not started to be asked again ([`asked`](super::asked)), or no
    /// round ended within `patience`.
    pub fn ask_again(&mut self, patience: Timeout) -> Answered {
        self.told("ask", round_in, patience)
    }

    /// Each place it writes to filled until a write is refused, held full
    /// and emptied, by its daemon
    /// (docs/boot/testd.md, "Asked on its line"; Q-265): what it said of
    /// each place, `TESTD full <place> <bytes>` or why after a tab, to its
    /// `TESTD full done`.
    ///
    /// # Panics
    ///
    /// Where it was not started to be asked again ([`asked`](super::asked)), or the
    /// daemon did not say it was done within `patience`.
    pub fn filled(&mut self, patience: Timeout) -> Answered {
        self.told("full", filled_in, patience)
    }

    /// The breaking run of a machine booted to break what it claims
    /// (`atomos.break`, Q-230), which its daemon begins once told `break` on
    /// its line (docs/boot/testd.md, "Asked on its line"): every claim that
    /// held broken, asked again and mended -- what it said of each,
    /// `TESTD broken <how> <claim> ...`, to its `TESTD broken summary`.
    ///
    /// # Panics
    ///
    /// Where it was not started to be asked again ([`asked`](super::asked)), or the
    /// daemon did not end the run within `patience`; or its lines cannot be
    /// kept beside the daemon's log.
    ///
    /// What each breaker did -- each claim's line, with what it was
    /// answered while broken and once mended, and the run's summary
    /// (`atomos_test_world::broken::kept`) -- is kept beside the daemon's
    /// log, `breakers.log` ([`crate::evidence::BREAKERS`]), which the test's
    /// record keeps whether it passed or failed.
    pub fn broken(&mut self, patience: Timeout) -> Answered {
        let run = self.told("break", broken_in, patience);
        let beside = breakers_beside(self.answers_log());
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&beside)
            .and_then(|mut kept| {
                std::io::Write::write_all(
                    &mut kept,
                    atomos_test_world::broken::kept(&run).as_bytes(),
                )
            })
            .unwrap_or_else(|error| {
                panic!(
                    "{}, what each breaker did: {}",
                    beside.display(),
                    atomos_error::said(&error)
                )
            });
        run
    }

    /// `line` told the daemon on its line (docs/boot/testd.md, "Asked on its
    /// line"), and what the daemon said from then ([`Self::answered`]) that
    /// `answer` finds the whole answer in -- once it does, within
    /// `patience`: what each part of the machine held, `memory` told it
    /// ([`memory`]), among them.
    ///
    /// # Panics
    ///
    /// Where it was not started to be asked again ([`asked`](super::asked)), or no
    /// answer ended within `patience`.
    pub fn told(
        &mut self,
        line: &str,
        answer: impl Fn(&str) -> Option<&str>,
        patience: Timeout,
    ) -> Answered {
        self.told_by(line, answer, patience.duration())
    }

    /// The claim `id` broken by its daemon, as its breaking run breaks it
    /// (docs/boot/testd.md, "Asked on its line"): the daemon's line that
    /// says so, `TESTD broke <id> <outcome>` -- the outcome its fault makes
    /// of the claim (M3.226) --, or with why after a tab where it was not.
    ///
    /// # Panics
    ///
    /// Where it was not started to be asked again ([`asked`](super::asked)), or the
    /// daemon said nothing of it within `patience`.
    pub fn broke(&mut self, id: &str, patience: Timeout) -> Answered {
        self.told(
            &format!("break {id}"),
            |said| of_the_claim(said, Some("broke"), id),
            patience,
        )
    }

    /// The claim `id` mended by its daemon, once [`Self::broke`] broke it:
    /// the daemon's line that says so, `TESTD mended <id>`, with why after
    /// a tab where it was not.
    ///
    /// # Panics
    ///
    /// As [`Self::broke`].
    pub fn mended(&mut self, id: &str, patience: Timeout) -> Answered {
        self.told(
            &format!("mend {id}"),
            |said| of_the_claim(said, Some("mended"), id),
            patience,
        )
    }

    /// The claim `id` asked once by its daemon, as a round asks it: its
    /// answer, `TESTD <verdict> <id> [<origin>]` and what follows it on its
    /// line.
    ///
    /// # Panics
    ///
    /// As [`Self::broke`].
    pub fn asked_once(&mut self, id: &str, patience: Timeout) -> Answered {
        self.told(
            &format!("ask {id}"),
            |said| of_the_claim(said, None, id),
            patience,
        )
    }

    /// [`Self::told`] with a patience of any length: its tests show a
    /// patience of none, which no category is.
    pub(crate) fn told_by(
        &mut self,
        line: &str,
        answer: impl Fn(&str) -> Option<&str>,
        patience: Duration,
    ) -> Answered {
        let _told = crate::evidence::told(&self.serial, line);
        let from = self.answered().len();
        std::io::Write::write_all(
            self.asked
                .as_mut()
                .expect("a machine started to be asked again: its ports hold qemu::asked"),
            format!("{line}\n").as_bytes(),
        )
        .expect("the line to the daemon");
        // The wait is the told line's phase of the record, which the
        // machine's own phases do not take over while it lasts.
        let answered = self.answers_waited(patience, CONSOLE_LOOK, Recorded::Told, |answered| {
            answered.get(from..).and_then(&answer).is_some()
        });
        let since = answered.get(from..).unwrap_or_default();
        answer(since).map_or_else(
            || panic!("{}", crate::timed::unanswered(line, patience, since)),
            Answered::cut,
        )
    }

    /// Everything the daemon has said on its line so far (docs/boot/testd.md,
    /// "Said on its line"): the line of each whole record in [`TESTD_LOG`](super::TESTD_LOG),
    /// each ended by a line feed. Never read from the serial line, which the
    /// kernel, systemd and the journal write into where they please -- a
    /// line cut in two by their words, or lost in a terminal's reset. A record
    /// not yet whole at the end is not said yet; nothing is where QEMU has
    /// not begun the log. The daemon's `TESTD booted <id>` lines are among
    /// what it said: no answer, and where a reader parts its boots
    /// ([`atomos_test_world::answer::boots`]).
    ///
    /// Octets of the log that are no whole record fail the test, as does a
    /// record not whole at the end once the machine's QEMU has ended: the
    /// daemon is the line's only writer, so such a stretch is a line of its
    /// lost -- one an assertion that something was not said would pass on
    /// -- by a defect, or by a reset the test caused. The one stretch a
    /// reset the test declared may cut ([`Self::declare_reset`]) alone is
    /// read past.
    ///
    /// # Panics
    ///
    /// Where the machine was not started with its daemon's line
    /// ([`asked`](super::asked)), or the log cannot be read; and where the
    /// log holds a stretch that is no record, or ends in one not whole after
    /// QEMU has ended, which no declared reset accounts for -- naming the
    /// log, the stretch's octets and why. And where a round the daemon
    /// summed up does not add up to its summary
    /// ([`atomos_test_world::summary::differences`]): each count that
    /// differs, with both numbers and how many are missing, and the lines
    /// its writer left out of its line -- every wait on the daemon's line
    /// reads through this, so that no test passes on a round short of what
    /// its daemon counted.
    #[must_use]
    pub fn answered(&self) -> Answered {
        let log = self.answers_log();
        // Asked before it is read: what QEMU logged before it ended is all
        // in the file, and a record not whole there never will be.
        let ended = crate::listening::ended(self.pid());
        let bytes = match std::fs::read(log) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => panic!(
                "{}, the daemon's line's log: {}",
                log.display(),
                atomos_error::said(&error)
            ),
        };
        let reading = atomos_test_world::record::read(&bytes);
        let declared = self
            .resets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(lost) =
            atomos_test_world::lost::unaccounted(&reading, bytes.len(), ended, &declared).first()
        {
            panic!(
                "{}, the daemon's line's log: {lost}; a line of the daemon's lost, and no reset \
                 the test declared (Machine::declare_reset) accounts for it",
                log.display(),
            );
        }
        let said = Answered::of(&reading);
        let unsummed: Vec<String> = atomos_test_world::summary::differences(&said)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert!(
            unsummed.is_empty(),
            "{}, the daemon's line's log: its answers do not add up to what it summed up:\n  {}",
            log.display(),
            unsummed.join("\n  ")
        );
        said
    }

    /// Declare that the test is about to cut the machine short -- reset it,
    /// power it off, end its QEMU -- which may cut a record its daemon is
    /// writing: the one stretch of the daemon's log that comes of it is no
    /// failure of [`Self::answered`]. [`Self::reset`] and
    /// [`Self::power_off`] declare their own; a test that cuts the machine
    /// short any other way -- through [`Self::monitor`], or by ending QEMU
    /// -- declares it just before.
    ///
    /// The log's length now is kept. The declaration accounts for exactly
    /// one stretch, a record cut short within the boot it was declared in,
    /// as [`atomos_test_world::lost`] reckons it for every reader of the
    /// daemon's log: the first not accounted for already after the last
    /// record whole by then, before the first line of the next boot. A
    /// declaration that nothing was cut by accounts for nothing more.
    ///
    /// A machine started without its daemon's line has no log to declare
    /// anything of: nothing is kept.
    pub fn declare_reset(&self) {
        let Some(log) = &self.answers else {
            return;
        };
        let length = std::fs::metadata(log).map_or(0, |metadata| {
            usize::try_from(metadata.len()).unwrap_or(usize::MAX)
        });
        self.resets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(length);
    }

    /// Wait until the daemon has said all of these on its line
    /// ([`Self::answered`]), and return all it said -- all of them, not the
    /// first, as [`Self::until`] waits on the serial line.
    ///
    /// Returns what was said either way: a caller that waited for something
    /// that never came has to be able to show that.
    #[must_use]
    pub fn until_answered(&self, markers: &[&str], patience: Timeout) -> Answered {
        self.until_answered_by(markers, patience.duration())
    }

    /// [`Self::until_answered`] with a patience of any length: its tests
    /// show a patience of none, which no category is.
    pub(crate) fn until_answered_by(&self, markers: &[&str], patience: Duration) -> Answered {
        self.answers_waited(patience, CONSOLE_LOOK, Recorded::AsWaited, |answered| {
            markers.iter().all(|marker| answered.contains(marker))
        })
    }

    /// Read what the daemon said on its line ([`Self::answered`]) until
    /// something is true of it, or the patience runs out -- and then all of
    /// it: for what no list of markers says, such as a summary said again by
    /// a machine started more than once. `enough` is asked each time QEMU
    /// writes the daemon's log and each time the serial line changes, so it
    /// may ask [`Self::said`] too. A machine whose QEMU has ended says no
    /// more, and is not waited for; nor is one that halted, `reboot: System
    /// halted` on its serial line.
    ///
    /// # Panics
    ///
    /// As [`Self::answered`]; and where the kernel refuses to watch the
    /// logs.
    #[must_use]
    pub fn waiting_for_answers(
        &self,
        patience: Timeout,
        enough: impl FnMut(&str) -> bool,
    ) -> Answered {
        self.answers_waited(
            patience.duration(),
            CONSOLE_LOOK,
            Recorded::AsWaited,
            enough,
        )
    }

    /// [`Self::waiting_for_answers`], the serial line looked at for its end
    /// no more often than once a `console_look`.
    ///
    /// Each look is woken by the kernel, never after a pause: the daemon's
    /// log as QEMU writes it (`inotify(7)`), QEMU's end by its pidfd
    /// (`pidfd_open(2)`), and the serial line as it changes -- but no sooner
    /// than `console_look` after the last look at it, as a console's log is
    /// written a character at a time, and a look at each would spend a
    /// processor on looking. The wait is the test's record's as `recorded`
    /// says.
    fn answers_waited(
        &self,
        patience: Duration,
        console_look: Duration,
        recorded: Recorded,
        mut enough: impl FnMut(&str) -> bool,
    ) -> Answered {
        let _waiting =
            (recorded == Recorded::AsWaited).then(|| crate::evidence::waiting(&self.serial));
        let deadline = Instant::now() + patience;
        // Watched before the first look, so that what is written between a
        // look and the wait wakes it all the same.
        let Some(answers) = watching(self.answers_log()) else {
            // No log: QEMU never began it, and nothing will be said on it.
            return self.answered();
        };
        let console = watching(&self.serial);
        // QEMU's end, told by its pidfd as it turns readable: none where it
        // is gone already, which the first look finds.
        let pid = i32::try_from(self.pid())
            .ok()
            .and_then(Pid::from_raw)
            .expect("QEMU's process ID");
        let guest = match pidfd_open(pid, PidfdFlags::empty()) {
            Err(Errno::SRCH) => None,
            opened => Some(opened.expect("QEMU's pidfd")),
        };
        let mut console_from = Instant::now();
        loop {
            // Asked before it is read: what QEMU logged before it ended is
            // all in the file, and nothing more is coming.
            let ended = crate::listening::ended(self.pid());
            let answered = self.answered();
            if recorded == Recorded::AsWaited {
                crate::evidence::heard(&self.serial);
            }
            if enough(&answered)
                || ended
                || whole_lines(&self.said()).contains(HALTED)
                || Instant::now() >= deadline
            {
                return answered;
            }
            let console_due = console.is_some() && Instant::now() >= console_from;
            // The serial line's watch last, where it is waited for.
            let mut watched: Vec<PollFd<'_>> = std::iter::once(&answers)
                .chain(guest.iter())
                .chain(console.iter().filter(|_| console_due))
                .map(|watch| PollFd::new(watch, PollFlags::IN))
                .collect();
            let until = if console_due {
                deadline
            } else {
                deadline.min(console_from)
            };
            crate::polled::within(until, |left| poll(&mut watched, Some(left)))
                .expect("the logs' changes and QEMU's end waited for");
            drained_of_events(&answers);
            if let (true, Some(console), Some(woken)) = (console_due, &console, watched.last())
                && woken.revents().contains(PollFlags::IN)
            {
                drained_of_events(console);
                console_from = Instant::now() + console_look;
            }
        }
    }

    /// Where QEMU logs what the daemon says on its line.
    ///
    /// # Panics
    ///
    /// Where the machine was not started with that line ([`asked`](super::asked)).
    fn answers_log(&self) -> &Path {
        self.answers.as_deref().expect(
            "a machine whose daemon's answers are read: its ports hold qemu::asked, whose log \
             QEMU keeps them in",
        )
    }
}

/// Where what each breaker of a machine did is kept, beside its daemon's
/// log `log`: `breakers.log` beside `testd.log`, `<machine>.breakers.log`
/// beside `<machine>.testd.log`.
fn breakers_beside(log: &Path) -> std::path::PathBuf {
    let name = log
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_suffix(super::TESTD_LOG))
        .unwrap_or_default();
    log.with_file_name(format!("{name}{}", crate::evidence::BREAKERS))
}

/// How often, at most, a wait for the daemon's answers looks at the serial
/// line for its end ([`HALTED`]): as it changes, and no more often than this.
const CONSOLE_LOOK: Duration = Duration::from_millis(200);

/// The log at `path` watched for what is written to it (`inotify(7)`): none
/// where it is not there, as nothing writes it.
///
/// A write alone, told as it is made. Never its writer's close: the kernel
/// tells it as the last copy of the descriptor goes, which a program the
/// test process started meanwhile holds until it executes -- told long
/// after the write, it woke a wait for nothing that changed. QEMU's end is
/// told by its pidfd.
///
/// # Panics
///
/// Where the kernel refuses the watch for another reason.
fn watching(path: &Path) -> Option<OwnedFd> {
    let watch = inotify::init(CreateFlags::NONBLOCK).expect("an inotify descriptor");
    match inotify::add_watch(&watch, path, WatchFlags::MODIFY) {
        Err(Errno::NOENT) => None,
        watched => {
            watched.unwrap_or_else(|error| {
                panic!("{} watched: {}", path.display(), atomos_error::said(&error))
            });
            Some(watch)
        }
    }
}

/// Everything `watch` was told read and set aside: the next look is what
/// tells what changed.
fn drained_of_events(watch: &OwnedFd) {
    let mut events = [0_u8; 4096];
    while atomos_syscall::io::read(watch, &mut events).is_ok_and(|read| read > 0) {}
}

/// What finds the whole answer to a line told a machine's daemon in what the
/// daemon said after it, its answers ([`Machine::answered`]), once the
/// answer has ended ([`Machine::told`]).
pub type Finder = fn(&str) -> Option<&str>;

/// The first whole line of `said`, the daemon's answers
/// ([`Machine::answered`]), in which it speaks of the claim `id`: `TESTD
/// <word> <id>`, alone or with why after a tab, where `word` is given -- a
/// claim broken or mended; where it is not, any word, the claim's id and
/// its origin in brackets -- an answer to the claim (docs/boot/testd.md,
/// "What it says"). Lines alone, as [`between`] reads them: a reason that
/// quotes the daemon's words is never the line.
fn of_the_claim<'a>(said: &'a str, word: Option<&str>, id: &str) -> Option<&'a str> {
    said.split_inclusive('\n')
        .filter(|line| line.ends_with('\n'))
        .find(|line| {
            let Some((said_word, rest)) = line
                .strip_prefix("TESTD ")
                .and_then(|spoken| spoken.split_once(' '))
            else {
                return false;
            };
            let Some(after) = rest.strip_prefix(id) else {
                return false;
            };
            let after = after.trim_end_matches(['\r', '\n']);
            match word {
                // Broken, the daemon says the outcome its fault makes of
                // the claim after a space (M3.226).
                Some("broke") if said_word == "broke" => {
                    after.starts_with('\t')
                        || after
                            .strip_prefix(' ')
                            .and_then(atomos_test_world::answer::Outcome::read)
                            .is_some()
                }
                Some(word) => said_word == word && (after.is_empty() || after.starts_with('\t')),
                None => after.starts_with(" ["),
            }
        })
}

/// What the daemon said of the places it filled in `said`, its answers
/// ([`Machine::answered`]): from its first `TESTD full ` line to its `TESTD
/// full done` line, once that has ended.
fn filled_in(said: &str) -> Option<&str> {
    between(said, "TESTD full ", "TESTD full done")
}

/// The first round of answers in `said`, the daemon's answers
/// ([`Machine::answered`]), that has ended: from the line that starts it to
/// the end of its summary's.
fn round_in(said: &str) -> Option<&str> {
    between(said, "TESTD round ", "TESTD summary ")
}

/// What each part of the machine held, `memory` told the daemon, in `said`,
/// its answers ([`Machine::answered`]), once it has ended: from its first
/// `TESTD memory ` line to the end of its `TESTD memory done` line.
#[must_use]
pub fn memory(said: &str) -> Option<&str> {
    between(said, "TESTD memory ", "TESTD memory done")
}

/// The breaking run in `said`, the daemon's answers
/// ([`Machine::answered`]), once it has ended: from its first `TESTD broken
/// ` line to the end of its `TESTD broken summary` line.
fn broken_in(said: &str) -> Option<&str> {
    between(said, "TESTD broken ", "TESTD broken summary ")
}

/// What `said`, whole lines, holds from its first line that begins with
/// `first` to the end of the first line from there that begins with
/// `last`, once that line has ended. Lines alone: a reason that quotes a
/// command's output holding either is never where the stretch begins or
/// ends.
fn between<'a>(said: &'a str, first: &str, last: &str) -> Option<&'a str> {
    let from = line_beginning(said, first, 0)?;
    let end = line_beginning(said, last, from)?;
    let to = end + said[end..].find('\n')? + 1;
    Some(&said[from..to])
}

/// The offset of the first line of `said` at or after `from` -- a line's
/// beginning -- that begins with `marker`.
fn line_beginning(said: &str, marker: &str, from: usize) -> Option<usize> {
    let mut at = from;
    for line in said.get(from..)?.split_inclusive('\n') {
        if line.starts_with(marker) {
            return Some(at);
        }
        at += line.len();
    }
    None
}

#[cfg(test)]
mod tests {
    mod read {
        use std::time::{Duration, Instant};

        use atomos_syscall_process::process::{Pid, Signal, kill_process};
        use atomos_test_world::lost::UNENDED;

        use crate::qemu::answers::{CONSOLE_LOOK, Recorded, watching};
        use crate::qemu::tests::{
            appended, ended_before_its_line, kernel_started, records, running,
        };
        use crate::qemu::unheard::HALTED;
        use crate::qemu::{Machine, TESTD_LOG};
        use crate::timeout::Timeout;

        /// What reading the daemon's answers of `machine` failed with: the
        /// panic's words.
        fn failed_reading(machine: &Machine) -> String {
            let panicked =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| machine.answered()))
                    .expect_err("the reading failed");
            panicked
                .downcast_ref::<String>()
                .cloned()
                .expect("a panic's words")
        }

        /// The length of the log at `path`.
        fn length(path: &std::path::Path) -> usize {
            usize::try_from(std::fs::metadata(path).expect("its log").len()).expect("a length")
        }

        /// The answers of a round, as the daemon says them.
        const ROUND: [&str; 4] = [
            "TESTD round 1",
            "TESTD ok desktop:shell.html [desktop:1]\t\ttook=1",
            "TESTD failed desktop:no-kiosk [desktop:2]\tnot held",
            "TESTD summary 1 answered, 1 failed, 0 elsewhere, 0 unbuilt, 0 unjudged",
        ];

        /// The lines of `ROUND`, each ended, as [`super::Machine::answered`]
        /// reads them.
        fn round_said() -> String {
            ROUND.map(|line| format!("{line}\n")).concat()
        }

        /// Verifies: REQ-TEST-3. Technique: boundary. Oracle: specification (whole records, a pending end).
        /// Equivalence partitioning of the log's end, oracle the record's
        /// format (docs/boot/testd.md, "Said on its line"): each whole record
        /// is a line said, a record not yet whole at the end is not said yet
        /// -- and is once the rest of it comes -- and a log QEMU never began
        /// says nothing.
        #[test]
        fn the_daemon_s_whole_records_are_its_answers_and_one_cut_at_the_end_is_not_yet() {
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            // Its QEMU still runs: the rest of the record may still come.
            let machine = running(temporary.path(), "", b"");
            let log = temporary.path().join(TESTD_LOG);
            std::fs::remove_file(&log).expect("no log begun");
            assert_eq!(machine.answered(), "", "no log begun");
            let next = records(&ROUND[2..3]);
            let mut written = records(&ROUND[..2]);
            written.extend_from_slice(&next[..9]);
            std::fs::write(&log, &written).expect("its log");
            assert_eq!(
                machine.answered(),
                format!("{}\n{}\n", ROUND[0], ROUND[1]),
                "the record cut at its end is not said yet"
            );
            appended(&log, &next[9..]);
            assert_eq!(
                machine.answered(),
                format!("{}\n{}\n{}\n", ROUND[0], ROUND[1], ROUND[2])
            );
        }

        /// Verifies: REQ-TEST-845. Technique: fault-injection. Oracle: specification (a round short of its summary fails the read, both numbers said).
        /// The breaker of every QEMU test's count of its round: an answer
        /// the summary counts and the line did not carry fails the read
        /// rather than pass a test on a round that lost it.
        #[test]
        #[should_panic(
            expected = "its answers do not add up to what it summed up:\n  `TESTD summary 1 \
                        answered, 1 failed, 0 elsewhere, 0 unbuilt, 0 unjudged` counts 1 failed, \
                        and its line carried 0: 1 missing"
        )]
        fn a_round_short_of_what_its_summary_counts_fails_the_read() {
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            let written = records(&[ROUND[0], ROUND[1], ROUND[3]]);
            let _ = running(temporary.path(), "", &written).answered();
        }

        /// Verifies: REQ-TEST-843, REQ-TEST-845. Technique: fault-injection. Oracle: specification (a round said while the writer left lines out fails the read).
        #[test]
        #[should_panic(expected = "is 2 line(s) short: the daemon's writer left them out")]
        fn a_round_its_writer_left_lines_out_of_fails_the_read() {
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            let written = records(&[ROUND[0], ROUND[1], "TESTD unsent 2", ROUND[2], ROUND[3]]);
            let _ = running(temporary.path(), "", &written).answered();
        }

        /// Verifies: REQ-TEST-3. Technique: fault-injection. Oracle: specification (damage fails the reading).
        /// The breaker of a negative assertion read through the daemon's
        /// line (review finding 3, 2026-12-25): a record its checksum
        /// refuses -- the answer that a claim failed -- between whole ones
        /// is no line, and a test asserting that the failure was not said
        /// would pass on it. The reading fails instead.
        #[test]
        #[should_panic(expected = "a payload its checksum refuses; a line of the daemon's lost")]
        fn a_damaged_record_fails_the_reading_rather_than_hide_the_line_a_test_asserts_absent() {
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            let mut written = records(&["TESTD booted one", ROUND[0]]);
            let mut failed = records(&["TESTD failed x [machine] it does not hold"]);
            let last = failed.len() - 2;
            failed[last] ^= 1;
            written.extend_from_slice(&failed);
            written.extend_from_slice(&records(&ROUND[2..]));
            let machine = running(temporary.path(), "", &written);
            let answered = machine.answered();
            assert!(!answered.contains("TESTD failed x"), "{answered}");
        }

        /// Verifies: REQ-TEST-3. Technique: fault-injection. Oracle: specification (the log, the octets and why, in the failure).
        /// Fault injection, oracle the record's format: octets that are no
        /// record -- another writer's between the daemon's, a kernel's line
        /// and a terminal's reset -- are never read as a line: the reading
        /// fails, naming the log, where the stretch is and why.
        #[test]
        fn what_is_no_record_on_the_daemon_s_line_fails_the_reading_saying_where_and_why() {
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            let first = records(&ROUND[..1]);
            let mut written = first.clone();
            written.extend_from_slice(b"[   15.120799] a\x1b[!p\x1b]104\x07\x1b[?7h\x1b[6n");
            let stray = written.len();
            written.extend_from_slice(&records(&ROUND[1..]));
            let machine = running(temporary.path(), "", &written);
            assert_eq!(
                failed_reading(&machine),
                format!(
                    "{}, the daemon's line's log: octets {} to {stray}: octets that begin no \
                     record; a line of the daemon's lost, and no reset the test declared \
                     (Machine::declare_reset) accounts for it",
                    temporary.path().join(TESTD_LOG).display(),
                    first.len()
                )
            );
            // Declared or not: no reset leaves octets without a separator.
            machine.declare_reset();
            assert!(failed_reading(&machine).contains("octets that begin no record"));
        }

        /// Verifies: REQ-TEST-3. Technique: scenario. Oracle: specification (one stretch a declared reset).
        /// A reset declared, and the record in flight cut by it, the next
        /// boot's lines after: read past, every whole record read. A second
        /// record cut with no reset declared for it fails the reading -- and
        /// a reset declared after it does not account for it either -- and
        /// one declared before it does.
        #[test]
        fn a_declared_reset_accounts_for_the_one_cut_after_it_and_not_a_second() {
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            let machine = running(
                temporary.path(),
                "",
                &records(&["TESTD booted one", ROUND[0]]),
            );
            let log = temporary.path().join(TESTD_LOG);
            machine.declare_reset();
            let cut = records(&ROUND[1..2]);
            appended(&log, &cut[..cut.len() / 2]);
            appended(&log, &records(&["TESTD booted two", "TESTD round 2"]));
            let read_past = format!(
                "TESTD booted one\n{}\nTESTD booted two\nTESTD round 2\n",
                ROUND[0]
            );
            assert_eq!(machine.answered(), read_past);
            // Cut again, no reset declared for it.
            let at = length(&log);
            appended(&log, &cut[..cut.len() / 2]);
            appended(&log, &records(&["TESTD booted three"]));
            let failed = failed_reading(&machine);
            assert!(
                failed.starts_with(&format!(
                    "{}, the daemon's line's log: octets {at} to {}: ",
                    log.display(),
                    at + cut.len() / 2
                )),
                "{failed}"
            );
            machine.declare_reset();
            assert_eq!(
                failed_reading(&machine),
                failed,
                "declared after it was cut"
            );
            // A third cut, declared before it: read past, the second still
            // not.
            machine.declare_reset();
            appended(&log, &cut[..cut.len() / 3]);
            appended(&log, &records(&["TESTD booted four"]));
            assert_eq!(failed_reading(&machine), failed);
        }

        /// Verifies: REQ-TEST-3. Technique: partition. Oracle: specification (a pending end, by whether QEMU has ended).
        /// A record not whole at the end of the log: not said yet while
        /// QEMU runs; a failure once it has ended, as no more of it comes --
        /// but where the test declared the reset that ended it.
        #[test]
        fn a_record_not_whole_when_qemu_has_ended_fails_the_reading_unless_a_reset_was_declared() {
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            let machine = ended_before_its_line(temporary.path(), "");
            let log = temporary.path().join(TESTD_LOG);
            let whole = records(&ROUND[..1]);
            let mut written = whole.clone();
            written.extend_from_slice(&records(&ROUND[1..2])[..20]);
            std::fs::write(&log, &written).expect("its log");
            assert_eq!(
                failed_reading(&machine),
                format!(
                    "{}, the daemon's line's log: octets {} to {}: {UNENDED}; a line of the \
                     daemon's lost, and no reset the test declared (Machine::declare_reset) \
                     accounts for it",
                    log.display(),
                    whole.len(),
                    written.len()
                )
            );
            // The same log, the reset that ended it declared as it was.
            std::fs::write(&log, &whole).expect("its log");
            machine.declare_reset();
            appended(&log, &records(&ROUND[1..2])[..20]);
            assert_eq!(machine.answered(), format!("{}\n", ROUND[0]));
        }

        /// Verifies: REQ-TEST-3. Technique: partition. Oracle: specification (a machine without its daemon's line).
        /// A machine started without its daemon's line has no log to
        /// declare a reset of: nothing is kept.
        #[test]
        fn a_machine_without_its_daemon_s_line_keeps_no_declaration() {
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            let mut machine = ended_before_its_line(temporary.path(), "");
            machine.answers = None;
            machine.declare_reset();
            assert!(
                machine
                    .resets
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .is_empty()
            );
        }

        /// Verifies: REQ-TEST-3. Technique: partition. Oracle: specification (the test kit's own resets declared).
        /// The test kit's own ways to cut a machine short declare it
        /// first -- before QEMU is asked, so that one QEMU never answered
        /// is declared all the same.
        #[test]
        fn a_reset_and_a_power_off_declare_their_own() {
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            let mut machine = running(temporary.path(), "", &records(&ROUND[..1]));
            // A QEMU monitor that hangs up on each who connects.
            let monitor = std::os::unix::net::UnixListener::bind(temporary.path().join("qmp.sock"))
                .expect("a monitor");
            std::thread::spawn(move || monitor.incoming().take(2).for_each(drop));
            assert!(machine.reset().is_err(), "the monitor hung up");
            assert!(machine.power_off_by(Duration::ZERO).is_err());
            let length = length(&temporary.path().join(TESTD_LOG));
            assert_eq!(
                *machine.resets.lock().expect("its resets"),
                [length, length]
            );
        }

        /// Verifies: REQ-TEST-3. Technique: fault-injection. Oracle: specification (each answer whole, once, in order).
        /// The breaker of the serial console's flood (help.rs's
        /// "desktop/shell.html was not answered"), oracle the round written:
        /// while one writer floods the serial line with kernel lines,
        /// terminal resets and the daemon's lines cut in two -- as the
        /// console carried them -- and QEMU logs the daemon's records a
        /// piece at a time, each answer is read whole, once, in order, and
        /// nothing the console carried is read as one.
        #[test]
        fn an_answer_is_read_whole_while_the_serial_line_is_flooded() {
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            // The kernel's start first -- its banner, its verdict on Secure
            // Boot and its first audit record -- as every boot says it
            // before anything shows the boot started.
            let machine = running(temporary.path(), &kernel_started("enabled"), b"");
            let (serial, log) = (machine.serial.clone(), temporary.path().join(TESTD_LOG));
            let mut writers = Vec::new();
            let answered = machine.waiting_for_answers(Timeout::Answer, |answered| {
                if writers.is_empty() {
                    let serial = serial.clone();
                    writers.push(std::thread::spawn(move || {
                        for _ in 0..200 {
                            appended(
                                &serial,
                                b"[   15.120799] a\x1b[!p\x1b]104\x07\x1b[?7h\x1b[6nTESTD ok \
                                  desktop:sh",
                            );
                            appended(&serial, b"ell.html [desktop:1]\nTESTD summary 9 answered\n");
                        }
                    }));
                    let log = log.clone();
                    writers.push(std::thread::spawn(move || {
                        for line in ROUND {
                            let record = records(&[line]);
                            let (first, rest) = record.split_at(record.len() / 2);
                            appended(&log, first);
                            appended(&log, rest);
                        }
                    }));
                }
                answered.contains("TESTD summary ")
            });
            for writer in writers {
                writer.join().expect("written");
            }
            assert_eq!(answered, round_said());
            assert!(
                machine.said().contains("TESTD summary 9 answered"),
                "the console carried its own"
            );
        }

        /// Verifies: REQ-TEST-3. Technique: partition. Oracle: specification (the daemon's line alone).
        /// Equivalence partitioning of the two lines: the daemon's answers
        /// are read from its own line's log alone -- a serial line that holds
        /// every one of them, whole, is no answer at all.
        #[test]
        fn the_daemon_s_answers_are_never_read_from_the_serial_line() {
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            let console = format!("{}{}", kernel_started("enabled"), round_said());
            let machine = running(temporary.path(), &console, b"");
            assert_eq!(machine.answered(), "");
            assert_eq!(
                machine.until_answered_by(&["TESTD summary"], Duration::ZERO),
                "",
                "waited for its whole patience, none"
            );
            assert_eq!(
                machine.until_by(&["TESTD summary"], Duration::ZERO),
                console
            );
        }

        /// Verifies: REQ-TEST-3. Technique: partition. Oracle: specification (a machine that says no more is not waited for).
        /// State transitions of the machine, oracle `waiting_for`'s ends: a
        /// machine whose QEMU ended, and one that halted, are not waited for
        /// -- what the daemon said until then is returned at once.
        #[test]
        fn a_machine_that_ended_or_halted_is_not_waited_for_its_answers() {
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            let ended = ended_before_its_line(temporary.path(), "");
            std::fs::write(temporary.path().join(TESTD_LOG), records(&ROUND[..1]))
                .expect("its log");
            let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
            let halted = running(
                elsewhere.path(),
                &format!("{}[  40.1] {HALTED}\n", kernel_started("enabled")),
                &records(&ROUND[..1]),
            );
            // And one whose QEMU was reaped already: gone, no pidfd to open.
            let gone = tempfile::tempdir().expect("a directory of the test's own");
            let mut reaped = ended_before_its_line(gone.path(), "");
            std::fs::write(gone.path().join(TESTD_LOG), records(&ROUND[..1])).expect("its log");
            reaped.guest.stopped();
            for machine in [ended, halted, reaped] {
                let started = Instant::now();
                assert_eq!(
                    machine.until_answered(&["TESTD summary"], Timeout::Boot),
                    format!("{}\n", ROUND[0])
                );
                assert!(started.elapsed() < Timeout::Answer.duration());
            }
        }

        /// Verifies: REQ-TEST-3. Technique: scenario. Oracle: observation (QEMU's end told by its pidfd).
        /// State transition of QEMU, oracle `pidfd_open(2)`: a QEMU that ends
        /// while its daemon's answers are waited for -- killed, nothing more
        /// logged -- ends the wait at once, woken by its pidfd.
        #[test]
        fn a_qemu_that_ends_while_its_answers_are_waited_for_ends_the_wait() {
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            let machine = running(temporary.path(), "", &records(&ROUND[..1]));
            let pid = i32::try_from(machine.pid())
                .ok()
                .and_then(Pid::from_raw)
                .expect("its process ID");
            let started = Instant::now();
            let mut looks = 0;
            let answered = machine.waiting_for_answers(Timeout::Boot, |_| {
                looks += 1;
                if looks == 1 {
                    kill_process(pid, Signal::KILL).expect("killed");
                }
                false
            });
            assert_eq!(answered, format!("{}\n", ROUND[0]));
            assert_eq!(looks, 2, "looked again once it ended");
            assert!(started.elapsed() < Timeout::Answer.duration());
        }

        /// Verifies: REQ-TEST-3. Technique: scenario. Oracle: observation (the looks counted against the pace).
        /// State transitions of the wait, oracle `inotify(7)`: a change of
        /// the serial line wakes it, the next one no sooner than its look's
        /// pace after -- so that a console written a character at a time is
        /// not looked at for each -- and the halt said meanwhile ends it.
        #[test]
        fn the_serial_line_is_looked_at_as_it_changes_and_no_sooner_than_its_pace() {
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            // Its kernel started, as every boot's console shows it first.
            let machine = running(temporary.path(), &kernel_started("enabled"), b"");
            let serial = machine.serial.clone();
            // The pace every wait looks at its serial line by.
            let pace = CONSOLE_LOOK;
            let started = Instant::now();
            let mut looks = 0;
            let answered = machine.answers_waited(
                Timeout::Answer.duration(),
                pace,
                Recorded::AsWaited,
                |_| {
                    looks += 1;
                    let said = match looks {
                        1 => "[   1.0] a\n".to_owned(),
                        2 => "[   2.0] b\n".to_owned(),
                        _ => format!("[   3.0] {HALTED}\n"),
                    };
                    appended(&serial, said.as_bytes());
                    false
                },
            );
            assert_eq!(answered, "");
            assert_eq!(looks, 3, "woken by the first change, then by the pace");
            assert!(started.elapsed() >= pace, "{:?}", started.elapsed());
        }

        /// Verifies: REQ-TEST-3. Technique: fault-injection. Oracle: specification (no daemon's line, no answers: a failure).
        #[test]
        #[should_panic(expected = "its ports hold qemu::asked")]
        fn a_machine_started_without_its_daemon_s_line_has_no_answers_to_read() {
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            let mut machine = ended_before_its_line(temporary.path(), "");
            machine.answers = None;
            let _ = machine.answered();
        }

        /// Verifies: REQ-TEST-3. Technique: fault-injection. Oracle: specification (an unreadable log fails the test).
        #[test]
        #[should_panic(expected = "the daemon's line's log: ")]
        fn a_log_that_cannot_be_read_fails_the_test() {
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            let machine = ended_before_its_line(temporary.path(), "");
            std::fs::create_dir(temporary.path().join(TESTD_LOG)).expect("a directory there");
            let _ = machine.answered();
        }

        /// Verifies: REQ-TEST-3. Technique: fault-injection. Oracle: specification (a refused watch fails the test).
        #[test]
        #[should_panic(expected = "watched: ")]
        fn a_log_the_kernel_refuses_to_watch_fails_the_test() {
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            let file = temporary.path().join("a-file");
            std::fs::write(&file, b"").expect("a file");
            let _ = watching(&file.join(TESTD_LOG));
        }
    }

    mod told {
        use std::io::{BufRead as _, Write as _};
        use std::time::Duration;

        use crate::qemu::TESTD_LOG;
        use crate::qemu::answers::{breakers_beside, filled_in, of_the_claim};
        use crate::qemu::tests::{
            appended, ended_before_its_line, kernel_started, records, running,
        };

        /// Verifies: REQ-TEST-3. Technique: boundary. Oracle: specification (from the first `TESTD full ` line to the end of `TESTD full done`).
        #[test]
        fn what_the_daemon_said_of_the_places_it_filled_is_read_to_its_done_s_line_end() {
            let said = "TESTD ok a [b:1]\nTESTD full upper 1048576\nTESTD full pool data at \
                        /srv\tnot full\nTESTD full done";
            assert_eq!(filled_in(said), None, "its done line has not ended");
            let ended = format!("{said}\nTESTD round 2\n");
            assert_eq!(
                filled_in(&ended),
                Some(
                    "TESTD full upper 1048576\nTESTD full pool data at /srv\tnot full\nTESTD \
                     full done\n"
                )
            );
            assert_eq!(filled_in("TESTD full done\n"), Some("TESTD full done\n"));
            assert_eq!(filled_in("TESTD round 1\n"), None, "nothing filled");
        }

        /// Verifies: REQ-TEST-3. Technique: scenario. Oracle: specification (the answer read from the daemon's line after what it was told).
        #[test]
        fn a_line_told_the_daemon_is_on_its_line_and_its_answer_read_from_after_it() {
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            // What it said before: on its line, and on the console, which
            // is no answer either way.
            let mut machine = running(
                temporary.path(),
                &format!(
                    "{}TESTD full upper 1\nTESTD full done\n",
                    kernel_started("enabled")
                ),
                &records(&["TESTD full old 1", "TESTD full done"]),
            );
            let (ours, daemon) = std::os::unix::net::UnixStream::pair().expect("a line");
            machine.asked = Some(ours);
            let log = temporary.path().join(TESTD_LOG);
            // The daemon: reads what it is told, then says its answer on its
            // line after what it said before.
            let answering = std::thread::spawn(move || {
                let mut heard = String::new();
                std::io::BufReader::new(daemon)
                    .read_line(&mut heard)
                    .expect("a line told");
                std::fs::OpenOptions::new()
                    .append(true)
                    .open(&log)
                    .expect("its log")
                    .write_all(&records(&["TESTD full upper 7", "TESTD full done"]))
                    .expect("said");
                heard
            });
            let answer = machine.filled(crate::timeout::Timeout::Answer);
            assert_eq!(answering.join().expect("it answered"), "full\n");
            // What was said before the line is no answer to it.
            assert_eq!(answer, "TESTD full upper 7\nTESTD full done\n");
        }

        /// Verifies: REQ-TEST-3. Technique: equivalence partitioning over the
        /// lines the daemon's answers hold -- another claim's, another word's,
        /// a line not yet ended, one quoting the daemon's words in a reason --
        /// for broken, mended and asked. Oracle: docs/boot/testd.md, "What it
        /// says" and "Asked on its line".
        #[test]
        fn what_the_daemon_says_of_one_claim_is_its_whole_line_about_that_claim_alone() {
            let said = "TESTD broke a:bc otherwise\nTESTD mended a:b\tit is not broken\nTESTD \
                        failed x:y [z:1]\tsaid TESTD broke a:b silent\nTESTD broke a:b quiet\nTESTD \
                        broke a:b\nTESTD broke a:b silent\nTESTD ok a:bc [x:1]\nTESTD ok a:b";
            // Broken, the line says the outcome its fault makes of the
            // claim (M3.226): a word that names none, or none at all, is no
            // line the daemon says of a claim broken.
            assert_eq!(
                of_the_claim(said, Some("broke"), "a:b"),
                Some("TESTD broke a:b silent\n")
            );
            assert_eq!(
                of_the_claim(said, Some("mended"), "a:b"),
                Some("TESTD mended a:b\tit is not broken\n")
            );
            assert_eq!(
                of_the_claim(said, Some("broke"), "a:bc"),
                Some("TESTD broke a:bc otherwise\n")
            );
            // An answer is the claim's id with its origin after it; its last
            // line has not ended.
            assert_eq!(of_the_claim(said, None, "a:b"), None);
            assert_eq!(
                of_the_claim(&format!("{said} [y:2]\ttook=3\r\n"), None, "a:b"),
                Some("TESTD ok a:b [y:2]\ttook=3\r\n")
            );
            assert_eq!(of_the_claim("TESTD ok\nTESTD\n", None, "a:b"), None);
        }

        /// Verifies: REQ-TEST-3. Technique: scenario. Oracle: specification (each line told on the daemon's line, its answer read from after it).
        #[test]
        fn one_claim_is_broken_asked_and_mended_on_the_daemon_s_line_and_answered_after_it() {
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            // What it said before is no answer to what it is told now.
            let mut machine = running(
                temporary.path(),
                "",
                &records(&[
                    "TESTD broke a:b\tit is broken already",
                    "TESTD failed a:b [x:1]\tbefore",
                ]),
            );
            let (ours, daemon) = std::os::unix::net::UnixStream::pair().expect("a line");
            machine.asked = Some(ours);
            let log = temporary.path().join(TESTD_LOG);
            // The daemon: answers each of the three lines it is told on its
            // line, after what it said before.
            let answering = std::thread::spawn(move || {
                let mut heard = Vec::new();
                let mut lines = std::io::BufReader::new(daemon);
                for answer in [
                    "TESTD broke a:b otherwise",
                    "TESTD failed a:b [x:1]\twhile broken",
                    "TESTD mended a:b",
                ] {
                    let mut line = String::new();
                    lines.read_line(&mut line).expect("a line told");
                    heard.push(line);
                    appended(&log, &records(&[answer]));
                }
                heard
            });
            let patience = crate::timeout::Timeout::Answer;
            assert_eq!(
                machine.broke("a:b", patience),
                "TESTD broke a:b otherwise\n"
            );
            assert_eq!(
                machine.asked_once("a:b", patience),
                "TESTD failed a:b [x:1]\twhile broken\n"
            );
            assert_eq!(machine.mended("a:b", patience), "TESTD mended a:b\n");
            assert_eq!(
                answering.join().expect("it answered"),
                ["break a:b\n", "ask a:b\n", "mend a:b\n"]
            );
        }

        /// Verifies: REQ-TEST-850. Technique: scenario. Oracle: specification (each breaker's line, both its answers among it, kept beside the daemon's log, run after run).
        #[test]
        fn what_each_breaker_did_is_kept_beside_the_daemon_s_log() {
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            let mut machine = running(temporary.path(), "", &records(&["TESTD booted one"]));
            let log = temporary.path().join(TESTD_LOG);
            let failed = atomos_test_world::broken::Broken {
                came: atomos_test_world::broken::Came::Failed,
                id: "updates:receiver".to_owned(),
                origin: "updates.reachable_from:157".to_owned(),
                why: "the receiver listens on *:7443".to_owned(),
                asked: Some(
                    "TESTD failed updates:receiver [updates.reachable_from:157]\tthe receiver \
                     listens on *:7443"
                        .to_owned(),
                ),
                mended: Some("TESTD ok updates:receiver [updates.reachable_from:157]".to_owned()),
                took: Some(212),
            }
            .written();
            let summary =
                "TESTD broken summary 1 failed as they should, 0 did not, 0 without a breaker";
            for run in 0..2 {
                let (ours, daemon) = std::os::unix::net::UnixStream::pair().expect("a line");
                machine.asked = Some(ours);
                let said = log.clone();
                let lines = [failed.clone(), summary.to_owned()];
                let answering = std::thread::spawn(move || {
                    let mut heard = String::new();
                    std::io::BufReader::new(daemon)
                        .read_line(&mut heard)
                        .expect("a line told");
                    let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
                    appended(&said, &records(&lines));
                    heard
                });
                let broken = machine.broken(crate::timeout::Timeout::Answer);
                assert_eq!(answering.join().expect("it answered"), "break\n");
                assert_eq!(broken, format!("{failed}\n{summary}\n"));
                assert_eq!(
                    std::fs::read_to_string(temporary.path().join("breakers.log")).expect("kept"),
                    format!("{failed}\n{summary}\n").repeat(run + 1),
                    "run {run}"
                );
            }
            // Beside a machine's named log, named for it.
            assert_eq!(
                breakers_beside(std::path::Path::new("/run/gw.testd.log")),
                std::path::Path::new("/run/gw.breakers.log")
            );
        }

        /// Verifies: REQ-TEST-850. Technique: fault-injection. Oracle: specification (what cannot be kept fails the test, naming where).
        #[test]
        #[should_panic(expected = "breakers.log, what each breaker did: ")]
        fn what_each_breaker_did_that_cannot_be_kept_fails_the_test() {
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            let mut machine = running(temporary.path(), "", &records(&["TESTD booted one"]));
            // A directory where the file goes.
            std::fs::create_dir(temporary.path().join("breakers.log")).expect("made");
            let log = temporary.path().join(TESTD_LOG);
            let (ours, daemon) = std::os::unix::net::UnixStream::pair().expect("a line");
            machine.asked = Some(ours);
            let answering = std::thread::spawn(move || {
                let mut heard = String::new();
                std::io::BufReader::new(daemon)
                    .read_line(&mut heard)
                    .expect("a line told");
                appended(
                    &log,
                    &records(&[
                        "TESTD broken summary 0 failed as they should, 0 did not, 0 \
                                without a breaker",
                    ]),
                );
            });
            let _ = machine.broken(crate::timeout::Timeout::Answer);
            drop(answering);
        }

        /// Verifies: REQ-TEST-3. Technique: fault-injection. Oracle: specification (no answer within the patience, a failure saying which).
        #[test]
        #[should_panic(expected = "no answer to \"ask\" within")]
        fn a_line_the_daemon_never_answers_ends_in_a_panic_that_says_which() {
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            let mut machine = ended_before_its_line(temporary.path(), "");
            let (ours, _daemon) = std::os::unix::net::UnixStream::pair().expect("a line");
            machine.asked = Some(ours);
            let _ = machine.told_by("ask", crate::qemu::answers::round_in, Duration::ZERO);
        }

        /// Verifies: REQ-TEST-3. Technique: fault-injection. Oracle: specification (no end of the run within the patience, a failure saying which).
        #[test]
        #[should_panic(expected = "no answer to \"break\" within")]
        fn a_breaking_run_the_daemon_never_ends_ends_in_a_panic_that_says_which() {
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            let mut machine = ended_before_its_line(temporary.path(), "");
            let (ours, _daemon) = std::os::unix::net::UnixStream::pair().expect("a line");
            machine.asked = Some(ours);
            let _ = machine.told_by("break", crate::qemu::answers::broken_in, Duration::ZERO);
        }
    }

    mod consoles {
        use atomos_test_world::answer::{Answer, Speaker};
        use atomos_test_world::summary::{Counted, Summary};

        use crate::qemu::tests::{kernel_started, running};

        /// The fixture `name` of the consoles that lost lines
        /// (`tests/fixtures/console-loss/README.md`).
        fn fixture(name: &str) -> Vec<u8> {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/console-loss")
                .join(name);
            std::fs::read(&path).unwrap_or_else(|error| {
                panic!("{}: {}", path.display(), atomos_error::said(&error))
            })
        }

        /// The daemon's summary and how many of its own answers the console
        /// `console` carried, as a harness that read the console found
        /// them: each line's text from its `TESTD `.
        fn carried(console: &[u8]) -> (Option<Summary>, usize) {
            let text = String::from_utf8_lossy(console);
            let said: Vec<&str> = text
                .lines()
                .filter_map(|line| {
                    line.find("TESTD ")
                        .map(|at| line[at..].trim_end_matches('\r'))
                })
                .collect();
            let answers = said
                .iter()
                .filter_map(|line| Answer::read(line))
                .filter(|answer| answer.speaker == Speaker::Machine)
                .count();
            (said.iter().find_map(|line| Summary::read(line)), answers)
        }

        /// `console` without the lines `lost` picks, by their number from
        /// 0, as a console loses them.
        fn losing(console: &[u8], lost: impl Fn(usize, &[u8]) -> bool) -> Vec<u8> {
            console
                .split_inclusive(|octet| *octet == b'\n')
                .enumerate()
                .filter(|(number, line)| !lost(*number, line))
                .flat_map(|(_, line)| line.iter().copied())
                .collect()
        }

        /// Verifies: REQ-TEST-845. Technique: fault-injection, scenario. Oracle: specification (the judgement is the daemon's line's, whatever its console lost; each console read alone was short of its summary).
        /// The consoles kept of earlier runs -- one whole, the same with an
        /// answer, a run of lines and its summary taken out, the audit's
        /// console that lost an answer (236 of 237) and one whose getty ran
        /// two answers into a line -- each as the serial log of a machine,
        /// after its kernel's start, which these lines were cut from, and
        /// whose daemon's line is the round the whole console carried: what
        /// the machine answered, held to its summary, is the same for each.
        /// Read as the harness read a console before the daemon's line, every
        /// console but the whole one is short of what its summary counts.
        #[test]
        fn a_console_that_lost_lines_changes_no_judgement() {
            let line = fixture("testd.log");
            let whole = atomos_test_world::record::read(&line).said();
            assert_eq!(atomos_test_world::summary::differences(&whole), []);
            let summary = whole
                .lines()
                .find_map(Summary::read)
                .expect("the round's summary");
            assert_eq!(summary.total(), 255);
            let serial = fixture("serial.log");
            assert_eq!(carried(&serial), (Some(summary.clone()), 255), "whole");
            let answer = |line: &[u8]| line.windows(9).any(|at| at == b"TESTD ok ");
            let hundredth = serial
                .split_inclusive(|octet| *octet == b'\n')
                .enumerate()
                .filter(|(_, line)| answer(line))
                .nth(99)
                .map(|(number, _)| number)
                .expect("a hundred answers");
            let consoles = [
                ("whole", serial.clone()),
                (
                    "an answer lost",
                    losing(&serial, |number, _| number == hundredth),
                ),
                (
                    "a run of lines lost",
                    losing(&serial, |number, _| (400..430).contains(&number)),
                ),
                (
                    "its summary lost",
                    losing(&serial, |_, line| {
                        line.windows(14).any(|at| at == b"TESTD summary ")
                    }),
                ),
                ("the audit's", fixture("audited.serial.log")),
                ("torn", fixture("torn.serial.log")),
            ];
            for (name, console) in &consoles {
                let temporary = tempfile::tempdir().expect("a directory of the test's own");
                let said = format!(
                    "{}{}",
                    kernel_started("enabled"),
                    String::from_utf8_lossy(console)
                );
                let machine = running(temporary.path(), &said, &line);
                assert_eq!(machine.answered(), whole, "{name}: the judgement changed");
            }
            // Each console but the whole one, read alone, was short.
            for (name, console) in &consoles[1..] {
                let (said, answers) = carried(console);
                let short = said.as_ref().is_none_or(|said| answers < said.total());
                assert!(short, "{name}: {answers} answers carried, of {said:?}");
            }
            let (audited, answers) = carried(&consoles[4].1);
            assert_eq!(
                (
                    audited.and_then(|summary| summary.count(Counted::Answered)),
                    answers
                ),
                (Some(237), 243),
                "the audit's: 237 ok and 7 elsewhere counted, 236 ok and 7 elsewhere carried"
            );
        }
    }

    mod rounds {
        use crate::qemu::answers::{broken_in, filled_in, memory, round_in};

        /// Verifies: REQ-TEST-3. Technique: boundary. Oracle: specification (whole lines: a marker quoted within a line is none).
        /// A reason that quotes a command's output -- the daemon's own
        /// words among it -- neither begins nor ends a round, a breaking
        /// run or what was filled: each is read from and to the lines that
        /// begin with its words (review finding 8, 2026-12-25).
        #[test]
        fn a_marker_quoted_within_a_line_neither_begins_nor_ends_a_stretch() {
            let round = "TESTD round 2\n\
                         TESTD failed a:b [c:1]\tthe output said TESTD summary 9 answered\n\
                         TESTD summary 1 answered, 1 failed\n";
            assert_eq!(
                round_in(&format!(
                    "TESTD failed x:y [z:1]\tit printed TESTD round 7\n{round}"
                )),
                Some(round)
            );
            let filled = "TESTD full upper 1\tit printed TESTD full done\nTESTD full done\n";
            assert_eq!(
                filled_in(&format!(
                    "TESTD ok a:b [c:1]\tquoting TESTD full upper\n{filled}TESTD round 3\n"
                )),
                Some(filled)
            );
            let broken = "TESTD broken failed a:b [c:1]\tsaid TESTD broken summary 0\n\
                          TESTD broken summary 1 failed as they should\n";
            assert_eq!(
                broken_in(&format!("TESTD ok a:b [c:1]\tTESTD broken x\n{broken}")),
                Some(broken)
            );
            assert_eq!(
                round_in("TESTD ok a:b [c:1]\tTESTD round 2 TESTD summary 1\n"),
                None,
                "no line begins either"
            );
        }

        /// Verifies: REQ-TEST-3. Technique: boundary. Oracle: specification (from the round's line to the end of its summary's).
        #[test]
        fn a_round_is_read_from_its_line_to_its_summary_s_once_that_has_ended() {
            let said = "TESTD summary 1 answered, 0 failed\nTESTD round 2\nTESTD ok a:b [c:1]\n\
                        TESTD summary 1 answered";
            assert_eq!(round_in(said), None, "its summary has not ended");
            let ended = format!("{said}, 0 failed\nTESTD round 3\n");
            assert_eq!(
                round_in(&ended),
                Some("TESTD round 2\nTESTD ok a:b [c:1]\nTESTD summary 1 answered, 0 failed\n")
            );
            assert_eq!(round_in("TESTD summary 1 answered\n"), None, "no round");
        }

        /// Verifies: REQ-TEST-3. Technique: boundary. Oracle: specification (from the run's first line to the end of its summary's).
        #[test]
        fn a_breaking_run_is_read_from_its_first_line_to_its_summary_s_once_that_has_ended() {
            let said = "TESTD summary 2 answered, 0 failed\nTESTD broken failed a:b [c:1]\n\
                        TESTD broken summary 1 failed as they should";
            assert_eq!(broken_in(said), None, "its summary has not ended");
            let ended = format!("{said}, 0 did not, 0 without a breaker\n");
            assert_eq!(
                broken_in(&ended),
                Some(
                    "TESTD broken failed a:b [c:1]\nTESTD broken summary 1 failed as they \
                     should, 0 did not, 0 without a breaker\n"
                )
            );
            assert_eq!(broken_in("TESTD summary 1 answered\n"), None, "no run");
        }

        /// Verifies: REQ-TEST-3. Technique: boundary. Oracle: specification (from the readout's first line to the end of `TESTD memory done`).
        #[test]
        fn a_memory_readout_is_read_from_its_first_line_to_its_end_once_that_has_ended() {
            let said = "TESTD round 2\nTESTD memory unit a.service 7\n\
                        TESTD memory meminfo MemTotal 2048\nTESTD memory do";
            assert_eq!(memory(said), None, "not ended");
            assert_eq!(
                memory(&format!("{said}ne\nTESTD round 3\n")),
                Some(
                    "TESTD memory unit a.service 7\nTESTD memory meminfo MemTotal 2048\n\
                     TESTD memory done\n"
                )
            );
            assert_eq!(memory("TESTD memory done"), None, "no line's end");
        }
    }
}
