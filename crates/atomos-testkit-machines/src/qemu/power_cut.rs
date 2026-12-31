// SPDX-License-Identifier: Apache-2.0

//! A machine's power cut hard at a named durable step of an act (Q-335,
//! roadmap M0.31): the reset button pressed ([`Machine::reset`], QMP's
//! `system_reset` -- the guest's memory dropped, nothing shut down, nothing
//! flushed) once the act has said that it reached the step, and then a
//! number of its further lines, each a step it reports -- never after a
//! time or a pause.
//!
//! **The step is the program's own word.** Every program of atomos says
//! what it did by a message of the journal's catalogue (decision 0256),
//! which the machine's console shows after the program's name and number,
//! `atomos-keyring[312]: [keyring-entry-kept] ...`: that line is the step,
//! and each line of the same program after it is a further step it
//! reports; a test's own act says its steps under a name of its own. The
//! console is read, not the test daemon: the acts whose writes are cut
//! include those of a machine's start -- its vault's installation and its
//! first keep -- which run before the daemon does. What the machine says
//! once the power is back is read from its kernel's first line after the
//! cut ([`Machine::started_after`]): the old start's last lines, said
//! before the reset landed, are no part of the next.
//!
//! **The moment is the console's.** The reset is pressed as soon as the
//! console's file holds the line that makes the moment due -- read at each
//! write QEMU makes to it, as the one file watch tells it, never after a
//! pause -- so that it falls after the act said the line, within the time
//! journald takes to forward it and the test to read it, while the act
//! goes on: a moment a power cut may fall at, and a sweep of `further`
//! moves it through the act. A disk's volatile cache lost at the cut is not modelled here: the
//! block layer's replay of every flush is roadmap M0.136's.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_qemu::serial::HALTED;

use super::{Cut, Machine, Said, Unheard, plain};

/// A durable step of an act, as the console shows it: a line of the
/// program `program` whose message begins with `begins`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step<'a> {
    /// The program that says it, as the journal names it -- its syslog
    /// identifier -- and the console shows it before its process's number:
    /// `atomos-keyring`.
    pub program: &'a str,
    /// What its message says first: a message of the catalogue's, by its
    /// name in brackets and the blank after it, `[keyring-entry-kept] `;
    /// or a test's own act's word for the step.
    pub begins: &'a str,
}

impl Step<'_> {
    /// The message of `line`, one of the console's, plain, where it is a
    /// line of the program's own: what follows a word of it that is its
    /// name and a process's number, `atomos-keyring[312]:`, and the blank
    /// after that word.
    fn message_in<'l>(&self, line: &'l str) -> Option<&'l str> {
        let mut taken = 0;
        for word in line.split_inclusive(' ') {
            taken += word.len();
            let own = word
                .strip_suffix(' ')
                .and_then(|word| word.strip_prefix(self.program))
                .and_then(|rest| rest.strip_prefix('['))
                .and_then(|rest| rest.strip_suffix("]:"))
                .is_some_and(|number| {
                    !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
                });
            if own {
                return line.get(taken..);
            }
        }
        None
    }

    /// Whether `line`, one of the console's, plain, is a line of the
    /// program's own.
    fn said_by(&self, line: &str) -> bool {
        self.message_in(line).is_some()
    }

    /// Whether `line`, one of the console's, plain, says the step.
    fn said_in(&self, line: &str) -> bool {
        self.message_in(line)
            .is_some_and(|message| message.starts_with(self.begins))
    }
}

/// The moment of a power cut: once `step` was said, and `further` lines of
/// its program after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Moment<'a> {
    /// The step.
    pub step: Step<'a>,
    /// How many of its program's lines after it.
    pub further: usize,
}

/// A reading of the console's lines in order, until the moment they make
/// due.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Reading {
    /// The lines of the step's program read since the step, the step's own
    /// among them; none before the step was read.
    since_the_step: Option<usize>,
}

impl Reading {
    /// Whether `line`, the next whole line of the console, plain, makes
    /// `moment` due.
    fn due_at(&mut self, moment: &Moment<'_>, line: &str) -> bool {
        match &mut self.since_the_step {
            None if moment.step.said_in(line) => self.since_the_step = Some(1),
            Some(counted) if moment.step.said_by(line) => *counted += 1,
            _ => {}
        }
        self.since_the_step
            .is_some_and(|counted| counted > moment.further)
    }
}

/// A place in what a machine said: how many bytes of its console and of
/// its daemon's transcript's lines were said when it was taken
/// ([`Machine::console_mark`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Mark {
    /// The console's bytes.
    console: u64,
    /// The transcript's lines' bytes ([`super::Transcript::since`]).
    transcript: usize,
}

/// A moment a power cut fell at: what the machine said from the mark it
/// was waited for from up to the line that made it due, that line
/// included, as said; and the mark what its next start says is read from
/// ([`Machine::started_after`]): its console where that line ends, its
/// daemon's transcript where it stood once the reset was made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reached {
    /// What it said.
    pub said: String,
    /// Where it ends.
    pub end: Mark,
}

/// The console's file read on from where its last reading ended, a whole
/// line at a time, the part of a line not ended yet held back.
#[derive(Debug)]
struct Following {
    file: std::fs::File,
    /// What was read beyond the lines taken.
    unread: Vec<u8>,
    /// Every line taken, as said.
    said: Vec<u8>,
    /// Whether a line taken says the machine halted ([`HALTED`]).
    halted: bool,
}

impl Following {
    /// The file at `serial`, read from `from`.
    fn of(serial: &Path, from: u64) -> Result<Self, std::io::Error> {
        let mut file = std::fs::File::open(serial)?;
        file.seek(SeekFrom::Start(from))?;
        Ok(Self {
            file,
            unread: Vec::new(),
            said: Vec::new(),
            halted: false,
        })
    }

    /// Whether the lines QEMU wrote since the last reading make `moment`
    /// due in `reading`: each taken in order up to the one that does, and
    /// none after it.
    fn due(&mut self, reading: &mut Reading, moment: &Moment<'_>) -> Result<bool, std::io::Error> {
        self.file.read_to_end(&mut self.unread)?;
        while let Some(end) = self.unread.iter().position(|&byte| byte == b'\n') {
            let line: Vec<u8> = self.unread.drain(..=end).collect();
            self.said.extend_from_slice(&line);
            let line = plain(&String::from_utf8_lossy(&line));
            self.halted |= line.contains(HALTED);
            if reading.due_at(moment, &line) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// What was taken, as said.
    fn said(&self) -> String {
        String::from_utf8_lossy(&self.said).into_owned()
    }
}

/// How often a wait for the moment of a cut hears what the machine said,
/// for the test's record: the grain its phases are dated by.
const HEARD_EVERY: Duration = Duration::from_millis(200);

/// How a wait for the moment of a cut ends without it, where it ends now:
/// QEMU `ended`, after which nothing more is said; the machine halted --
/// `whole`, its whole lines, hold [`HALTED`] -- which says nothing more
/// while QEMU goes on running it; or the `deadline`, `patience` after the
/// wait began, passed. None while it goes on.
fn cut_short(ended: bool, whole: &str, deadline: Instant, patience: Duration) -> Option<Cut> {
    if ended {
        Some(Cut::Ended)
    } else if whole.contains(HALTED) {
        Some(Cut::Halted)
    } else if Instant::now() > deadline {
        Some(Cut::Patience(patience))
    } else {
        None
    }
}

impl Machine {
    /// Where its console ends now: what a cut is asked from, so that a
    /// step said before -- of an act done before, or of a start before --
    /// makes nothing due.
    ///
    /// # Panics
    ///
    /// Where its console's file cannot be asked its length.
    #[must_use]
    pub fn console_mark(&self) -> Mark {
        Mark {
            console: std::fs::metadata(self.launched.serial())
                .expect("the console's file is asked its length")
                .len(),
            transcript: self.transcript().len(),
        }
    }

    /// What it said from `mark` on, as said: what a start after a cut
    /// says, from the cut's end ([`Reached::end`]).
    ///
    /// # Panics
    ///
    /// Where its console's file cannot be read.
    #[must_use]
    pub fn said_since(&self, mark: Mark) -> String {
        let mut following = Following::of(self.launched.serial(), mark.console)
            .expect("the console's file is read");
        let mut said = Vec::new();
        following
            .file
            .read_to_end(&mut said)
            .expect("the console's file is read on");
        String::from_utf8_lossy(&said).into_owned()
    }

    /// What it said from `mark` on: on its console from the first line
    /// its kernel says at a start -- `Linux version` -- after it, and its
    /// daemon's transcript from the mark: what the start after a cut says,
    /// from the cut's end ([`Reached::end`]), without the last lines of the
    /// start that was cut, which it may say before the reset lands. Nothing
    /// on the console until the kernel said that line.
    ///
    /// # Panics
    ///
    /// Where its console's file cannot be read.
    #[must_use]
    pub fn started_after(&self, mark: Mark) -> Said {
        let said = self.said_since(mark);
        let console = said.find(KERNEL_BEGINS).map_or_else(String::new, |at| {
            let line = said[..at].rfind('\n').map_or(0, |end| end + 1);
            said[line..].to_owned()
        });
        Said::new(console, self.transcript().since(mark.transcript))
    }

    /// Its power cut at `moment` -- the reset button pressed once its
    /// console holds, after `since`, the line that makes the moment due --
    /// and what it said from `since` up to that line.
    ///
    /// # Panics
    ///
    /// Where the moment is not due before `patience` is spent, QEMU ended
    /// or the machine halted: naming how the wait ended and the machine's
    /// last lines ([`Unheard`]); or where its console cannot be read, or
    /// QEMU not told to reset.
    #[must_use]
    #[track_caller]
    pub fn cut_at(&self, moment: &Moment<'_>, since: Mark, patience: Duration) -> Reached {
        let _waiting = crate::evidence::waiting(self.launched.serial());
        let mut following = Following::of(self.launched.serial(), since.console)
            .expect("the console's file is read");
        let mut reading = Reading::default();
        let (mut due, mut cut) = (false, None);
        let deadline = Instant::now() + patience;
        // Read at each write QEMU makes to the console, and at least every
        // `HEARD_EVERY`, so that a QEMU that ended saying nothing more is
        // found ended, and the test's record hears it as it goes.
        while !due && cut.is_none() {
            let left = deadline.saturating_duration_since(Instant::now());
            atomos_testkit::watched::until(
                self.launched.serial().parent().unwrap_or(Path::new("/")),
                left.min(HEARD_EVERY),
                || {
                    // Asked before it is read: what QEMU said before it
                    // ended is all in the file.
                    let ended = atomos_testkit_network::listening::ended(self.pid());
                    due = following
                        .due(&mut reading, moment)
                        .expect("the console's file is read on");
                    let whole = if following.halted { HALTED } else { "" };
                    cut = cut_short(ended, whole, deadline, patience);
                    due || cut.is_some()
                },
            );
            crate::evidence::heard(self.launched.serial());
        }
        if !due {
            let unheard = Unheard {
                cut: cut.unwrap_or(Cut::Patience(patience)),
                said: Said::new(following.said(), self.transcript().since(since.transcript)),
            };
            panic!(
                "{}",
                unheard.told(&format!("the moment of its cut, {moment:?}"))
            );
        }
        self.reset().expect("QEMU told to reset");
        // The transcript's records QEMU wrote before the reset landed are
        // in its file once QMP answered: what follows is the next start's.
        let end = Mark {
            console: since.console + u64::try_from(following.said.len()).unwrap_or(u64::MAX),
            transcript: self.transcript().len(),
        };
        Reached {
            said: following.said(),
            end,
        }
    }
}

/// What a kernel says first at every start, on the console: its banner.
const KERNEL_BEGINS: &str = "Linux version ";

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::time::Duration;

    use atomos_testkit::timeout::Timeout;

    use super::{Following, Mark, Moment, Reading, Step};
    use crate::qemu::monitors::tests::qmp;
    use crate::qemu::tests::{ended_before_its_line, failed_saying, running_having_said};

    /// The mark before anything was said.
    const START: Mark = Mark {
        console: 0,
        transcript: 0,
    };

    /// The keyring's keep, as the console of a machine's first start
    /// says it.
    const KEPT: Step<'static> = Step {
        program: "atomos-keyring",
        begins: "[keyring-entry-kept] ",
    };

    /// The index of the line of `lines`, read in order, that makes the
    /// moment `further` lines after [`KEPT`] due, if any.
    fn due_after(further: usize, lines: &[&str]) -> Option<usize> {
        let moment = Moment {
            step: KEPT,
            further,
        };
        let mut reading = Reading::default();
        lines.iter().position(|line| reading.due_at(&moment, line))
    }

    /// A first start's console around the keep: the program's line before
    /// the step, another program's, the step, another's, and the program's
    /// own after it.
    const CONSOLE: &[&str] = &[
        "atomos-keyring[312]: [keyring-device-vault-made] the device vault ...\n",
        "sshd-keygen[401]: made ssh_host_ed25519_key\n",
        "atomos-keyring[312]: [keyring-entry-kept] ssh_host_ed25519_key was kept for sshd-keygen.service\n",
        "atomos-keyring-keep[402]: [keyring-handed-over] ...\n",
        "atomos-keyring[312]: [keyring-device-vault-opened] ...\n",
        "systemd[1]: Started sshd.service.\n",
        "atomos-keyring[312]: [keyring-watching] ...\n",
    ];

    /// Verifies: REQ-TEST-270. Technique: partition, boundary. Oracle: specification.
    ///
    /// The moment falls at the step's own line where nothing further is
    /// asked, and at the program's `further`th line after it -- another
    /// program's lines never counted, one whose name only begins as its
    /// does among them -- and not at all where the console never says as
    /// many; the program's lines before the step, the step's message said
    /// by another program, and a line that only quotes the message's name
    /// make nothing due.
    #[test]
    fn the_moment_falls_at_the_step_and_its_program_s_further_lines_alone() {
        assert_eq!(due_after(0, CONSOLE), Some(2));
        assert_eq!(due_after(1, CONSOLE), Some(4));
        assert_eq!(due_after(2, CONSOLE), Some(6));
        assert_eq!(due_after(3, CONSOLE), None);
        assert_eq!(due_after(0, &CONSOLE[..2]), None);
        for line in [
            "atomos-keyring-keep[9]: [keyring-entry-kept] not the keyring's\n",
            "atomos-keyring[]: [keyring-entry-kept] no process's number\n",
            "atomos-keyring[x9]: [keyring-entry-kept] no process's number\n",
            "atomos-keyring[9]: [keyring-stopped] after keyring-entry-kept\n",
            "atomos-keyring[9]: [keyring-entry-kept]\n",
        ] {
            assert_eq!(due_after(0, &[line]), None, "{line}");
        }
    }

    /// Verifies: REQ-TEST-270. Technique: boundary, state-transition. Oracle: specification.
    ///
    /// The console's file is read on in whole lines as QEMU writes it --
    /// a line in two writes taken once it ends, escape sequences read past
    /// -- up to the line that makes the moment due and no further, the
    /// rest read at the next reading; a line that says the machine halted
    /// is marked; a console that is not there is not read.
    #[test]
    fn the_console_is_read_on_in_whole_lines_up_to_the_moment() {
        let directory = tempfile::tempdir().expect("a directory");
        let serial = directory.path().join("serial.log");
        let mut written = std::fs::File::create(&serial).expect("the console's file");
        let moment = Moment {
            step: KEPT,
            further: 0,
        };
        let mut reading = Reading::default();
        let mut following = Following::of(&serial, 0).expect("followed");
        assert!(!following.due(&mut reading, &moment).expect("read"));
        written
            .write_all(b"first\n\x1b[1matomos-keyring[3]: [keyring-entry")
            .expect("written");
        assert!(!following.due(&mut reading, &moment).expect("read"));
        assert_eq!(following.said(), "first\n");
        written
            .write_all(b"-kept]\x1b[0m kept\nafter\nreboot: System halted\n")
            .expect("written");
        assert!(following.due(&mut reading, &moment).expect("read"));
        assert_eq!(
            following.said(),
            "first\n\x1b[1matomos-keyring[3]: [keyring-entry-kept]\x1b[0m kept\n"
        );
        assert!(!following.halted);
        let mut again = Reading::default();
        assert!(!following.due(&mut again, &moment).expect("read"));
        assert!(following.halted);
        assert!(Following::of(&directory.path().join("none"), 0).is_err());
    }

    /// Verifies: REQ-TEST-270. Technique: state-transition. Oracle: specification.
    ///
    /// The specification: docs/boot/testd.md, "Its transcript" -- every
    /// start's records appended to one file.
    ///
    /// A cut's end marks the daemon's transcript as it stood once the reset
    /// was made, whatever its daemon said around the moment's line: what
    /// the start that was cut said is none of the next start's.
    #[test]
    fn a_cut_s_end_marks_the_transcript_as_the_reset_found_it() {
        let workspace = atomos_testkit::shallow::directory("cut-transcript")
            .expect("a directory of the test's own");
        let (_, _, answering) = qmp(workspace.path(), 1);
        let (before, after) = ("TESTD round 1 starts\n", "TESTD summary 1 ok\n");
        let said = format!("{before}{}{after}{}", CONSOLE[..5].concat(), CONSOLE[5]);
        let machine = ended_before_its_line(workspace.path(), &said);
        let cut = machine.cut_at(
            &Moment {
                step: KEPT,
                further: 1,
            },
            START,
            Timeout::Answer.duration(),
        );
        assert_eq!(cut.said, format!("{before}{}", CONSOLE[..5].concat()));
        assert_eq!(cut.end.transcript, before.len() + after.len());
        assert_eq!(machine.started_after(cut.end).transcript().as_str(), "");
        drop(machine);
        answering.join().expect("the stand-in of QMP");
    }

    /// Verifies: REQ-TEST-270. Technique: state-transition. Oracle: specification.
    ///
    /// The specification: QEMU 10.0's QMP command `system_reset`, as a
    /// stand-in of QMP hears it.
    ///
    /// A machine whose console says the moment -- before the cut is asked,
    /// or while it is waited for -- has its reset button pressed once; what
    /// it said from the mark up to the moment's line is what the cut found,
    /// and what it said after is read from the cut's end. A step said
    /// before the mark makes nothing due.
    #[test]
    fn a_machine_whose_console_says_the_moment_after_its_mark_is_reset_once_there() {
        let workspace =
            atomos_testkit::shallow::directory("cut-said").expect("a directory of the test's own");
        let (_, commands, answering) = qmp(workspace.path(), 1);
        let machine = ended_before_its_line(workspace.path(), &CONSOLE.concat());
        let cut = machine.cut_at(
            &Moment {
                step: KEPT,
                further: 1,
            },
            START,
            Timeout::Answer.duration(),
        );
        assert_eq!(cut.said, CONSOLE[..5].concat());
        assert_eq!(machine.said_since(cut.end), CONSOLE[5..].concat());
        assert_eq!(
            machine.console_mark(),
            Mark {
                console: CONSOLE.concat().len().try_into().expect("small"),
                transcript: 0,
            }
        );
        drop(machine);
        answering.join().expect("the stand-in of QMP");
        let told: Vec<String> = commands.try_iter().collect();
        assert_eq!(
            told,
            [
                r#"{"execute":"qmp_capabilities"}"#,
                r#"{"execute":"system_reset"}"#,
            ]
        );

        let workspace = atomos_testkit::shallow::directory("cut-saying")
            .expect("a directory of the test's own");
        let (_, commands, answering) = qmp(workspace.path(), 1);
        let machine = running_having_said(workspace.path(), &CONSOLE[..3].concat());
        let mark = machine.console_mark();
        let serial = workspace.path().join("serial.log");
        let again = "atomos-keyring[313]: [keyring-entry-kept] peer_key was kept for a.service\n";
        let saying = std::thread::spawn(move || {
            // Written on at its end, as QEMU writes the serial console: the
            // one writer of the file, so a seek to its end before the lines
            // is what an append would do.
            let mut console = std::fs::OpenOptions::new()
                .write(true)
                .open(serial)
                .expect("the console's file");
            std::io::Seek::seek(&mut console, std::io::SeekFrom::End(0)).expect("at its end");
            for line in CONSOLE[3..].iter().chain([&again]) {
                console.write_all(line.as_bytes()).expect("said");
            }
        });
        let cut = machine.cut_at(
            &Moment {
                step: KEPT,
                further: 0,
            },
            mark,
            Timeout::Answer.duration(),
        );
        saying.join().expect("said");
        assert_eq!(cut.said, format!("{}{again}", CONSOLE[3..].concat()));
        drop(machine);
        answering.join().expect("the stand-in of QMP");
        assert!(
            commands
                .try_iter()
                .any(|command| command == r#"{"execute":"system_reset"}"#)
        );
    }

    /// Verifies: REQ-TEST-270. Technique: partition. Oracle: specification.
    ///
    /// A cut whose moment never comes fails its test saying how the wait
    /// ended -- QEMU ended, the machine halted, or its patience spent --
    /// and the machine's last lines, and presses no button.
    #[test]
    fn a_cut_whose_moment_never_comes_fails_saying_how_the_wait_ended() {
        let moment = Moment {
            step: KEPT,
            further: 9,
        };
        let workspace = atomos_testkit::shallow::directory("cut-ended").expect("a directory");
        let ended = ended_before_its_line(workspace.path(), &CONSOLE.concat());
        let said = failed_saying(|| {
            format!(
                "{:?}",
                ended.cut_at(&moment, START, Timeout::Answer.duration())
            )
        });
        assert!(
            said.contains(" before QEMU ended; the last 7 of its 7 lines:"),
            "{said}"
        );
        assert!(said.contains("keyring-watching"), "{said}");

        let workspace = atomos_testkit::shallow::directory("cut-halted").expect("a directory");
        let halted = running_having_said(workspace.path(), "a line\nreboot: System halted\n");
        let said = failed_saying(|| {
            format!(
                "{:?}",
                halted.cut_at(&moment, START, Timeout::Answer.duration())
            )
        });
        assert!(said.contains(" before it halted;"), "{said}");

        let workspace = atomos_testkit::shallow::directory("cut-patience").expect("a directory");
        let quiet = running_having_said(workspace.path(), "a line\n");
        let said = failed_saying(|| format!("{:?}", quiet.cut_at(&moment, START, Duration::ZERO)));
        assert!(said.contains(" within 0ns;"), "{said}");
        assert!(said.contains("the moment of its cut, Moment {"), "{said}");
    }

    /// Verifies: REQ-TEST-270. Technique: partition. Oracle: specification.
    ///
    /// What a machine says after a cut is read from its kernel's banner
    /// on: the last lines of the start that was cut, said after the
    /// moment and before the reset landed, are none of it; and before the
    /// kernel said its banner, nothing is.
    #[test]
    fn a_start_after_a_cut_is_read_from_its_kernel_s_first_line() {
        let workspace = atomos_testkit::shallow::directory("cut-started")
            .expect("a directory of the test's own");
        // The banner and the kernel's first audit record, which a machine's
        // console that shows the kernel's notices holds.
        let banner = "[    0.000000] Linux version 6.12.48+deb13-amd64\r\n\
                      [    0.512345] audit: type=2000 audit(1798123975.738:1): \
                      state=initialized audit_enabled=0 res=1\r\n";
        let machine = ended_before_its_line(workspace.path(), &CONSOLE[..3].concat());
        assert_eq!(machine.started_after(START).console(), "");
        drop(machine);

        // The daemon's summary of the start that was cut, before the
        // mark, and of the start after it.
        let (before, after) = ("TESTD summary 1 ok\n", "TESTD summary 2 ok\n");
        let workspace = atomos_testkit::shallow::directory("cut-restarted")
            .expect("a directory of the test's own");
        let said = format!(
            "{before}{}{banner}{after}{}",
            CONSOLE[..3].concat(),
            CONSOLE[3]
        );
        let machine = ended_before_its_line(workspace.path(), &said);
        let end = Mark {
            console: (before.len() + CONSOLE[0].len()).try_into().expect("small"),
            transcript: before.len(),
        };
        let started = machine.started_after(end);
        assert_eq!(started.console(), format!("{banner}{after}{}", CONSOLE[3]));
        assert_eq!(started.transcript().as_str(), after);
    }
}
