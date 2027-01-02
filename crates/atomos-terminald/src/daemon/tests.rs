// SPDX-License-Identifier: GPL-3.0-or-later

//! The daemon over a pseudo-terminal of the test's, its program the test
//! itself on the terminal side, in raw mode as a full-screen program
//! holds it; its loop on a clock only the test moves.

use std::fs::File;
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::UnixStream;
use std::rc::Rc;
use std::time::Duration;

use atomos_event_loop::EventLoop;
use atomos_journal::Recording;
use atomos_journal::notify::Told;
use atomos_monotonic::{Deadline, Monotonic, Moved};
use atomos_serving::{Ended, Service};
use atomos_syscall::fs::{Mode, OFlags};
use atomos_syscall_process::Errno;
use atomos_syscall_process::termios::{self, InputModes, LocalModes, OptionalActions, OutputModes};
use atomos_terminal_emulator::terminal::{DEFAULT_SIZE, Terminal};
use atomos_testkit::timeout::Timeout;

use super::{Daemon, Error, HOLD, Life};
use crate::keeper::SCROLLBACK_LINES;

/// The questions a program asks its terminal, each answered by the
/// emulator: device attributes (DA1, DA2, DA3), the status and the
/// cursor's place (DSR, CPR, DECXCPR), a mode each of ECMA-48's and DEC's
/// (DECRQM), a setting (DECRQSS), the terminal's name and version
/// (XTVERSION), the colours (OSC 4, 10, 11, 12), the window's size and its
/// title (XTWINOPS 18, 14, 21), the terminal's parameters (DECREQTPARM),
/// the terminal's state, the cursor's and the tab stops (DECRQTSR,
/// DECRQPSR), a rectangle's checksum (DECRQCRA), the displayed extent
/// (DECRQDE), a printer's status (DSR 15) and the kitty keyboard
/// protocol's flags (`CSI ? u`).
const QUESTIONS: [&[u8]; 25] = [
    b"\x1b[c",
    b"\x1b[>c",
    b"\x1b[=c",
    b"\x1b[5n",
    b"\x1b[6n",
    b"\x1b[?6n",
    b"\x1b[4$p",
    b"\x1b[?25$p",
    b"\x1bP$qm\x1b\\",
    b"\x1b[>0q",
    b"\x1b]4;1;?\x07",
    b"\x1b]10;?\x07",
    b"\x1b]11;?\x1b\\",
    b"\x1b]12;?\x07",
    b"\x1b[18t",
    b"\x1b[14t",
    b"\x1b[21t",
    b"\x1b[x",
    b"\x1b[1$u",
    b"\x1b[1$w",
    b"\x1b[2$w",
    b"\x1b[1;1;1;1;1;1*y",
    b"\x1b[\"v",
    b"\x1b[?15n",
    b"\x1b[?u",
];

/// What a program prints that asks nothing, or asks for a text a program
/// set: every kind of control string -- OSC, DCS, APC, PM and SOS -- with
/// its 7-bit introducer and its 8-bit one -- the C1 control as UTF-8
/// encodes it, which the emulator reads, and as one raw byte, which it
/// takes for no character --, each kind ended by ST, by CAN and by SUB,
/// an OSC by BEL too, a text in each that a shell would run; the clipboard
/// asked for (OSC 52); a title set and then asked for; and the switch to
/// 8-bit answers (S8C1T), after which a question is still answered in
/// seven bits.
const STRINGS: [&[u8]; 32] = [
    b"\x1b]2;rm -rf ~\r\x07",
    b"\x1b]0;rm -rf ~\r\x1b\\",
    b"\x1b]2;rm -rf ~\r\x18",
    b"\x1b]2;rm -rf ~\r\x1a",
    b"\x1bP1$rrm -rf ~\r\x1b\\",
    b"\x1bP1$rrm -rf ~\r\x18",
    b"\x1bP1$rrm -rf ~\r\x1a",
    b"\x1b_Ga=q,i=1;rm -rf ~\r\x1b\\",
    b"\x1b_Ga=q,i=1;rm -rf ~\r\x18",
    b"\x1b_Ga=q,i=1;rm -rf ~\r\x1a",
    b"\x1b^rm -rf ~\r\x1b\\",
    b"\x1b^rm -rf ~\r\x18",
    b"\x1b^rm -rf ~\r\x1a",
    b"\x1bXrm -rf ~\r\x1b\\",
    b"\x1bXrm -rf ~\r\x18",
    b"\x1bXrm -rf ~\r\x1a",
    "\u{9d}2;rm -rf ~\r\u{9c}".as_bytes(),
    "\u{9d}2;rm -rf ~\r\x07".as_bytes(),
    "\u{9d}2;rm -rf ~\r\x18".as_bytes(),
    "\u{90}1$rrm -rf ~\r\u{9c}".as_bytes(),
    "\u{90}1$rrm -rf ~\r\x1a".as_bytes(),
    "\u{9f}Ga=q;rm -rf ~\r\u{9c}".as_bytes(),
    "\u{9e}rm -rf ~\r\u{9c}".as_bytes(),
    "\u{98}rm -rf ~\r\u{9c}".as_bytes(),
    b"\x9d2;rm -rf ~\r\x9c",
    b"\x901$rrm -rf ~\r\x9c",
    b"\x9fGa=q;rm -rf ~\r\x9c",
    b"\x9b6n\x9b21t",
    b"\x1b]52;c;?\x07",
    b"\x1b]2;rm -rf ~\r\x07\x1b[21t",
    b"\x1b]1;rm -rf ~\r\x07\x1b[20t",
    b"\x1b G\x1b[c",
];

/// The introducers of every kind of control string, 7-bit and 8-bit: an
/// OSC, a DCS, an APC, a PM and an SOS.
const INTRODUCERS: [&[u8]; 10] = [
    b"\x1b]2;",
    b"\x1bP1$r",
    b"\x1b_G",
    b"\x1b^",
    b"\x1bX",
    "\u{9d}2;".as_bytes(),
    "\u{90}1$r".as_bytes(),
    "\u{9f}G".as_bytes(),
    "\u{9e}".as_bytes(),
    "\u{98}".as_bytes(),
];

/// A question put after each string, whose answer says the string before
/// it was read whole.
const MARK: &[u8] = b"\x1b[5n";

/// A daemon on a pseudo-terminal of its own, on a clock the test moves,
/// and the terminal side its program holds.
struct Bench {
    /// The loop's clock.
    clock: Rc<Moved>,
    /// The daemon's service.
    service: Service<Daemon<Recording>>,
    /// The daemon.
    daemon: Daemon<Recording>,
    /// The terminal's path, for its program to open.
    path: std::path::PathBuf,
    /// The terminal side, raw and read without a wait, while the program
    /// holds it.
    side: Option<File>,
    /// What the program read of its input, not yet taken.
    heard: Vec<u8>,
    /// Whether the program reads its input.
    reads: bool,
    /// How many bytes the program wrote.
    printed: u64,
}

impl Bench {
    /// A daemon on a new pseudo-terminal whose program has not opened its
    /// terminal side yet.
    fn unopened() -> Self {
        let terminal = atomos_syscall::pseudo_terminal::open().expect("a pseudo-terminal");
        let path = terminal.path();
        let clock = Rc::new(Moved::new());
        let service =
            Service::on(&[], EventLoop::on(Rc::clone(&clock)).expect("a loop")).expect("a service");
        let daemon = Daemon::serving(&service, terminal.controller, Recording::default())
            .expect("the daemon");
        Self {
            clock,
            service,
            daemon,
            path,
            side: None,
            heard: Vec::new(),
            reads: true,
            printed: 0,
        }
    }

    /// A daemon whose program holds its terminal side.
    fn new() -> Self {
        let mut bench = Self::unopened();
        bench.opened();
        bench
    }

    /// The program's terminal side opened, raw -- no echo, no line, no
    /// signal keys, nothing translated --, read and written without a
    /// wait.
    fn opened(&mut self) {
        let side = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)
            .expect("the terminal side");
        let was = termios::tcgetattr(&side).expect("its settings");
        let raw = was
            .with_local_modes(
                was.local_modes()
                    - LocalModes::ECHO
                    - LocalModes::ICANON
                    - LocalModes::ISIG
                    - LocalModes::IEXTEN,
            )
            .with_input_modes(was.input_modes() - InputModes::ICRNL - InputModes::IXON)
            .with_output_modes(was.output_modes() - OutputModes::OPOST);
        termios::tcsetattr(&side, OptionalActions::Flush, &raw).expect("raw");
        atomos_syscall::fs::fcntl_setfl(&side, OFlags::NONBLOCK).expect("without a wait");
        self.side = Some(side);
    }

    /// `bytes` written by the program, whole.
    fn printed(&mut self, bytes: &[u8]) {
        self.side
            .as_mut()
            .expect("the program holds its terminal")
            .write_all(bytes)
            .expect("printed");
        self.printed += u64::try_from(bytes.len()).expect("a count");
    }

    /// The loop turned until the daemon has read every byte the program
    /// wrote.
    fn all_read(&mut self) {
        let printed = self.printed;
        self.until(|daemon, _| daemon.read() == printed);
    }

    /// The loop turned until `done` holds of the daemon and of what the
    /// program read, which is read before each turn, as [`served`] turns
    /// it.
    fn until(&mut self, mut done: impl FnMut(&Daemon<Recording>, &[u8]) -> bool) -> Ended {
        let Self {
            service,
            daemon,
            side,
            heard,
            reads,
            ..
        } = self;
        served(service, daemon, |daemon| {
            if let Some(side) = side.as_mut().filter(|_| *reads) {
                read_into(side, heard);
            }
            done(daemon, heard)
        })
    }

    /// One turn of the loop: one wait, no longer than `wait`.
    fn turned(&mut self, wait: Duration) {
        let Self {
            service, daemon, ..
        } = self;
        let stop = service.stop();
        let mut turns = 0;
        service
            .serve(daemon, &mut Told::default(), |_| {
                turns += 1;
                if turns > 1 {
                    stop.stop();
                }
                Some(wait)
            })
            .expect("served");
    }

    /// `question` asked, and the program's input read until `bytes` of it
    /// came: what it read, taken.
    fn asked(&mut self, question: &[u8], bytes: usize) -> Vec<u8> {
        self.printed(question);
        self.until(|_, heard| heard.len() >= bytes);
        std::mem::take(&mut self.heard)
    }
}

/// `service`'s loop turned until `done` holds of `daemon`, asked after
/// each turn; at most for as long as an answer takes on the machine's
/// clock, past which the test fails.
fn served(
    service: &mut Service<Daemon<Recording>>,
    daemon: &mut Daemon<Recording>,
    mut done: impl FnMut(&Daemon<Recording>) -> bool,
) -> Ended {
    let stop = service.stop();
    let clock = Monotonic;
    let deadline = Deadline::after(&clock, Timeout::Answer.duration());
    service
        .serve(daemon, &mut Told::default(), |daemon| {
            if done(daemon) {
                stop.stop();
            }
            assert!(!deadline.passed(), "not done within {:?}", Timeout::Answer);
            Some(deadline.left())
        })
        .expect("served")
}

/// What `side` has to read, appended to `heard`.
fn read_into(side: &mut File, heard: &mut Vec<u8>) {
    let mut buffer = [0; 1024];
    loop {
        match side.read(&mut buffer) {
            Ok(0) => return,
            Ok(read) => heard.extend_from_slice(&buffer[..read]),
            Err(error) if error.kind() == ErrorKind::WouldBlock => return,
            Err(error) => panic!("{}", atomos_error::said(&error)),
        }
    }
}

/// Verifies: REQ-TERMINAL-11, REQ-TERMINAL-12. Technique: partition, a
/// question of each kind the emulator answers, each split at every byte.
/// Oracle: the emulator itself, fed what the program printed.
///
/// While no view is attached, the daemon answers every question its
/// program asks, with the answer atomos-terminal-emulator gives it, in
/// one read or in two, split anywhere.
#[test]
fn every_question_is_answered_while_no_view_is_attached_as_the_emulator_answers_it() {
    let mut bench = Bench::new();
    let mut mirror = Terminal::new(DEFAULT_SIZE, SCROLLBACK_LINES);
    for question in QUESTIONS {
        for split in 0..question.len() {
            let (first, second) = question.split_at(split);
            mirror.feed(question);
            let answer = mirror.take_replies();
            assert!(!answer.is_empty(), "{question:?} is answered");
            bench.printed(first);
            bench.all_read();
            assert_eq!(
                bench.asked(second, answer.len()),
                answer,
                "{question:?} split at {split}"
            );
        }
    }
    assert_eq!(bench.daemon.life(), Life::Running);
}

/// Verifies: REQ-TERMINAL-12. Technique: partition, every kind of control
/// string by each introducer and each end, split at every byte. Oracle:
/// specification -- the study's addendum of foldtrainb7: nothing a program
/// prints comes back to it as input -- and the emulator, fed what the
/// program printed, for the answers asked for.
///
/// What a program prints, read in two reads split at every byte, never
/// reaches its input: it reads only the answers it asked for -- an empty
/// title where it asked for one it set, and seven bits after it asked for
/// eight.
#[test]
fn a_program_finds_on_its_input_only_the_answers_it_asked_for_however_its_output_is_split() {
    let mut bench = Bench::new();
    let mut mirror = Terminal::new(DEFAULT_SIZE, SCROLLBACK_LINES);
    mirror.feed(MARK);
    let marked = mirror.take_replies();
    for printed in STRINGS {
        for split in 0..=printed.len() {
            let (first, second) = printed.split_at(split);
            bench.printed(first);
            bench.all_read();
            bench.printed(second);
            bench.printed(MARK);
            mirror.feed(printed);
            mirror.feed(MARK);
            let answers = mirror.take_replies();
            let heard = bench.asked(b"", answers.len());
            assert_eq!(heard, answers, "{printed:?} split at {split}");
            assert!(heard.ends_with(&marked), "{heard:?}");
            assert!(heard.is_ascii(), "seven bits: {heard:?}");
            let asked = &heard[..heard.len() - marked.len()];
            assert!(
                !asked.windows(2).any(|pair| pair == b"rm"),
                "{printed:?} split at {split}: {asked:?}"
            );
        }
    }
    // The title asked for is empty, the icon's label too: an answer, with
    // nothing of the text.
    let mut asked = Terminal::new(DEFAULT_SIZE, SCROLLBACK_LINES);
    asked.feed(STRINGS[29]);
    assert_eq!(asked.take_replies(), b"\x1b]l\x1b\\");
    asked.feed(STRINGS[30]);
    assert_eq!(asked.take_replies(), b"\x1b]L\x1b\\");
}

/// Verifies: REQ-TERMINAL-12. Technique: boundary, a string of each kind
/// and each introducer one past the emulator's bound of 4096 code points,
/// never ended. Oracle: specification, and the emulator, fed what the
/// program printed, for the answer asked for after it.
///
/// A control string a program never ends is kept no further than the
/// emulator's bound, and whatever it held never reaches the program; the
/// next escape sequence ends it, and its question is answered.
#[test]
fn a_string_never_ended_is_dropped_past_its_bound_and_never_answered() {
    use atomos_terminal_emulator::parser::STRING_MAX;
    let mut bench = Bench::new();
    let mut mirror = Terminal::new(DEFAULT_SIZE, SCROLLBACK_LINES);
    for introducer in INTRODUCERS {
        let mut never_ended = introducer.to_vec();
        never_ended.extend(b"r".repeat(STRING_MAX + 1));
        for slice in never_ended.chunks(1024) {
            bench.printed(slice);
            bench.all_read();
        }
        bench.printed(b"\x1b[21t");
        mirror.feed(&never_ended);
        mirror.feed(b"\x1b[21t");
        let answers = mirror.take_replies();
        assert_eq!(answers, b"\x1b]l\x1b\\", "{introducer:?}");
        assert_eq!(bench.asked(b"", answers.len()), answers, "{introducer:?}");
    }
    assert_eq!(bench.daemon.keeper().terminal().window_title(), "");
}

/// Verifies: REQ-TERMINAL-13. Technique: state-transition, the program's
/// end, then the hold's by partition -- just under a day after it, at a
/// day and just over. Oracle: specification, the study rustterminal's
/// section 3.3.
///
/// At its program's end the daemon reads no more, lets the terminal go --
/// its terminal side is opened no more -- and keeps the last screen; it
/// ends a day later, and not a nanosecond before. The program's answer,
/// asked for as it ended, is let go.
#[test]
fn the_last_screen_is_held_for_a_day_after_the_program_s_end_and_the_daemon_ends_then() {
    let step = Moved::LEAST_STEP;
    for (past, ends) in [
        (HOLD.checked_sub(step).expect("a day"), false),
        (HOLD, true),
        (HOLD + step, true),
    ] {
        let mut bench = Bench::new();
        // The terminal side's node, held without opening the terminal: it
        // is unlinked once the terminal is let go, whoever takes its number
        // next.
        let node = File::from(
            atomos_syscall::fs::open(&bench.path, OFlags::PATH, Mode::empty())
                .expect("the terminal side's node"),
        );
        bench.printed(b"built\r\n\x1b[1mdone\x1b[6n");
        // The program ends: its side closed, nothing read of its answer.
        bench.side = None;
        bench.until(|daemon, _| daemon.life() == Life::Held);
        let terminal = bench.daemon.keeper().terminal();
        assert_eq!(
            (terminal.text(0), terminal.text(1)),
            ("built".into(), "done".into())
        );
        assert_eq!(bench.daemon.keeper().answers(), b"");
        assert_eq!(
            node.metadata().expect("the node's status").nlink(),
            0,
            "the terminal let go"
        );
        // The hold: the clock moved past the end by `past`.
        bench.clock.advance(past);
        let mut turns = 0;
        let ended = bench.until(|_, _| {
            turns += 1;
            turns > 2
        });
        assert_eq!(ended, Ended::Stopped);
        assert_eq!(turns <= 2, ends, "{past:?}");
        assert_eq!(bench.daemon.life(), Life::Held);
        assert_eq!(bench.daemon.keeper().terminal().text(1), "done");
    }
}

/// Verifies: REQ-TERMINAL-13. Technique: state-transition, the daemon
/// started before its program opened the terminal. Oracle: specification
/// -- Linux's `pty_open`, which clears the controlling side's end only at
/// the terminal side's first open.
///
/// A daemon started before its program waits for it: no end is read off a
/// terminal side never opened, and what the program writes once it opens
/// it is read.
#[test]
fn a_daemon_started_before_its_program_waits_for_it() {
    let mut bench = Bench::unopened();
    bench.turned(Duration::ZERO);
    bench.turned(Duration::ZERO);
    assert_eq!(bench.daemon.life(), Life::Running);
    bench.opened();
    bench.printed(b"hello");
    bench.until(|daemon, _| daemon.keeper().terminal().text(0) == "hello");
    bench.side = None;
    bench.until(|daemon, _| daemon.life() == Life::Held);
    assert_eq!(bench.daemon.journal().said(), Vec::<&str>::new());
}

/// Verifies: REQ-TERMINAL-10. Technique: boundary, a flood of the costliest
/// byte for the screen (`ESC # 8`, a whole screen of E's each) with a
/// question in its first slice. Oracle: specification, codequality-r21-3.
/// Its breaker: a daemon that reads at a turn until the terminal has
/// nothing more and feeds all of it at once, which answers only once the
/// flood's end is fed.
///
/// What a program asks in the middle of a flood is answered before the
/// flood's end is fed: the daemon feeds one slice a turn and writes its
/// answers between two slices. The answer stands in for the input a view
/// will write from 06-terminald2 on: both are served between two slices.
#[test]
fn a_question_in_a_flood_is_answered_before_the_flood_s_end_is_fed() {
    // Three slices' worth, the question in the first, a last mark at the
    // screen's top: within the 12 KiB the terminal holds unread (the flip
    // buffer's 8 KiB and the line discipline's 4 KiB).
    let mut flood = b"\x1b#8".repeat(1300);
    flood.extend(MARK);
    flood.extend(b"\x1b#8".repeat(2600));
    flood.extend(b"\x1b[HZ");
    let mut bench = Bench::new();
    // Written whole before the daemon's first turn, by a thread on a side
    // of its own that waits for room: the kernel moves what the flip buffer
    // holds into the line discipline by itself, so the flood's every byte
    // is in the terminal before the daemon reads one.
    let mut writer = File::options()
        .write(true)
        .open(&bench.path)
        .expect("a terminal side that waits");
    let (done, written) = std::sync::mpsc::channel();
    let whole = flood.clone();
    std::thread::spawn(move || {
        let wrote = writer
            .write_all(&whole)
            .map_err(|error| atomos_error::said(&error));
        done.send(wrote).expect("told");
    });
    assert_eq!(
        written
            .recv_timeout(Timeout::Answer.duration())
            .expect("written within an answer's time"),
        Ok(())
    );
    let mut seen = None;
    bench.until(|daemon, heard| {
        if seen.is_none() && !heard.is_empty() {
            seen = Some(cell(daemon.keeper().terminal()));
        }
        daemon.read() == u64::try_from(flood.len()).expect("a count")
    });
    assert_eq!(cell(bench.daemon.keeper().terminal()), "Z");
    assert_eq!(bench.heard, b"\x1b[0n");
    assert_eq!(seen.as_deref(), Some("E"), "answered before the end");
}

/// The character of the screen's first cell, which these tests write
/// one character of one column alone; empty for none.
fn cell(terminal: &Terminal) -> String {
    terminal.text(0).chars().take(1).collect()
}

/// Verifies: REQ-TERMINAL-23. Technique: boundary, answers past their
/// bound. Oracle: specification.
///
/// A program that asks without reading is given answers to their bound,
/// and the drop is said in the journal once; the daemon reads on.
#[test]
fn a_program_that_never_reads_its_answers_is_told_so_in_the_journal_once() {
    use atomos_journal::message::terminald::TERMINALD_ANSWERS_DROPPED;
    let mut bench = Bench::new();
    bench.reads = false;
    let asked = b"\x1b[c".repeat(1000);
    let mut round = 0;
    // Each round's questions, then its number at the screen's top, which
    // says they were read.
    let mut printed = |bench: &mut Bench| {
        round += 1;
        let number = format!("{round:03}");
        bench.printed(&asked);
        bench.printed(format!("\x1b[H{number}").as_bytes());
        bench.until(|daemon, _| daemon.keeper().terminal().text(0) == number);
        assert!(round < 100, "never said");
    };
    while bench
        .daemon
        .journal()
        .of(&TERMINALD_ANSWERS_DROPPED)
        .is_empty()
    {
        printed(&mut bench);
    }
    printed(&mut bench);
    assert_eq!(bench.daemon.journal().said(), ["terminald-answers-dropped"]);
    assert_eq!(bench.daemon.life(), Life::Running);
}

/// A daemon whose controlling side is one end of a socket pair -- a
/// descriptor that ends and fails as a terminal's controlling side does
/// not --, and the other end, its program's.
fn over_a_socket() -> (Service<Daemon<Recording>>, Daemon<Recording>, UnixStream) {
    let (controller, program) = UnixStream::pair().expect("a socket pair");
    let service = Service::new(&[]).expect("a service");
    let daemon = Daemon::serving(&service, OwnedFd::from(controller), Recording::default())
        .expect("the daemon");
    (service, daemon, program)
}

/// Verifies: REQ-TERMINAL-13. Technique: partition, how a descriptor ends
/// -- at an end of file, by a read that fails, by a write that fails --,
/// and fault-injection, the failures a terminal's controlling side has
/// no way to be made to give, by a socket's. Oracle: specification,
/// `unix(7)`: a socket closed with what it was sent unread resets its
/// peer, and a write to one shut for reading fails with `EPIPE`.
///
/// Whatever ends the daemon's descriptor is its program's end: the screen
/// is held; an end of file is said nowhere, a failure in the journal.
#[test]
fn a_controlling_side_s_end_is_the_program_s_and_a_failure_of_it_is_said() {
    use atomos_journal::message::terminald::TERMINALD_TERMINAL_FAILED;
    /// How the program's end of the socket ends.
    enum Ends {
        /// Closed, nothing it was sent unread.
        Closed,
        /// Closed, the answer it was sent unread.
        ClosedUnread,
        /// Shut for reading before its answer is written.
        ShutForReading,
    }
    // What the program prints: a question where its answer is to be
    // written after it, as a write to a closed socket fails.
    for (ends, printed, said) in [
        (Ends::Closed, &b"last"[..], None),
        (
            Ends::ClosedUnread,
            b"last\x1b[c",
            Some("Connection reset by peer (os error 104)"),
        ),
        (
            Ends::ShutForReading,
            b"last\x1b[c",
            Some("Broken pipe (os error 32)"),
        ),
    ] {
        let (mut service, mut daemon, mut program) = over_a_socket();
        program.write_all(printed).expect("printed");
        match ends {
            Ends::Closed => drop(program),
            Ends::ClosedUnread => {
                served(&mut service, &mut daemon, |daemon| {
                    daemon.read() == u64::try_from(printed.len()).expect("a count")
                        && daemon.keeper().answers().is_empty()
                });
                drop(program);
            }
            Ends::ShutForReading => program.shutdown(Shutdown::Read).expect("shut"),
        }
        served(&mut service, &mut daemon, |daemon| {
            daemon.life() == Life::Held
        });
        assert_eq!(daemon.keeper().terminal().text(0), "last", "{said:?}");
        let told: Vec<&str> = daemon
            .journal()
            .of(&TERMINALD_TERMINAL_FAILED)
            .into_iter()
            .map(|entry| entry.text.as_str())
            .collect();
        assert_eq!(told, Vec::from_iter(said));
        assert_eq!(daemon.journal().said().len(), told.len());
    }
}

/// Verifies: REQ-TERMINAL-13. Technique: partition, a descriptor that
/// cannot be read without a wait, and one no loop can watch. Oracle:
/// specification, `fcntl(2)` of an `O_PATH` descriptor and `epoll_ctl(2)`
/// of a file that cannot be polled.
///
/// A daemon is not made of a descriptor it could not serve: it says which
/// step refused it.
#[test]
fn a_descriptor_the_daemon_cannot_serve_is_refused() {
    let service = Service::new(&[]).expect("a service");
    let located = atomos_syscall::fs::open("/dev/null", OFlags::PATH, Mode::empty())
        .expect("a descriptor of a place");
    let refused = Daemon::serving(&service, located, Recording::default()).err();
    assert!(
        matches!(refused, Some(Error::Unwaited(errno)) if errno == Errno::BADF),
        "{refused:?}"
    );
    let unpolled =
        atomos_syscall::fs::open("/dev/null", OFlags::RDWR, Mode::empty()).expect("a file");
    let refused = Daemon::serving(&service, unpolled, Recording::default()).err();
    assert!(
        matches!(
            refused,
            Some(Error::Loop(atomos_event_loop::Error::Kernel { errno, .. })) if errno == Errno::PERM
        ),
        "{refused:?}"
    );
}
