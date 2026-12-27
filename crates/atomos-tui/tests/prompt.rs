// SPDX-License-Identifier: Apache-2.0

//! A secret typed on a terminal, as a person types it: this test binary
//! started again as the program that asks, on a pseudo-terminal of the
//! test's own, which the test types on and signals as a person's shell
//! would.
//!
//! A `harness = false` target, so that the program that asks asks in its
//! main thread, as `atomos` does: a libtest harness runs a test in a thread
//! of its own, and a signal for the process would go to its main thread,
//! which never blocks it.

use std::io::Write as _;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::process::{Child, Stdio};
use std::time::Instant;

use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::signal::{Masking, SignalSet};
use atomos_syscall_process::process::{Pid, Signal, WaitId, WaitIdOptions, kill_process, waitid};
use atomos_syscall_process::termios::{LocalModes, tcgetattr};
use atomos_testkit::timeout::Timeout;
use libtest_mimic::{Arguments, Failed, Trial};

/// The argument that starts this binary as the program that asks, and how.
const ASKING: &str = "--asking";

/// What the program that asks asks for.
const QUESTION: &str = "the passphrase";

/// What its question looks like on the terminal.
const PROMPT: &str = "the passphrase: ";

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some(ASKING) {
        asking(arguments.get(2).map_or("", String::as_str));
    }
    let trials = vec![
        Trial::test(
            "a_secret_is_typed_with_the_echo_off_and_the_echo_is_on_again_after",
            a_secret_is_typed_with_the_echo_off_and_the_echo_is_on_again_after,
        ),
        Trial::test(
            "a_signal_that_ends_the_prompt_puts_the_terminal_back_first",
            a_signal_that_ends_the_prompt_puts_the_terminal_back_first,
        ),
        Trial::test(
            "a_signal_the_program_was_started_ignoring_ends_nothing_and_asks_again",
            a_signal_the_program_was_started_ignoring_ends_nothing_and_asks_again,
        ),
        Trial::test(
            "a_signal_the_program_catches_reaches_its_handler_and_ends_the_prompt",
            a_signal_the_program_catches_reaches_its_handler_and_ends_the_prompt,
        ),
        Trial::test(
            "a_stop_puts_the_terminal_back_and_the_continued_prompt_asks_again",
            a_stop_puts_the_terminal_back_and_the_continued_prompt_asks_again,
        ),
        Trial::test(
            "a_secret_named_as_standard_input_is_read_from_it_to_its_end",
            a_secret_named_as_standard_input_is_read_from_it_to_its_end,
        ),
        Trial::test(
            "a_confirmation_and_an_answer_are_typed_on_the_terminal",
            a_confirmation_and_an_answer_are_typed_on_the_terminal,
        ),
        Trial::test(
            "a_signal_blocked_before_the_prompt_is_left_to_its_caller",
            a_signal_blocked_before_the_prompt_is_left_to_its_caller,
        ),
        Trial::test(
            "standard_input_named_where_it_is_the_terminal_is_refused",
            standard_input_named_where_it_is_the_terminal_is_refused,
        ),
    ];
    libtest_mimic::run(&Arguments::from_args(), trials).exit();
}

/// The program that asks, `how`: a passphrase typed -- with a thread of
/// its own made apart, as `atomos`'s display is, or its `SIGINT` caught by
/// a handler of its own first, or blocked by its caller -- or read from
/// standard input, or a confirmation and an answer. What it got goes to
/// standard output, and it ends with 0; a refusal with 2.
#[expect(
    clippy::print_stdout,
    reason = "the program that asks says what it got on standard output, which the test reads"
)]
fn asking(how: &str) -> ! {
    let said = match how {
        "typed" => typed(),
        "blocked" => SignalSet::empty()
            .with(Signal::INT)
            .and_then(|set| atomos_syscall::signal::pthread_sigmask(Masking::Block, set))
            .map_err(|error| atomos_error::said(&error))
            .and_then(|_| typed()),
        "caught" => atomos_syscall_process::process::note_signals(&[Signal::INT])
            .map_err(|error| atomos_error::said(&error))
            .and_then(|()| {
                let typed = typed();
                let noted = atomos_syscall_process::process::noted_signal()
                    .map_or_else(|| "none".to_owned(), |signal| signal.to_string());
                typed
                    .map(|typed| format!("noted {noted}, {typed}"))
                    .map_err(|why| format!("noted {noted}, {why}"))
            }),
        "piped" => {
            let secret = atomos_tui::Secret::new(QUESTION, "--passphrase-file", Some("-".as_ref()));
            atomos_tui::ready(&[&secret], true)
                .and_then(|()| secret.line())
                .map(|line| format!("typed {}", line.expose_secret()))
                .map_err(|error| atomos_error::said(&error))
        }
        "asked" => atomos_tui::confirm("Go on?", "yes")
            .and_then(|confirmed| {
                atomos_tui::answer("the consent", "Take it?", &["true", "false"])
                    .map(|answered| format!("confirmed {confirmed}, answered {answered}"))
            })
            .map_err(|error| atomos_error::said(&error)),
        _ => Err(format!("no way of asking called {how:?}")),
    };
    match said {
        Ok(said) => {
            println!("{said}");
            std::process::exit(0)
        }
        Err(why) => {
            println!("refused: {why}");
            std::process::exit(2)
        }
    }
}

/// A passphrase typed, with a thread of the process's beside the one that
/// asks, made apart as `atomos`'s display is: one that does not block the
/// terminal's signals would take them in its place.
fn typed() -> Result<String, String> {
    let beside = atomos_tui::apart(|| {
        std::thread::spawn(|| {
            // Parked for as long as the process lives.
            loop {
                std::thread::park();
            }
        })
    })
    .map_err(|error| atomos_error::said(&error))?;
    let secret = atomos_tui::Secret::new(QUESTION, "--passphrase-file", None);
    let typed = atomos_tui::ready(&[&secret], false)
        .and_then(|()| secret.line())
        .map(|line| format!("typed {}", line.expose_secret()))
        .map_err(|error| atomos_error::said(&error));
    drop(beside);
    typed
}

/// A pseudo-terminal of the test's own: its controlling side, which the
/// test reads and types on, and its terminal side, which the program that
/// asks has as its standard input, output and error.
struct Terminal {
    controller: std::fs::File,
    side: OwnedFd,
    /// Everything the program said on it so far.
    said: String,
}

impl Terminal {
    fn new() -> Self {
        let opened = atomos_syscall::pseudo_terminal::open().expect("a pseudo-terminal");
        let side = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(opened.path())
            .expect("its terminal side");
        Self {
            controller: std::fs::File::from(opened.controller),
            side: OwnedFd::from(side),
            said: String::new(),
        }
    }

    /// The program that asks, `how`, started on the terminal side -- under
    /// `/bin/sh` with `SIGINT` ignored where `ignoring`, as `nohup` and a
    /// shell's `&` start one.
    fn started(&self, how: &str, ignoring: bool) -> Program {
        let program = std::env::current_exe().expect("this test");
        let mut command = if ignoring {
            let mut shell = atomos_testkit::run::command("/bin/sh");
            shell
                .args(["-c", "trap '' INT; exec \"$0\" \"$@\""])
                .arg(program);
            shell
        } else {
            atomos_testkit::run::command(program)
        };
        let side = || Stdio::from(self.side.try_clone().expect("the terminal side again"));
        // A process group of its own, whose parent -- this test -- is in
        // another of the session: a group that is not orphaned, which the
        // kernel stops on SIGTSTP as a shell's job is stopped, where it
        // throws the signal away for the orphaned group of a service's
        // processes the test may run in.
        command
            .args([ASKING, how])
            .stdin(side())
            .stdout(side())
            .stderr(side())
            .process_group(0)
            .spawn()
            .map(|child| Program(Some(child)))
            .expect("started")
    }

    /// What the program says, read until `wanted` has been said `times`
    /// times in all -- within [`Timeout::Start`].
    fn until(&mut self, wanted: &str, times: usize) -> Result<(), Failed> {
        let deadline = Instant::now() + Timeout::Start.duration();
        let mut buffer = [0u8; 4096];
        while self.said.matches(wanted).count() < times {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(format!("{wanted:?} not said {times} times: {:?}", self.said).into());
            }
            let timeout = atomos_syscall::time::Timespec::from(left);
            let mut readable = [PollFd::new(&self.controller, PollFlags::IN)];
            match atomos_syscall::event::poll(&mut readable, Some(&timeout)) {
                Ok(0) => continue,
                Ok(_) => {}
                Err(error) => {
                    return Err(format!(
                        "waiting for the terminal: {}",
                        atomos_error::said(&error)
                    )
                    .into());
                }
            }
            let read = atomos_syscall::io::read(&self.controller, &mut buffer)
                .map_err(|error| format!("reading the terminal: {}", atomos_error::said(&error)))?;
            self.said
                .push_str(&String::from_utf8_lossy(&buffer[..read]));
        }
        Ok(())
    }

    /// `text` typed.
    fn types(&mut self, text: &str) {
        self.controller
            .write_all(text.as_bytes())
            .expect("typed on the terminal");
    }

    /// Whether the terminal shows what is typed.
    fn echoes(&self) -> bool {
        tcgetattr(self.side.as_fd())
            .expect("the terminal's settings")
            .local_modes()
            .contains(LocalModes::ECHO)
    }
}

/// The program that asks, started: killed and reaped where a trial ends
/// before it does, so that none is left behind.
struct Program(Option<Child>);

impl Program {
    /// Its process ID.
    fn pid(&self) -> Pid {
        self.0
            .as_ref()
            .and_then(|child| Pid::from_child(child.id()))
            .expect("a child's ID")
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// How `program` ended, waited for within [`Timeout::Start`].
fn ended(mut program: Program) -> Result<std::process::ExitStatus, Failed> {
    let Some(mut child) = program.0.take() else {
        return Err("the program that asks was reaped already".into());
    };
    let within = atomos_testkit::run::ended(&child, Timeout::Start)
        .map_err(|error| atomos_error::said(&error));
    if within != Ok(true) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("the program that asks did not end in time: {within:?}").into());
    }
    Ok(child.wait().map_err(|error| atomos_error::said(&error))?)
}

/// Verifies: the echo is off while a secret is typed, and on again after
/// (decision 0028; the crate's "A secret"). Technique: state transition --
/// asked, typed, answered. Oracle: the terminal's own `ECHO` flag, and the
/// line never shown on the terminal.
fn a_secret_is_typed_with_the_echo_off_and_the_echo_is_on_again_after() -> Result<(), Failed> {
    let mut terminal = Terminal::new();
    assert!(terminal.echoes(), "a new terminal echoes");
    let child = terminal.started("typed", false);
    terminal.until(PROMPT, 1)?;
    assert!(!terminal.echoes(), "the echo is off while it is typed");
    terminal.types("correct horse\n");
    let status = ended(child)?;
    terminal.until("typed correct horse", 1)?;
    assert_eq!(status.code(), Some(0), "{}", terminal.said);
    assert!(terminal.echoes(), "the echo is on again");
    // Said once: by the program, never by the terminal's echo.
    assert_eq!(terminal.said.matches("correct horse").count(), 1);
    Ok(())
}

/// Verifies: R50-15 -- a signal that ends the process at the prompt leaves
/// the terminal as it found it. Technique: partition over the ending
/// signals the prompt waits for, each after a part of a line is typed.
/// Oracle: the terminal's `ECHO` flag after the end, and the signal the
/// process ended by -- the one sent.
fn a_signal_that_ends_the_prompt_puts_the_terminal_back_first() -> Result<(), Failed> {
    for signal in [Signal::INT, Signal::TERM, Signal::HUP] {
        let mut terminal = Terminal::new();
        let child = terminal.started("typed", false);
        terminal.until(PROMPT, 1)?;
        terminal.types("correct ho");
        kill_process(child.pid(), signal).map_err(|error| atomos_error::said(&error))?;
        let status = ended(child)?;
        assert_eq!(status.signal(), Some(signal.as_raw()), "{signal}");
        assert!(terminal.echoes(), "the echo is on again after {signal}");
    }
    Ok(())
}

/// Verifies: R50-15 -- a prompt started with `SIGINT` ignored is not ended
/// by it. Technique: the disposition found on entry, `SIG_IGN`, as
/// `trap '' INT` leaves it across `exec`. Oracle: the question asked again,
/// the line then typed answered, and the program's own exit.
fn a_signal_the_program_was_started_ignoring_ends_nothing_and_asks_again() -> Result<(), Failed> {
    let mut terminal = Terminal::new();
    let child = terminal.started("typed", true);
    terminal.until(PROMPT, 1)?;
    terminal.types("lost");
    kill_process(child.pid(), Signal::INT).map_err(|error| atomos_error::said(&error))?;
    terminal.until(PROMPT, 2)?;
    assert!(!terminal.echoes(), "asked again with the echo off");
    terminal.types("correct horse\n");
    let status = ended(child)?;
    terminal.until("typed correct horse", 1)?;
    assert_eq!(status.code(), Some(0), "{}", terminal.said);
    assert!(terminal.echoes());
    Ok(())
}

/// Verifies: R50 -- a signal the program catches reaches its handler,
/// which the prompt's signalfd took it from, and an interrupt ends the
/// prompt rather than asking again, as OpenSSH's `readpassphrase(3)` does.
/// Technique: the disposition found, a handler. Oracle: the handler's own
/// note of the signal, the refusal said, the question asked once, and the
/// terminal's `ECHO` flag back on.
fn a_signal_the_program_catches_reaches_its_handler_and_ends_the_prompt() -> Result<(), Failed> {
    let mut terminal = Terminal::new();
    let child = terminal.started("caught", false);
    terminal.until(PROMPT, 1)?;
    terminal.types("correct");
    kill_process(child.pid(), Signal::INT).map_err(|error| atomos_error::said(&error))?;
    let status = ended(child)?;
    terminal.until(
        &format!(
            "refused: noted SIGINT, {QUESTION} was not given: SIGINT came while it was asked, \
             and the program's handler took it"
        ),
        1,
    )?;
    assert_eq!(status.code(), Some(2), "{}", terminal.said);
    assert_eq!(
        terminal.said.matches(PROMPT).count(),
        1,
        "asked once: {}",
        terminal.said
    );
    assert!(terminal.echoes(), "the echo back on");
    Ok(())
}

/// Verifies: R50-15 -- `Ctrl-Z` at the prompt stops the program with the
/// terminal put back, and once continued it asks again with the echo off.
/// Technique: state transition -- asked, stopped, continued, asked,
/// answered. Oracle: the kernel's report of the stop (`waitid` with
/// `WSTOPPED`), the terminal's `ECHO` flag in each state, and the answer.
fn a_stop_puts_the_terminal_back_and_the_continued_prompt_asks_again() -> Result<(), Failed> {
    let mut terminal = Terminal::new();
    let child = terminal.started("typed", false);
    let pid = child.pid();
    terminal.until(PROMPT, 1)?;
    terminal.types("lost");
    kill_process(pid, Signal::TSTP).map_err(|error| atomos_error::said(&error))?;
    stopped(pid)?;
    assert!(terminal.echoes(), "the echo is on while it is stopped");
    kill_process(pid, Signal::CONT).map_err(|error| atomos_error::said(&error))?;
    terminal.until(PROMPT, 2)?;
    assert!(!terminal.echoes(), "asked again with the echo off");
    terminal.types("correct horse\n");
    let status = ended(child)?;
    terminal.until("typed correct horse", 1)?;
    assert_eq!(status.code(), Some(0), "{}", terminal.said);
    assert!(terminal.echoes());
    Ok(())
}

/// The child `pid` stopped -- an event, `waitid(2)` waited for on a thread
/// of its own -- within [`Timeout::Start`]; past it, the child killed, which
/// ends the wait.
fn stopped(pid: Pid) -> Result<(), Failed> {
    let (sent, heard) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = sent.send(waitid(
            WaitId::Pid(pid),
            WaitIdOptions::STOPPED | WaitIdOptions::NOWAIT,
        ));
    });
    match heard.recv_timeout(Timeout::Start.duration()) {
        Ok(Ok(Some(stopped))) if stopped == pid => Ok(()),
        Ok(other) => Err(format!("waiting for the stop: {other:?}").into()),
        Err(_) => {
            let _ = kill_process(pid, Signal::KILL);
            Err(format!("not stopped within {:?}", Timeout::Start.duration()).into())
        }
    }
}

/// Verifies: CLI-026 -- `-` reads standard input to its end, and nothing
/// else does. Technique: the one source of the partition a run reads.
/// Oracle: the line written down the pipe, its end not part of it.
fn a_secret_named_as_standard_input_is_read_from_it_to_its_end() -> Result<(), Failed> {
    let produced = atomos_testkit::run::Run::new(std::env::current_exe().expect("this test"))
        .args([ASKING, "piped"])
        .stdin("correct horse\n")
        .timeout(Timeout::Start)
        .output()
        .map_err(|error| atomos_error::said(&error))?;
    assert_eq!(
        String::from_utf8_lossy(&produced.stdout),
        "typed correct horse\n"
    );
    assert_eq!(produced.status.code(), Some(0));
    Ok(())
}

/// Verifies: CLI-026 -- `-` where standard input is the terminal is
/// refused, as read whole it would show what is typed. Technique: the
/// partition's boundary, `-` on a terminal. Oracle: the refusal naming the
/// flag, the program's exit 2, and nothing asked.
fn standard_input_named_where_it_is_the_terminal_is_refused() -> Result<(), Failed> {
    let mut terminal = Terminal::new();
    let child = terminal.started("piped", false);
    let status = ended(child)?;
    terminal.until("refused: --passphrase-file - names standard input", 1)?;
    assert_eq!(status.code(), Some(2), "{}", terminal.said);
    assert!(!terminal.said.contains(PROMPT), "{}", terminal.said);
    Ok(())
}

/// Verifies: R50-15 -- a signal the program's caller blocked before the
/// prompt stays the caller's: the prompt neither reads it nor raises it
/// again, and so never asks again for it. Technique: the mask found on
/// entry, `SIGINT` blocked. Oracle: the question asked once, the line typed
/// after the signal answered, and the program's own exit.
fn a_signal_blocked_before_the_prompt_is_left_to_its_caller() -> Result<(), Failed> {
    let mut terminal = Terminal::new();
    let child = terminal.started("blocked", false);
    terminal.until(PROMPT, 1)?;
    kill_process(child.pid(), Signal::INT).map_err(|error| atomos_error::said(&error))?;
    terminal.types("correct horse\n");
    let status = ended(child)?;
    terminal.until("typed correct horse", 1)?;
    assert_eq!(status.code(), Some(0), "{}", terminal.said);
    assert_eq!(
        terminal.said.matches(PROMPT).count(),
        1,
        "{}",
        terminal.said
    );
    Ok(())
}

/// Verifies: a confirmation and an answer are typed on the terminal (the
/// crate's purpose, §6b). Technique: one of each, typed. Oracle: what was
/// typed, answered.
fn a_confirmation_and_an_answer_are_typed_on_the_terminal() -> Result<(), Failed> {
    let mut terminal = Terminal::new();
    let child = terminal.started("asked", false);
    terminal.until("Type yes to go on: ", 1)?;
    terminal.types("yes\n");
    terminal.until("Answer true or false: ", 1)?;
    terminal.types("false\n");
    let status = ended(child)?;
    terminal.until("confirmed true, answered false", 1)?;
    assert_eq!(status.code(), Some(0), "{}", terminal.said);
    Ok(())
}
