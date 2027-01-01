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
use std::os::unix::process::CommandExt as _;
use std::process::ExitCode;
use std::time::Instant;

use atomos_event_loop::{EventLoop, Generic, PostAction};
use atomos_syscall::process::{
    ChildStatus, PidfdFlags, pidfd_send_signal, waitid_pidfd, waitid_pidfd_stopped,
};
use atomos_syscall::signal::{Masking, SignalSet, SignalfdFlags};
use atomos_syscall_process::process::{Pid, Signal, WaitIdOptions};
use atomos_syscall_process::termios::{LocalModes, tcgetattr};
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::timeout::Timeout;

/// The argument that starts this binary as the program that asks, and how.
const ASKING: &str = "--asking";

/// What the program that asks asks for.
const QUESTION: &str = "the passphrase";

/// What its question looks like on the terminal.
const PROMPT: &str = "the passphrase: ";

fn main() -> ExitCode {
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
            "a_confirmation_is_typed_on_the_terminal",
            a_confirmation_is_typed_on_the_terminal,
        ),
        Trial::test(
            "a_signal_blocked_before_the_prompt_is_left_to_its_caller",
            a_signal_blocked_before_the_prompt_is_left_to_its_caller,
        ),
        Trial::test(
            "standard_input_named_where_it_is_the_terminal_is_refused",
            standard_input_named_where_it_is_the_terminal_is_refused,
        ),
        Trial::test(
            "a_prompt_beside_a_thread_that_does_not_block_the_terminal_s_signals_is_refused",
            a_prompt_beside_a_thread_that_does_not_block_the_terminal_s_signals_is_refused,
        ),
        Trial::test(
            "a_panic_while_a_secret_is_typed_gives_the_echo_back_before_the_abort",
            a_panic_while_a_secret_is_typed_gives_the_echo_back_before_the_abort,
        ),
    ];
    // On the main thread, one after another: a signal for the process
    // reaches the thread that does not block it, and the program that asks
    // asks on its main thread.
    atomos_test_harness::main(Threads::Main, |_| trials)
}

/// The program that asks, `how`: a passphrase typed -- with a thread of
/// its own made apart, as `atomos`'s display is, or its `SIGINT` caught by
/// a handler of its own first, or blocked by its caller -- or read from
/// standard input, or a confirmation. What it got goes to
/// standard output, and it ends with 0; a refusal with 2.
#[expect(
    clippy::print_stdout,
    reason = "the program that asks says what it got on standard output, which the test reads"
)]
fn asking(how: &str) -> ! {
    let said = match how {
        "typed" => typed(),
        "unapart" => unapart(),
        "panicking" => panicking(false),
        "unhooked" => panicking(true),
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
            .map(|confirmed| format!("confirmed {confirmed}"))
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

/// A passphrase asked with a thread of the process's beside the one that
/// asks that was started outside `apart`, and so blocks none of the
/// terminal's signals: a breaker of the hold's check.
fn unapart() -> Result<String, String> {
    let _beside = std::thread::spawn(|| {
        // Parked for as long as the process lives.
        loop {
            std::thread::park();
        }
    });
    let secret = atomos_tui::Secret::new(QUESTION, "--passphrase-file", None);
    atomos_tui::ready(&[&secret], false)
        .and_then(|()| secret.line())
        .map(|line| format!("typed {}", line.expose_secret()))
        .map_err(|error| atomos_error::said(&error))
}

/// A passphrase asked while a thread beside it -- made apart, as
/// `atomos`'s display is -- panics once `SIGUSR1` comes, the process ending
/// as the shipped build ends at a panic (`panic = "abort"`): a test is
/// built unwinding whatever its profile says, so the hook this program set
/// before the prompt's, which the prompt's hands the panic on to, aborts,
/// and no destructor runs -- which the program says to the crate
/// ([`atomos_tui::panics_end_the_process`]). `unhooked`, the breaker: the
/// thread sets that hook again before it panics, in the prompt's place,
/// which leaves the prompt's hook out.
fn panicking(unhooked: bool) -> Result<String, String> {
    let said = |error: atomos_syscall_process::Errno| atomos_error::said(&error);
    std::panic::set_hook(Box::new(|_| std::process::abort()));
    atomos_tui::panics_end_the_process();
    // Blocked in every thread, so that it waits for the one that reads it.
    let woken = SignalSet::empty().with(Signal::USR1).map_err(said)?;
    atomos_syscall::signal::pthread_sigmask(Masking::Block, woken).map_err(said)?;
    let beside = atomos_tui::apart(|| {
        std::thread::spawn(move || {
            let read = atomos_syscall::signal::signalfd(woken, SignalfdFlags::CLOEXEC)
                .and_then(atomos_syscall::signal::signalfd_read);
            if unhooked {
                std::panic::set_hook(Box::new(|_| std::process::abort()));
            }
            panic!("the thread beside the prompt panics at {read:?}");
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
    /// Its terminal side opened as no session's controlling terminal: a
    /// test that leads a session of its own would otherwise take it, and
    /// its child, in a group of its own, be stopped by `SIGTTOU` as it
    /// sets the terminal's modes.
    fn new() -> Self {
        use atomos_syscall::fs::{Mode, OFlags};

        let opened = atomos_syscall::pseudo_terminal::open().expect("a pseudo-terminal");
        let side = atomos_syscall::fs::open(
            opened.path().as_path(),
            OFlags::RDWR | OFlags::NOCTTY,
            Mode::empty(),
        )
        .expect("its terminal side");
        Self {
            controller: std::fs::File::from(opened.controller),
            side,
            said: String::new(),
        }
    }

    /// The program that asks, `how`, started on the terminal side, its
    /// standard input, output and error, as a person's shell starts a job:
    /// leading a process group of its own, whose parent -- this test -- is
    /// in another of the session, a group that is not orphaned, which the
    /// kernel stops on `SIGTSTP` where it throws the signal away for the
    /// orphaned group of a service's processes the test may run in. It is
    /// started as the test kit starts every program on a terminal of its
    /// own (`process_group(0)`), its signal mask emptied by the standard
    /// library, through coreutils' `env --default-signal`: every signal
    /// at its default across the `exec`, whatever this test was started
    /// with -- a parent may ignore `SIGINT`, as a build machine's runner
    /// does -- but where `ignoring`: then `--ignore-signal=INT` too,
    /// `SIGINT` ignored across the `exec`, as `nohup` and a shell's `&`
    /// start one. Its environment is this test's, which a coverage run
    /// names its profile in.
    #[expect(
        clippy::zombie_processes,
        reason = "waited for by its pidfd, `Program`'s, which reaps it however a trial ends"
    )]
    fn started(&self, how: &str, ignoring: bool) -> Program {
        let side = |what| {
            self.side
                .try_clone()
                .map(std::process::Stdio::from)
                .expect(what)
        };
        let mut command = atomos_testkit::run::command("/usr/bin/env");
        command.arg("--default-signal");
        if ignoring {
            command.arg("--ignore-signal=INT");
        }
        let child = command
            .arg(std::env::current_exe().expect("this test"))
            .args([ASKING, how])
            .stdin(side("its standard input"))
            .stdout(side("its standard output"))
            .stderr(side("its standard error"))
            .process_group(0)
            .spawn()
            .expect("started");
        // A child of this test, not waited for yet: its ID names it until
        // it is, and the pidfd names it after.
        let pid = Pid::from_child(child.id()).expect("a child's ID");
        atomos_syscall::process::pidfd_open(pid, PidfdFlags::empty())
            .map(|child| Program(Some(child)))
            .expect("a pidfd of it")
    }

    /// What the program says, read until `wanted` has been said `times`
    /// times in all -- within [`Timeout::Start`], the terminal waited for
    /// in an event loop of the test's own (decision 0149).
    fn until(&mut self, wanted: &str, times: usize) -> Result<(), Failed> {
        let deadline = Instant::now() + Timeout::Start.duration();
        let mut waiting = EventLoop::<bool>::new()
            .map_err(|error| format!("a loop to wait in: {}", atomos_error::said(&error)))?;
        let watched = self
            .controller
            .try_clone()
            .map_err(|error| format!("the terminal to watch: {}", atomos_error::said(&error)))?;
        waiting
            .handle()
            .insert_source(
                Generic::<_, std::convert::Infallible>::new(watched),
                |_, readable: &mut bool| {
                    *readable = true;
                    Ok(PostAction::Continue)
                },
            )
            .map_err(|error| format!("watching the terminal: {}", atomos_error::said(&error)))?;
        let mut buffer = [0u8; 4096];
        while self.said.matches(wanted).count() < times {
            if Instant::now() >= deadline {
                return Err(format!("{wanted:?} not said {times} times: {:?}", self.said).into());
            }
            let mut readable = false;
            waiting
                .dispatch_until(Some(deadline), &mut readable)
                .map_err(|error| {
                    format!("waiting for the terminal: {}", atomos_error::said(&error))
                })?;
            if !readable {
                continue;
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

/// The program that asks, started -- a pidfd of it: killed and reaped
/// where a trial ends before it does, so that none is left behind.
struct Program(Option<OwnedFd>);

impl Program {
    /// `signal` sent to it.
    fn signalled(&self, signal: Signal) -> Result<(), Failed> {
        let Some(child) = self.0.as_ref() else {
            return Err("the program that asks was reaped already".into());
        };
        pidfd_send_signal(child, signal).map_err(|error| atomos_error::said(&error).into())
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        if let Some(child) = self.0.take() {
            let _ = pidfd_send_signal(&child, Signal::KILL);
            let _ = waitid_pidfd(&child, WaitIdOptions::EXITED);
        }
    }
}

/// How `program` ended, waited for within [`Timeout::Start`]: past it, the
/// testkit's watched wait kills it, and its end by `SIGKILL`, which no
/// trial sends, says it did not end in time.
fn ended(mut program: Program) -> Result<ChildStatus, Failed> {
    let Some(child) = program.0.take() else {
        return Err("the program that asks was reaped already".into());
    };
    let status = atomos_testkit::run::watched(child.as_fd(), Timeout::Start, || {
        waitid_pidfd(&child, WaitIdOptions::EXITED)
    })
    .map_err(|error| atomos_error::said(&error))?;
    match status {
        Ok(Some(ChildStatus::Killed(Signal::KILL))) => Err(format!(
            "the program that asks did not end within {:?}",
            Timeout::Start.duration()
        )
        .into()),
        Ok(Some(status)) => Ok(status),
        other => Err(format!("waiting for the program that asks: {other:?}").into()),
    }
}

/// Verifies: REQ-VAULT-360, M3.296. Technique: state-transition. Oracle: observation.
/// The echo is off while a secret is typed, and on again after (decision 0028;
/// the crate's "A secret"): asked, typed, answered, read by the terminal's own
/// `ECHO` flag, and the line never shown on the terminal.
fn a_secret_is_typed_with_the_echo_off_and_the_echo_is_on_again_after() -> Result<(), Failed> {
    let mut terminal = Terminal::new();
    assert!(terminal.echoes(), "a new terminal echoes");
    let child = terminal.started("typed", false);
    terminal.until(PROMPT, 1)?;
    assert!(!terminal.echoes(), "the echo is off while it is typed");
    terminal.types("correct horse\n");
    let status = ended(child)?;
    terminal.until("typed correct horse", 1)?;
    assert_eq!(status, ChildStatus::Exited(0), "{}", terminal.said);
    assert!(terminal.echoes(), "the echo is on again");
    // Said once: by the program, never by the terminal's echo.
    assert_eq!(terminal.said.matches("correct horse").count(), 1);
    Ok(())
}

/// Verifies: REQ-VAULT-360, M3.296. Technique: partition. Oracle: observation.
/// A signal that ends the process at the prompt leaves the terminal as it found
/// it: each ending signal the prompt waits for, after a part of a line is
/// typed; read by the terminal's `ECHO` flag after the end, and the signal the
/// process ended by -- the one sent.
fn a_signal_that_ends_the_prompt_puts_the_terminal_back_first() -> Result<(), Failed> {
    for signal in [Signal::INT, Signal::TERM, Signal::HUP] {
        let mut terminal = Terminal::new();
        let child = terminal.started("typed", false);
        terminal.until(PROMPT, 1)?;
        terminal.types("correct ho");
        child.signalled(signal)?;
        let status = ended(child)?;
        assert_eq!(status, ChildStatus::Killed(signal), "{signal}");
        assert!(terminal.echoes(), "the echo is on again after {signal}");
    }
    Ok(())
}

/// Verifies: REQ-VAULT-360, M3.296. Technique: partition. Oracle: observation.
/// A prompt started with `SIGINT` ignored is not ended by it: the disposition
/// found on entry, `SIG_IGN`, as `env --ignore-signal=INT` leaves it across
/// `exec`; read by the question asked again, the line then typed answered, and
/// the program's own exit.
fn a_signal_the_program_was_started_ignoring_ends_nothing_and_asks_again() -> Result<(), Failed> {
    let mut terminal = Terminal::new();
    let child = terminal.started("typed", true);
    terminal.until(PROMPT, 1)?;
    terminal.types("lost");
    child.signalled(Signal::INT)?;
    terminal.until(PROMPT, 2)?;
    assert!(!terminal.echoes(), "asked again with the echo off");
    terminal.types("correct horse\n");
    let status = ended(child)?;
    terminal.until("typed correct horse", 1)?;
    assert_eq!(status, ChildStatus::Exited(0), "{}", terminal.said);
    assert!(terminal.echoes());
    Ok(())
}

/// Verifies: REQ-VAULT-360, M3.296. Technique: partition. Oracle: observation.
/// A signal the program catches reaches its handler, which the prompt's
/// signalfd took it from, and an interrupt ends the prompt rather than asking
/// again, as OpenSSH's `readpassphrase(3)` does: the disposition found, a
/// handler; read by the handler's own note of the signal, the refusal said, the
/// question asked once, and the terminal's `ECHO` flag back on.
fn a_signal_the_program_catches_reaches_its_handler_and_ends_the_prompt() -> Result<(), Failed> {
    let mut terminal = Terminal::new();
    let child = terminal.started("caught", false);
    terminal.until(PROMPT, 1)?;
    terminal.types("correct");
    child.signalled(Signal::INT)?;
    let status = ended(child)?;
    terminal.until(
        &format!(
            "refused: noted SIGINT, {QUESTION} was not given: SIGINT came while it was asked, \
             and the program's handler took it"
        ),
        1,
    )?;
    assert_eq!(status, ChildStatus::Exited(2), "{}", terminal.said);
    assert_eq!(
        terminal.said.matches(PROMPT).count(),
        1,
        "asked once: {}",
        terminal.said
    );
    assert!(terminal.echoes(), "the echo back on");
    Ok(())
}

/// Verifies: REQ-VAULT-360, M3.296. Technique: state-transition. Oracle: observation.
/// `Ctrl-Z` at the prompt stops the program with the terminal put back, and
/// once continued it asks again with the echo off: asked, stopped, continued,
/// asked, answered; read by the kernel's report of the stop (`waitid` with
/// `WSTOPPED`), the terminal's `ECHO` flag in each state, and the answer.
fn a_stop_puts_the_terminal_back_and_the_continued_prompt_asks_again() -> Result<(), Failed> {
    let mut terminal = Terminal::new();
    let child = terminal.started("typed", false);
    terminal.until(PROMPT, 1)?;
    terminal.types("lost");
    child.signalled(Signal::TSTP)?;
    stopped(&child)?;
    assert!(terminal.echoes(), "the echo is on while it is stopped");
    child.signalled(Signal::CONT)?;
    terminal.until(PROMPT, 2)?;
    assert!(!terminal.echoes(), "asked again with the echo off");
    terminal.types("correct horse\n");
    let status = ended(child)?;
    terminal.until("typed correct horse", 1)?;
    assert_eq!(status, ChildStatus::Exited(0), "{}", terminal.said);
    assert!(terminal.echoes());
    Ok(())
}

/// `program` stopped by `SIGTSTP` -- the kernel's report, waited for and
/// left to be waited for again -- within [`Timeout::Start`]; past it, the
/// testkit's watched wait kills it, which ends the wait.
fn stopped(program: &Program) -> Result<(), Failed> {
    let Some(child) = program.0.as_ref() else {
        return Err("the program that asks was reaped already".into());
    };
    let stop = atomos_testkit::run::watched(child.as_fd(), Timeout::Start, || {
        waitid_pidfd_stopped(child)
    })
    .map_err(|error| atomos_error::said(&error))?;
    match stop {
        Ok(Some(Signal::TSTP)) => Ok(()),
        other => Err(format!("waiting for the stop: {other:?}").into()),
    }
}

/// Verifies: CLI-026. Technique: partition. Oracle: specification.
/// `-` reads standard input to its end, and nothing else does: the one source
/// of the partition a run reads; the line written down the pipe, its end not
/// part of it.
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

/// Verifies: CLI-026. Technique: boundary. Oracle: specification.
/// `-` where standard input is the terminal is refused, as read whole it would
/// show what is typed: the partition's boundary, `-` on a terminal; the refusal
/// naming the flag, the program's exit 2, and nothing asked.
fn standard_input_named_where_it_is_the_terminal_is_refused() -> Result<(), Failed> {
    let mut terminal = Terminal::new();
    let child = terminal.started("piped", false);
    let status = ended(child)?;
    terminal.until("refused: --passphrase-file - names standard input", 1)?;
    assert_eq!(status, ChildStatus::Exited(2), "{}", terminal.said);
    assert!(!terminal.said.contains(PROMPT), "{}", terminal.said);
    Ok(())
}

/// Verifies: REQ-VAULT-360, M3.296. Technique: partition. Oracle: observation.
/// A signal the program's caller blocked before the prompt stays the caller's:
/// the prompt neither reads it nor raises it again, and so never asks again for
/// it. The mask found on entry, `SIGINT` blocked; read by the question asked
/// once, the line typed after the signal answered, and the program's own exit.
fn a_signal_blocked_before_the_prompt_is_left_to_its_caller() -> Result<(), Failed> {
    let mut terminal = Terminal::new();
    let child = terminal.started("blocked", false);
    terminal.until(PROMPT, 1)?;
    child.signalled(Signal::INT)?;
    terminal.types("correct horse\n");
    let status = ended(child)?;
    terminal.until("typed correct horse", 1)?;
    assert_eq!(status, ChildStatus::Exited(0), "{}", terminal.said);
    assert_eq!(
        terminal.said.matches(PROMPT).count(),
        1,
        "{}",
        terminal.said
    );
    Ok(())
}

/// Verifies: REQ-CLI-40. Technique: partition. Oracle: specification.
/// A confirmation is typed on the terminal (the crate's purpose, §6b): asked,
/// typed; what was typed, answered.
fn a_confirmation_is_typed_on_the_terminal() -> Result<(), Failed> {
    let mut terminal = Terminal::new();
    let child = terminal.started("asked", false);
    terminal.until("Type yes to go on: ", 1)?;
    terminal.types("yes\n");
    let status = ended(child)?;
    terminal.until("confirmed true", 1)?;
    assert_eq!(status, ChildStatus::Exited(0), "{}", terminal.said);
    Ok(())
}

/// Verifies: REQ-VAULT-360, REQ-SYSCALL-129. Technique: partition. Oracle: observation.
/// A breaker: a thread of the process started outside `apart`, which blocks
/// none of the terminal's signals and would take one and its default action
/// with the echo off -- the prompt refused before it asks, naming the thread's
/// signal, the echo never turned off, and the program's exit 2.
fn a_prompt_beside_a_thread_that_does_not_block_the_terminal_s_signals_is_refused()
-> Result<(), Failed> {
    let mut terminal = Terminal::new();
    let child = terminal.started("unapart", false);
    let status = ended(child)?;
    terminal.until("refused: the terminal's signals could not be held", 1)?;
    assert_eq!(status, ChildStatus::Exited(2), "{}", terminal.said);
    assert!(
        terminal.said.contains("does not block SIGINT"),
        "{}",
        terminal.said
    );
    assert!(!terminal.said.contains(PROMPT), "{}", terminal.said);
    assert!(terminal.echoes(), "the echo was never turned off");
    Ok(())
}

/// Verifies: REQ-VAULT-362, M3.296. Technique: state-transition. Oracle: observation.
/// A panic while a secret is typed -- in a thread beside the prompt, the
/// process aborting as the shipped build does, with no destructor run --
/// leaves the terminal echoing: the crate's one panic hook puts the settings
/// back before the abort. Read by the terminal's `ECHO` flag before and
/// after, and the process's end by `SIGABRT`; the breaker, the same with the
/// hook left out, leaves the echo off.
fn a_panic_while_a_secret_is_typed_gives_the_echo_back_before_the_abort() -> Result<(), Failed> {
    for (how, echoes) in [("panicking", true), ("unhooked", false)] {
        let mut terminal = Terminal::new();
        let child = terminal.started(how, false);
        terminal.until(PROMPT, 1)?;
        assert!(
            !terminal.echoes(),
            "{how}: the echo is off while it is typed"
        );
        child.signalled(Signal::USR1)?;
        let status = ended(child)?;
        assert!(
            matches!(
                status,
                ChildStatus::Killed(Signal::ABRT) | ChildStatus::Dumped(Signal::ABRT)
            ),
            "{how}: {status:?}: {}",
            terminal.said
        );
        assert_eq!(terminal.echoes(), echoes, "{how}: the echo after the abort");
    }
    Ok(())
}
