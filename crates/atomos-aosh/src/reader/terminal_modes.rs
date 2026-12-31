// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/reader/reader.rs`; split from the reader by
//! concern, its messages English only, its raw calls safe and its tests added.
//!
//! The terminal's modes: the shell's own while it reads, the modes it hands to
//! the programs it runs, and the terminal's process group.

use std::{
    os::fd::RawFd,
    sync::{PoisonError, atomic::Ordering},
};

use atomos_aosh_common::{ScopeGuard, exit_without_destructors};
use atomos_aosh_sys::reader::{
    set_terminal_attributes, set_terminal_foreground, terminal_attributes,
};
use libc::{_POSIX_VDISABLE, STDIN_FILENO, VMIN, VQUIT, VSUSP, VTIME};
use nix::{
    errno::Errno,
    unistd::{tcgetpgrp, tcsetpgrp},
};
use nix::{
    sys::{
        signal::{Signal, killpg},
        termios::{self, SetArg, Termios, tcgetattr, tcsetattr},
    },
    unistd::{Pid as NullablePid, getpgrp, getpid, setpgid},
};

use super::errno_of;
use super::{
    EXIT_STATE, ExitState, FLOW_CONTROL_FLAGS, TTY_MODES_FOR_EXTERNAL_CMDS,
    reader_received_exit_signal, readline::check_for_orphaned_process, zeroed_termios,
};
use crate::{
    common::shell_modes,
    flog::flog,
    prelude::*,
    proc::is_interactive_session,
    signal::{signal_reset_handlers, signal_set_handlers, signal_set_handlers_once},
    termsize::signal_safe_termsize_invalidate_tty,
    threads::assert_is_main_thread,
    wutil::{perror_io, perror_nix},
};

/// Turns output post-processing and newline translation back on in `modes`.
///
/// Turning off `OPOST` or `ONLCR` breaks output (the staircase effect), so the
/// shell never allows it, in its own modes or in those it hands on. See
/// fish-shell issue 7133.
pub(super) fn term_fix_oflag(modes: &mut Termios) {
    modes.output_flags |= {
        use termios::OutputFlags;
        // Turn on "implementation-defined post processing": this often changes how line breaks
        // work.
        OutputFlags::OPOST
        // "Translate newline to carriage return-newline": without it, output looks like a
        // staircase.
        | OutputFlags::ONLCR
    };
}

/// Restores the terminal settings the shell's own modes need, so that a
/// program cannot leave the line editor broken.
pub(super) fn term_fix_shell_modes(modes: &mut Termios) {
    modes.input_flags &= {
        use termios::InputFlags;
        // Disable mapping CR (\cM) to NL (\cJ).
        !InputFlags::ICRNL
        // Disable mapping NL (\cJ) to CR (\cM).
        & !InputFlags::INLCR
    };
    modes.local_flags &= {
        use termios::LocalFlags;
        let echo = LocalFlags::ECHO;
        let flusho = LocalFlags::FLUSHO;
        let icanon = LocalFlags::ICANON;
        let iexten = LocalFlags::IEXTEN;
        !echo
        & !icanon
        & !iexten // Turn off handling of the discard and lnext characters.
        & !flusho
    };
    term_fix_oflag(modes);

    let c_cc = &mut modes.control_chars;
    c_cc[VMIN] = 1;
    c_cc[VTIME] = 0;

    // Prefer to use _POSIX_VDISABLE to disable control functions.
    // This permits separately binding nul (typically control-space).
    // POSIX calls out -1 as a special value which should be ignored.
    let disabling_char = _POSIX_VDISABLE;

    // We ignore these anyway, so there is no need to sacrifice a character.
    c_cc[VSUSP] = disabling_char;
    c_cc[VQUIT] = disabling_char;
}

/// Mends the egregious breakage in the modes the shell hands to the programs it
/// runs: echo, canonical input and newline translation on, output flushing off.
pub(super) fn term_fix_external_modes(modes: &mut Termios) {
    term_fix_oflag(modes);
    // These cause other ridiculous behaviors like input not being shown.
    modes.local_flags = {
        use termios::LocalFlags;
        let echo = LocalFlags::ECHO;
        let flusho = LocalFlags::FLUSHO;
        let icanon = LocalFlags::ICANON;
        let iexten = LocalFlags::IEXTEN;
        (modes.local_flags | echo | icanon | iexten) & !flusho
    };
    modes.input_flags = {
        use termios::InputFlags;
        let icrnl = InputFlags::ICRNL;
        let inlcr = InputFlags::INLCR;
        (modes.input_flags | icrnl) & !inlcr
    };
}

/// Gives up control of the terminal: sets the modes for the programs the shell
/// runs. Unless `quiet`, a failure is reported as a warning.
pub(super) fn term_donate(quiet: bool /* = false */) {
    loop {
        match tcsetattr(
            std::io::stdin(),
            SetArg::TCSANOW,
            &TTY_MODES_FOR_EXTERNAL_CMDS
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        ) {
            Ok(()) => (),
            Err(nix::Error::EINTR) => continue,
            Err(error) => {
                if !quiet {
                    flog!(warning, L!("Could not set terminal mode for new job"));
                    perror_nix("tcsetattr", error);
                }
                break;
            }
        }
        break;
    }
}

/// Copies the terminal's (potentially changed) modes and uses them from now on
/// for the programs the shell runs, carrying their flow control into the
/// shell's own modes.
pub fn term_copy_modes() {
    let mut external_modes = tcgetattr(std::io::stdin()).unwrap_or_else(|_| zeroed_termios());
    // We still want to fix most egregious breakage.
    // E.g. OPOST is *not* something that should be set globally,
    // and 99% triggered by a crashed program.
    term_fix_external_modes(&mut external_modes);
    let external_flow_control = external_modes.input_flags & FLOW_CONTROL_FLAGS;
    *TTY_MODES_FOR_EXTERNAL_CMDS
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = external_modes;

    let mut shell_modes = shell_modes();
    shell_modes.input_flags =
        (shell_modes.input_flags & !FLOW_CONTROL_FLAGS) | external_flow_control;
}

/// Sets the shell's own terminal modes on `fd`, retrying when interrupted.
///
/// Returns whether the modes were set; on failure a warning naming `whence`,
/// the caller's occasion, is printed, so the shell carries on with the
/// terminal as it is.
pub fn set_shell_modes(fd: RawFd, whence: &str) -> bool {
    loop {
        match set_terminal_attributes(fd, &shell_modes()).map_err(errno_of) {
            Ok(()) => return true,
            // Interrupted by a signal: try again.
            Err(nix::Error::EINTR) => {}
            Err(error) => {
                perror_nix("tcsetattr", error);
                flog!(
                    warning,
                    sprintf!("Failed to set terminal mode (%s)", whence)
                );
                return false;
            }
        }
    }
}

/// Takes the terminal on `inputfd` into the foreground and sets the shell's own
/// modes on it for one read of a line.
///
/// Returns the modes the terminal had before, for the caller to restore when
/// the read is done, or `None` where they could not be read.
#[must_use]
pub fn set_shell_modes_temporarily(inputfd: RawFd) -> Option<Termios> {
    // It may happen that a command we ran when job control was disabled nevertheless stole the tty
    // from us. In that case when we read from our fd, it will trigger SIGTTIN. So just
    // unconditionally reclaim the tty. See fish-shell issue 9181.
    _ = set_terminal_foreground(inputfd, getpgrp().as_raw());

    // Get the current terminal modes. These will be restored when the function returns.
    let old_modes = terminal_attributes(inputfd).ok();

    // Set the new modes.
    set_shell_modes(inputfd, "readline");

    old_modes
}

/// Grabs control of the terminal: sets the shell's own modes, first copying
/// the terminal's current ones for the programs it runs if `copy_modes`.
pub(super) fn term_steal(copy_modes: bool) {
    if copy_modes {
        term_copy_modes();
    }
    set_shell_modes(STDIN_FILENO, "shell");
    signal_safe_termsize_invalidate_tty();
}

/// Ensures that the shell's process group `shell_pgid` owns the terminal,
/// possibly waiting. If the shell cannot acquire the terminal, it reports an
/// error and exits.
pub(super) fn acquire_tty_or_exit(shell_pgid: NullablePid) {
    assert_is_main_thread();

    // Check if we are in control of the terminal, so that we don't do semi-expensive things like
    // reset signal handlers unless we really have to, which we often don't.
    // Common case.
    let mut owner = tcgetpgrp(std::io::stdin());
    if owner == Ok(shell_pgid) {
        return;
    }

    // In some strange cases the tty may be come preassigned to fish's pid, but not its pgroup.
    // In that case we simply attempt to claim our own pgroup.
    // See fish-shell issue 7388.
    {
        let own_pid = getpid();
        if owner == Ok(own_pid) {
            _ = setpgid(own_pid, own_pid);
            return;
        }
    }

    // Bummer, we are not in control of the terminal. Stop until parent has given us control of
    // it.
    //
    // In theory, resetting signal handlers could cause us to miss signal deliveries. In
    // practice, this code should only be run during startup, when we're not waiting for any
    // signals.
    signal_reset_handlers();
    let _restore_sigs = ScopeGuard::new((), |()| signal_set_handlers(true));

    // Ok, signal handlers are taken out of the picture. Stop ourself in a loop until we are in
    // control of the terminal. However, the call to signal(SIGTTIN) may silently not do
    // anything if we are orphaned.
    //
    // As far as I can tell there's no really good way to detect that we are orphaned. One way
    // is to just detect if the group leader exited, via kill(shell_pgid, 0). Another
    // possibility is that read() from the tty fails with EIO - this is more reliable but it's
    // harder, because it may succeed or block. So we loop for a while, trying those strategies.
    // Eventually we just give up and assume we're orphaned.
    for loop_count in 0.. {
        owner = tcgetpgrp(std::io::stdin());
        // 0 is a valid return code from `tcgetpgrp()` under at least FreeBSD and testing
        // indicates that a subsequent call to `tcsetpgrp()` will succeed. 0 is the
        // pid of the top-level kernel process, so I'm not sure if this means ownership
        // of the terminal has gone back to the kernel (i.e. it's not owned) or if it is
        // just an "invalid" pid for all intents and purposes.
        if owner == Ok(NullablePid::from_raw(0)) {
            _ = tcsetpgrp(std::io::stdin(), shell_pgid);
            // Since we expect the above to work, call `tcgetpgrp()` immediately to
            // avoid a second pass through this loop.
            owner = tcgetpgrp(std::io::stdin());
        }
        if owner == Err(Errno::ENOTTY) {
            if !is_interactive_session() {
                // It's OK if we're not able to take control of the terminal. We handle
                // the fallout from this in a few other places.
                break;
            }
            // No TTY, cannot be interactive?
            flog!(
                warning,
                L!("No TTY for interactive shell (tcgetpgrp failed)")
            );
            perror_io("setpgid", &std::io::Error::last_os_error());
            exit_without_destructors(1);
        }
        if owner == Ok(shell_pgid) {
            break; // Success.
        }
        if check_for_orphaned_process(loop_count, shell_pgid) {
            // We're orphaned, so we just die. Another sad statistic.
            let pid = getpid();
            flog!(
                warning,
                sprintf!(
                    "I appear to be an orphaned process, so I am quitting politely. My pid is %d.",
                    pid.as_raw()
                )
            );
            exit_without_destructors(1);
        }

        // Try stopping us.
        if let Err(error) = killpg(shell_pgid, Signal::SIGTTIN) {
            perror_nix("killpg(shell_pgid, SIGTTIN)", error);
            exit_without_destructors(1);
        }
    }
}

/// Initialises the shell for interactive use: its signal handling, its own
/// process group and its ownership of the terminal.
pub(super) fn reader_interactive_init() {
    assert_is_main_thread();

    let mut shell_pgid = getpgrp();
    let own_pid = getpid();

    // Ensure interactive signal handling is enabled.
    signal_set_handlers_once(true);

    // Wait until we own the terminal.
    acquire_tty_or_exit(shell_pgid);

    // If fish has no valid pgroup (possible with firejail, see fish-shell issue 5295) or is
    // interactive, ensure it owns the terminal. Also see fish-shell issue 5909 and fish-shell
    // issue 7060.
    if shell_pgid.as_raw() == 0 || (is_interactive_session() && shell_pgid != own_pid) {
        shell_pgid = own_pid;
        if let Err(error) = setpgid(shell_pgid, shell_pgid) {
            // If we're session leader setpgid returns EPERM. The other cases where we'd get EPERM
            // don't apply as we passed our own pid.
            //
            // This should be harmless, so we ignore it.
            if error != nix::errno::Errno::EPERM {
                flog!(error, L!("Failed to assign shell to its own process group"));
                perror_nix("setpgid", error);
                exit_without_destructors(1);
            }
        }

        // Take control of the terminal.
        if let Err(error) = tcsetpgrp(std::io::stdin(), shell_pgid) {
            flog!(error, L!("Failed to take control of the terminal"));
            perror_nix("tcsetpgrp", error);
            exit_without_destructors(1);
        }

        // Configure the terminal's attributes.
        set_shell_modes(STDIN_FILENO, "startup");
    }

    signal_safe_termsize_invalidate_tty();
}

/// Returns whether the shell is currently unwinding the stack in preparation to
/// exit, so that long-running work can stop early.
pub fn fish_is_unwinding_for_exit() -> bool {
    match ExitState::of(EXIT_STATE.load(Ordering::Relaxed)) {
        ExitState::None => reader_received_exit_signal(),
        ExitState::RunningHandlers => {
            // We intend to exit but we want to allow these handlers to run.
            false
        }
        ExitState::FinishedHandlers => {
            // Done running exit handlers, time to exit.
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::{AsFd, AsRawFd};
    use std::sync::{PoisonError, atomic::Ordering};

    use libc::{_POSIX_VDISABLE, VMIN, VQUIT, VSUSP, VTIME};
    use nix::sys::termios::{InputFlags, LocalFlags, OutputFlags, Termios, tcgetattr};

    use super::super::tests::pseudo_terminal;
    use super::super::{
        EXIT_STATE, ExitState, FLOW_CONTROL_FLAGS, TTY_MODES_FOR_EXTERNAL_CMDS, zeroed_termios,
    };
    use super::{
        fish_is_unwinding_for_exit, set_shell_modes, set_shell_modes_temporarily, term_copy_modes,
        term_fix_external_modes, term_fix_shell_modes,
    };
    use crate::common::shell_modes;
    use crate::tests::prelude::{serial, test_init};

    /// The modes a new pseudo-terminal starts with: echo, canonical input
    /// and newline translation on, as a terminal's line discipline sets
    /// them.
    fn terminal_defaults() -> Termios {
        let (_controller, terminal) = pseudo_terminal();
        tcgetattr(terminal.as_fd()).unwrap()
    }

    /// Modes with every flag on and every control character set to `1`.
    fn everything_on() -> Termios {
        let mut modes = zeroed_termios();
        modes.input_flags = InputFlags::all();
        modes.output_flags = OutputFlags::all();
        modes.local_flags = LocalFlags::all();
        modes.control_chars = [1; libc::NCCS];
        modes
    }

    /// Runs `body` with the shell's modes set to `modes`, under the serial
    /// lock, and puts the shell's former modes back after it.
    fn with_shell_modes<R>(modes: Termios, body: impl FnOnce() -> R) -> R {
        let _serial = serial();
        test_init();
        let former = std::mem::replace(&mut *shell_modes(), modes);
        let result = body();
        *shell_modes() = former;
        result
    }

    /// Verifies: REQ-SHELL-285. Technique: partition. Oracle: specification.
    ///
    /// The shell's own modes have no echo and no canonical input, keep
    /// output post-processing and newline translation on, and keep the
    /// terminal's flow control as it was.
    #[test]
    fn shell_modes_turn_echo_and_canonical_input_off() {
        for start in [terminal_defaults(), zeroed_termios(), everything_on()] {
            let mut modes = start.clone();
            term_fix_shell_modes(&mut modes);
            assert!(!modes.local_flags.contains(LocalFlags::ECHO));
            assert!(!modes.local_flags.contains(LocalFlags::ICANON));
            assert!(!modes.local_flags.contains(LocalFlags::IEXTEN));
            assert!(!modes.local_flags.contains(LocalFlags::FLUSHO));
            assert!(!modes.input_flags.contains(InputFlags::ICRNL));
            assert!(!modes.input_flags.contains(InputFlags::INLCR));
            assert!(
                modes
                    .output_flags
                    .contains(OutputFlags::OPOST | OutputFlags::ONLCR)
            );
            assert_eq!(
                modes.input_flags & FLOW_CONTROL_FLAGS,
                start.input_flags & FLOW_CONTROL_FLAGS
            );
            assert_eq!(modes.control_chars[VMIN], 1);
            assert_eq!(modes.control_chars[VTIME], 0);
            assert_eq!(modes.control_chars[VSUSP], _POSIX_VDISABLE);
            assert_eq!(modes.control_chars[VQUIT], _POSIX_VDISABLE);
        }
    }

    /// Verifies: REQ-SHELL-285. Technique: partition. Oracle: specification.
    ///
    /// The modes external programs get have echo, canonical input and
    /// carriage-return translation on, and OPOST and ONLCR always on,
    /// whatever modes they started from.
    #[test]
    fn external_modes_turn_echo_and_output_processing_on() {
        for start in [terminal_defaults(), zeroed_termios(), everything_on()] {
            let mut modes = start.clone();
            term_fix_external_modes(&mut modes);
            assert!(
                modes
                    .local_flags
                    .contains(LocalFlags::ECHO | LocalFlags::ICANON | LocalFlags::IEXTEN)
            );
            assert!(!modes.local_flags.contains(LocalFlags::FLUSHO));
            assert!(modes.input_flags.contains(InputFlags::ICRNL));
            assert!(!modes.input_flags.contains(InputFlags::INLCR));
            assert!(
                modes
                    .output_flags
                    .contains(OutputFlags::OPOST | OutputFlags::ONLCR)
            );
            assert_eq!(
                modes.input_flags & FLOW_CONTROL_FLAGS,
                start.input_flags & FLOW_CONTROL_FLAGS
            );
        }
    }

    /// Verifies: REQ-SHELL-285. Technique: partition. Oracle: observation.
    ///
    /// The shell's modes set on a terminal, changed through their fields as
    /// the shell changes them, are the ones the kernel reports back, and
    /// setting them on a descriptor that is no terminal fails.
    #[test]
    fn shell_modes_are_set_on_a_terminal_and_refused_elsewhere() {
        let mut modes = terminal_defaults();
        term_fix_shell_modes(&mut modes);
        with_shell_modes(modes, || {
            let (_controller, terminal) = pseudo_terminal();
            assert!(set_shell_modes(terminal.as_raw_fd(), "test"));
            let set = tcgetattr(terminal.as_fd()).unwrap();
            assert!(!set.local_flags.contains(LocalFlags::ECHO));
            assert!(!set.local_flags.contains(LocalFlags::ICANON));
            assert!(
                set.output_flags
                    .contains(OutputFlags::OPOST | OutputFlags::ONLCR)
            );
            assert_eq!(set.control_chars[VMIN], 1);
            let (read_end, _write_end) = nix::unistd::pipe().unwrap();
            assert!(!set_shell_modes(read_end.as_raw_fd(), "test"));
        });
    }

    /// Verifies: REQ-SHELL-285. Technique: state-transition. Oracle: observation.
    ///
    /// For a read the terminal goes from the program's modes to the
    /// shell's, and the modes it had are handed back for restoring; a
    /// descriptor that is no terminal hands back none.
    #[test]
    fn temporary_shell_modes_hand_back_the_former_modes() {
        let mut modes = terminal_defaults();
        term_fix_shell_modes(&mut modes);
        with_shell_modes(modes, || {
            let (_controller, terminal) = pseudo_terminal();
            let before = tcgetattr(terminal.as_fd()).unwrap();
            assert!(before.local_flags.contains(LocalFlags::ECHO));
            let former = set_shell_modes_temporarily(terminal.as_raw_fd()).unwrap();
            assert_eq!(former.local_flags, before.local_flags);
            assert_eq!(former.input_flags, before.input_flags);
            let during = tcgetattr(terminal.as_fd()).unwrap();
            assert!(!during.local_flags.contains(LocalFlags::ECHO));
            assert!(!during.local_flags.contains(LocalFlags::ICANON));
            let (read_end, _write_end) = nix::unistd::pipe().unwrap();
            assert!(set_shell_modes_temporarily(read_end.as_raw_fd()).is_none());
        });
    }

    /// Verifies: REQ-SHELL-285. Technique: partition. Oracle: specification.
    ///
    /// Copying the terminal's modes gives external programs echo and
    /// output processing, and gives the shell's modes the flow control of
    /// standard input's terminal (none where it is no terminal), leaving
    /// the shell's other flags alone.
    #[test]
    fn copied_modes_carry_the_flow_control_into_the_shell_modes() {
        let mut modes = everything_on();
        modes.input_flags = InputFlags::IXON | InputFlags::IXOFF | InputFlags::IGNBRK;
        with_shell_modes(modes, || {
            let former_external = TTY_MODES_FOR_EXTERNAL_CMDS
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            let standard_input = tcgetattr(std::io::stdin().as_fd()).ok();
            term_copy_modes();
            let flow_control = standard_input.map_or(InputFlags::empty(), |modes| {
                modes.input_flags & FLOW_CONTROL_FLAGS
            });
            let shell = shell_modes().clone();
            assert_eq!(shell.input_flags & FLOW_CONTROL_FLAGS, flow_control);
            assert!(shell.input_flags.contains(InputFlags::IGNBRK));
            let external = std::mem::replace(
                &mut *TTY_MODES_FOR_EXTERNAL_CMDS
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner),
                former_external,
            );
            assert!(
                external
                    .local_flags
                    .contains(LocalFlags::ECHO | LocalFlags::ICANON)
            );
            assert!(
                external
                    .output_flags
                    .contains(OutputFlags::OPOST | OutputFlags::ONLCR)
            );
        });
    }

    /// Verifies: REQ-SHELL-454. Technique: state-transition. Oracle: specification.
    ///
    /// The shell does not unwind while no exit is under way, nor while its
    /// exit handlers run, and unwinds once they have finished: each of the
    /// three exit states, stored as the shell stores it, read back as such.
    #[test]
    fn shell_unwinds_only_after_its_exit_handlers_finish() {
        let _serial = serial();
        let unwinding_in = |state: ExitState| {
            EXIT_STATE.store(state as u8, Ordering::Relaxed);
            let unwinding = fish_is_unwinding_for_exit();
            EXIT_STATE.store(ExitState::None as u8, Ordering::Relaxed);
            unwinding
        };
        assert!(!unwinding_in(ExitState::None));
        assert!(!unwinding_in(ExitState::RunningHandlers));
        assert!(unwinding_in(ExitState::FinishedHandlers));
        assert!(!fish_is_unwinding_for_exit());
    }

    mod on_a_terminal_of_its_own {
        //! The calls that act on the shell's own standard input as its
        //! controlling terminal, each run in a child process of this test
        //! program: the child starts a session of its own, takes a new
        //! pseudo-terminal as its controlling terminal and its standard
        //! input, and asserts there; the test process's own terminal is never
        //! touched.

        use std::fs::OpenOptions;
        use std::io::Read as _;
        use std::os::fd::{AsFd, AsRawFd};

        use atomos_aosh_common::escape;
        use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
        use nix::sys::signal::{Signal, kill};
        use nix::sys::termios::{LocalFlags, tcgetattr};
        use nix::sys::wait::{WaitStatus, waitpid};
        use nix::unistd::{Pid, getpgrp, getpid, setsid, tcgetpgrp, ttyname};

        use super::super::super::tests::pseudo_terminal;
        use super::super::{acquire_tty_or_exit, reader_interactive_init, term_donate, term_steal};
        use crate::io::IoChain;
        use crate::prelude::*;
        use crate::proc::{Process, set_interactive_session};
        use crate::tests::prelude::{TestParser, serial, test_init};
        use crate::timeout::Timeout;

        /// The variable that names the scenario a child of this test runs.
        const SCENARIO: &str = "AOSH_TEST_TERMINAL_SCENARIO";
        /// The variable that names the terminal a child takes as its own.
        const TERMINAL: &str = "AOSH_TEST_TERMINAL";

        /// The name of this module's test, as the test program filters by it.
        fn test_name() -> String {
            let path = module_path!();
            let within = path.split_once("::").map_or(path, |(_, rest)| rest);
            format!("{within}::terminal_calls_act_on_the_shell_s_own_terminal")
        }

        /// Runs this test again in a child process for `scenario`, started as
        /// the Shell starts a program -- by its parser, in the background --
        /// with `terminal` (a terminal's path) as the terminal it takes, or
        /// none, and with standard input from `/dev/null` unless
        /// `inherit_input`; gives the child's exit status and what it wrote
        /// to its standard error, read from a pipe until the child closes it.
        /// Each wait on the pipe is bounded by `Timeout::Answer`, and the
        /// child runs under `timeout --foreground`, which ends it by then too.
        fn child(scenario: &str, terminal: Option<&str>, inherit_input: bool) -> (i32, String) {
            let program = std::env::current_exe().expect("the test program has a path");
            let (mut errors, errors_written) = std::io::pipe().expect("a pipe for its errors");
            let quoted = |text: &str| escape(&WString::from_str(text)).to_string();
            let terminal =
                terminal.map_or_else(String::new, |path| format!("{TERMINAL}={}", quoted(path)));
            let input = if inherit_input { "" } else { "</dev/null" };
            let command = format!(
                "timeout --foreground {seconds} env {SCENARIO}={scenario} {terminal} {program} \
                 --exact {name} --test-threads=1 --nocapture {input} >/dev/null 2>&{written} &",
                seconds = Timeout::Answer.duration().as_secs(),
                program = quoted(program.to_str().expect("the path is UTF-8")),
                name = quoted(&test_name()),
                written = errors_written.as_raw_fd(),
            );
            let mut parser = TestParser::new();
            parser.eval(&WString::from_str(&command), &IoChain::new());
            let pid = parser
                .jobs()
                .iter()
                .flat_map(|job| job.external_procs().filter_map(Process::pid))
                .last()
                .expect("the child runs");
            let pid = Pid::from_raw(pid.get());
            drop(errors_written);
            let mut said = Vec::new();
            loop {
                // Readable or hung up: either way the read below answers.
                let mut ready = [PollFd::new(errors.as_fd(), PollFlags::POLLIN)];
                let timeout = PollTimeout::try_from(Timeout::Answer.duration())
                    .expect("the bound fits a poll");
                if poll(&mut ready, timeout).expect("the pipe is polled") == 0 {
                    _ = kill(pid, Signal::SIGKILL);
                    _ = waitpid(pid, None);
                    panic!("the child for {scenario} did not end in time");
                }
                let mut chunk = [0_u8; 4096];
                let read = errors.read(&mut chunk).expect("the pipe reads");
                if read == 0 {
                    break;
                }
                said.extend_from_slice(&chunk[..read]);
            }
            let status = match waitpid(pid, None).expect("the child is waited for") {
                WaitStatus::Exited(_, code) => code,
                other => panic!("the child for {scenario} ended as {other:?}"),
            };
            (status, String::from_utf8_lossy(&said).into_owned())
        }

        /// In a child: starts a session of its own and takes the terminal
        /// `TERMINAL` names as its controlling terminal and standard input.
        fn take_the_terminal() {
            setsid().expect("a child of the test starts a session");
            let path = std::env::var(TERMINAL).expect("the terminal is named");
            let terminal = OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .expect("the terminal opens");
            nix::unistd::dup2_stdin(&terminal).expect("the terminal becomes standard input");
            assert_eq!(tcgetpgrp(std::io::stdin().as_fd()), Ok(getpgrp()));
        }

        /// Whether standard input's terminal echoes.
        fn echoing() -> bool {
            tcgetattr(std::io::stdin().as_fd())
                .expect("standard input is a terminal")
                .local_flags
                .contains(LocalFlags::ECHO)
        }

        /// The scenario `scenario`, run in a child.
        fn run_scenario(scenario: &str) {
            test_init();
            match scenario {
                "steal-and-donate" => {
                    take_the_terminal();
                    term_steal(true);
                    assert!(!echoing(), "the shell's modes have no echo");
                    term_donate(false);
                    assert!(echoing(), "the modes for programs echo");
                    term_steal(false);
                    assert!(!echoing());
                }
                "owner-returns-at-once" => {
                    take_the_terminal();
                    acquire_tty_or_exit(getpgrp());
                    // The terminal is the process's own but the group named
                    // is another: the shell claims its own group (fish-shell issue 7388).
                    acquire_tty_or_exit(Pid::from_raw(1));
                    assert_eq!(tcgetpgrp(std::io::stdin().as_fd()), Ok(getpid()));
                }
                "no-terminal-quiet" => {
                    set_interactive_session(false);
                    term_donate(true);
                    acquire_tty_or_exit(getpgrp());
                }
                "no-terminal-said" => term_donate(false),
                "no-terminal-interactive" => {
                    set_interactive_session(true);
                    acquire_tty_or_exit(getpgrp());
                    unreachable!("an interactive shell without a terminal exits");
                }
                "interactive-init" => {
                    take_the_terminal();
                    // A grandchild in this session's foreground group, but not
                    // its leader: it makes a group of its own and takes the
                    // terminal for it.
                    let (status, said) = child("interactive-init-in-group", None, true);
                    assert_eq!(status, 0, "{said}");
                }
                "interactive-init-in-group" => {
                    assert_ne!(getpgrp(), getpid());
                    set_interactive_session(true);
                    reader_interactive_init();
                    assert_eq!(getpgrp(), getpid());
                    assert_eq!(tcgetpgrp(std::io::stdin().as_fd()), Ok(getpid()));
                    assert!(!echoing(), "the shell's modes are set at start");
                }
                other => unreachable!("no scenario {other}"),
            }
        }

        /// Verifies: REQ-SHELL-285. Technique: scenario, state-transition. Oracle: observation.
        ///
        /// On a terminal that is its own: stealing the terminal sets the
        /// shell's modes and donating it the modes for programs, as the kernel
        /// reports them; a shell whose group owns the terminal goes on at
        /// once; an interactive shell started in a group of its parent's
        /// makes its own group, takes the terminal for it and sets its modes.
        /// Without a terminal, donating it reports the failed call unless
        /// quiet, a shell that is not interactive goes on, and an interactive
        /// one exits with status 1.
        #[test]
        fn terminal_calls_act_on_the_shell_s_own_terminal() {
            if let Ok(scenario) = std::env::var(SCENARIO) {
                run_scenario(&scenario);
                return;
            }
            // Both ends stay open until the test ends, so the terminal lives.
            let _serial = serial();
            test_init();
            let (_controller, side) = pseudo_terminal();
            let path = ttyname(side.as_fd()).expect("the terminal has a name");
            let path = path.to_str().expect("the name is UTF-8");
            for scenario in [
                "steal-and-donate",
                "owner-returns-at-once",
                "interactive-init",
            ] {
                let (status, said) = child(scenario, Some(path), false);
                assert_eq!(status, 0, "{scenario}: {said}");
            }
            let (status, said) = child("no-terminal-quiet", None, false);
            assert_eq!(status, 0, "{said}");
            assert!(!said.contains("tcsetattr"), "{said}");
            let (status, said) = child("no-terminal-said", None, false);
            assert_eq!(status, 0, "{said}");
            assert!(said.contains("tcsetattr"), "{said}");
            let (status, said) = child("no-terminal-interactive", None, false);
            assert_eq!(status, 1, "{said}");
            assert!(said.contains("setpgid"), "{said}");
        }
    }
}
