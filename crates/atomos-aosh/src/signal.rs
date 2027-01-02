// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/signal.rs`; the message catalogue's look-up and
//! every other platform's code cut; English only; and its names, errors,
//! documentation and tests by atomos's rules, the table of signals written
//! out without its macro and their reader `read`, its refusal typed.
//!
//! The Shell's signals: its one handler, which handlers it installs and
//! resets, the cancellation a SIGINT asks for, and the table of signals'
//! names and descriptions.

use std::mem::MaybeUninit;
use std::num::NonZeroI32;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicI32, Ordering};

use atomos_aosh_common::{ScopeGuard, exit_without_destructors};
use nix::errno::Errno;
use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, SigmaskHow, sigprocmask};
use nix::unistd::getpid;

use crate::event::{enqueue_signal, is_signal_observed};
use crate::prelude::*;
use crate::reader::{signal_safe_reader_handle_sigint, signal_safe_reader_set_exit_signal};
use crate::termsize::signal_safe_termsize_invalidate_tty;
use crate::topic_monitor::{self, Generation, GenerationsList, Topic};
use crate::tty_handoff::signal_safe_mark_tty_invalid;
use crate::wutil::fish_wcstoi;
use crate::wutil::perror_io;

/// Store the "main" pid. This allows us to reliably determine if we are in a forked child.
static MAIN_PID: AtomicI32 = AtomicI32::new(0);

/// It's possible that we receive a signal after we have forked, but before we have reset the signal
/// handlers (or even run the `pthread_atfork` calls). In that event we will do something dumb like
/// swallow SIGINT. Ensure that doesn't happen. Check if we are the main fish process; if not, reset
/// and re-raise the signal. Return whether we re-raised the signal.
fn reraise_if_forked_child(signal: i32) -> bool {
    // Don't use is_forked_child: it relies on atfork handlers which may have not yet run.
    if getpid().as_raw() == MAIN_PID.load(Ordering::Relaxed) {
        return false;
    }

    // Safety: signal() and raise() are async-signal-safe.
    unsafe {
        libc::signal(signal, libc::SIG_DFL);
        libc::raise(signal);
    }
    true
}

/// The cancellation signal we have received.
/// Of course this is modified from a signal handler.
static CANCELLATION_SIGNAL: AtomicI32 = AtomicI32::new(0);

/// Set the cancellation signal to zero.
/// In general this should only be done in interactive sessions.
pub fn signal_clear_cancel() {
    CANCELLATION_SIGNAL.store(0, Ordering::Relaxed);
}

/// Return the most recent cancellation signal received by the Shell's process.
/// Currently only SIGINT is considered a cancellation signal.
/// This is thread safe.
pub fn signal_check_cancel() -> i32 {
    CANCELLATION_SIGNAL.load(Ordering::Relaxed)
}

/// The single signal handler. By centralising signal handling we ensure that we can never install
/// the "wrong" signal handler (see fish-shell issue 5969).
extern "C" fn fish_signal_handler(
    signal: i32,
    _info: *mut libc::siginfo_t,
    _context: *mut libc::c_void,
) {
    // Ensure we preserve errno.
    let _restore_errno = ScopeGuard::new(Errno::last_raw(), Errno::set_raw);

    // Check if we are a forked child.
    if reraise_if_forked_child(signal) {
        return;
    }

    // Check if fish script cares about this.
    let observed = is_signal_observed(signal);
    if observed {
        enqueue_signal(signal);
    }

    // Do some signal-specific stuff.
    match signal {
        libc::SIGWINCH => {
            // Respond to a winch signal by telling the termsize container.
            signal_safe_termsize_invalidate_tty();
        }
        libc::SIGHUP | libc::SIGTERM => {
            // Exit unless the signal was trapped.
            if !observed {
                signal_safe_reader_set_exit_signal(signal);
                if signal == libc::SIGHUP {
                    signal_safe_mark_tty_invalid();
                }
            }
            topic_monitor::principal().post(Topic::SigHupIntTerm);
        }
        libc::SIGINT => {
            // Cancel unless the signal was trapped.
            if !observed {
                CANCELLATION_SIGNAL.store(libc::SIGINT, Ordering::Relaxed);
            }
            signal_safe_reader_handle_sigint();
            topic_monitor::principal().post(Topic::SigHupIntTerm);
        }
        libc::SIGCHLD => {
            // A child process stopped or exited.
            topic_monitor::principal().post(Topic::SigChld);
        }
        // Nothing else to do; SIGALRM among them: we have a sigalarm handler that does
        // nothing. This is used in the signal torture test, to verify that we behave correctly
        // when receiving lots of irrelevant signals.
        _ => {}
    }
}

/// Set all signal handlers to `SIG_DFL`.
/// This is called after fork - it should be async signal safe.
pub fn signal_reset_handlers() {
    let act = SigAction::new(SigHandler::SigDfl, SaFlags::empty(), SigSet::empty()).into();

    for data in SIGNAL_TABLE {
        if data.signal == libc::SIGHUP && sighup_disposition() == libc::SIG_IGN {
            continue;
        }
        unsafe {
            libc::sigaction(data.signal.code(), &act, std::ptr::null_mut());
        };
    }
}

// Wrapper around sigaction.
fn sigaction(signal: i32, act: &libc::sigaction, oact: *mut libc::sigaction) -> libc::c_int {
    // Note: historically many call sites have ignored return value of sigaction here.
    unsafe { libc::sigaction(signal, act, oact) }
}

fn sighup_disposition() -> libc::sighandler_t {
    let mut oact: libc::sigaction = unsafe { MaybeUninit::zeroed().assume_init() };
    unsafe { libc::sigaction(libc::SIGHUP, std::ptr::null_mut(), &mut oact) };
    oact.sa_sigaction
}

fn set_interactive_handlers() {
    let signal_handler: usize = fish_signal_handler as *const () as libc::sighandler_t;
    let mut act: libc::sigaction = unsafe { std::mem::zeroed() };
    act.sa_flags = 0;
    unsafe { libc::sigemptyset(&mut act.sa_mask) };

    let nullptr = std::ptr::null_mut();

    // Interactive mode. Ignore interactive signals.  We are a shell, we know what is best for
    // the user.
    act.sa_sigaction = libc::SIG_IGN;
    sigaction(libc::SIGTSTP, &act, nullptr);
    sigaction(libc::SIGTTOU, &act, nullptr);

    // We don't ignore SIGTTIN because we might send it to ourself.
    act.sa_sigaction = signal_handler;
    act.sa_flags = libc::SA_SIGINFO;
    sigaction(libc::SIGTTIN, &act, nullptr);

    // SIGTERM defers to allow graceful history save before exit.
    act.sa_sigaction = signal_handler;
    act.sa_flags = libc::SA_SIGINFO;
    sigaction(libc::SIGTERM, &act, nullptr);

    if sighup_disposition() == libc::SIG_DFL {
        act.sa_sigaction = signal_handler;
        act.sa_flags = libc::SA_SIGINFO;
        sigaction(libc::SIGHUP, &act, nullptr);
    }

    // SIGALARM as part of our signal torture test
    act.sa_sigaction = signal_handler;
    act.sa_flags = libc::SA_SIGINFO;
    sigaction(libc::SIGALRM, &act, nullptr);

    act.sa_sigaction = signal_handler;
    act.sa_flags = libc::SA_SIGINFO;
    sigaction(libc::SIGWINCH, &act, nullptr);
}

/// Set signal handlers to the Shell's default handlers.
pub fn signal_set_handlers(interactive: bool) {
    use libc::SIG_IGN;

    // Mark our main pid.
    MAIN_PID.store(getpid().as_raw(), Ordering::Relaxed);

    let nullptr = std::ptr::null_mut();
    let mut act: libc::sigaction = unsafe { std::mem::zeroed() };

    act.sa_flags = 0;
    unsafe { libc::sigemptyset(&mut act.sa_mask) };

    // Ignore SIGPIPE. We'll detect failed writes and deal with them appropriately. We don't want
    // this signal interrupting other syscalls or terminating us.
    act.sa_sigaction = SIG_IGN;
    sigaction(libc::SIGPIPE, &act, nullptr);

    // Ignore SIGQUIT.
    act.sa_sigaction = SIG_IGN;
    sigaction(libc::SIGQUIT, &act, nullptr);

    // Apply our SIGINT handler.
    act.sa_sigaction = fish_signal_handler as *const () as libc::sighandler_t;
    act.sa_flags = libc::SA_SIGINFO;
    sigaction(libc::SIGINT, &act, nullptr);

    // Whether or not we're interactive we want SIGCHLD to not interrupt restartable syscalls.
    act.sa_sigaction = fish_signal_handler as *const () as libc::sighandler_t;
    act.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
    if sigaction(libc::SIGCHLD, &act, nullptr) != 0 {
        perror_io("sigaction", &std::io::Error::last_os_error());
        exit_without_destructors(1);
    }

    if interactive {
        set_interactive_handlers();
    }
}

/// Sets the Shell's handlers once per process, as [`signal_set_handlers`]
/// does, and the interactive ones once more where `interactive` asks for
/// them: for the parts that need the handlers but may run before or after
/// the program installed them.
pub fn signal_set_handlers_once(interactive: bool) {
    static NON_INTERACTIVE_ONCE: std::sync::Once = std::sync::Once::new();
    NON_INTERACTIVE_ONCE.call_once(|| signal_set_handlers(false));

    if interactive {
        static INTERACTIVE_ONCE: std::sync::Once = std::sync::Once::new();
        INTERACTIVE_ONCE.call_once(set_interactive_handlers);
    }
}

/// Mark that a signal is being handled.
pub fn signal_handle(signal: RawSignal) {
    let code = signal.code();
    let mut act: libc::sigaction = unsafe { std::mem::zeroed() };

    // These should always be handled.
    if code == libc::SIGINT
        || code == libc::SIGQUIT
        || code == libc::SIGTSTP
        || code == libc::SIGTTIN
        || code == libc::SIGTTOU
        || code == libc::SIGCHLD
    {
        return;
    }

    act.sa_flags = 0;
    unsafe { libc::sigemptyset(&mut act.sa_mask) };
    act.sa_flags = libc::SA_SIGINFO;
    act.sa_sigaction = fish_signal_handler as *const () as libc::sighandler_t;
    sigaction(code, &act, std::ptr::null_mut());
}

/// The signals a spawned child gets back at their default handling: every
/// signal of the table, but SIGHUP where the Shell itself ignores it (as
/// under `nohup`).
pub static SIGNALS_TO_DEFAULT: LazyLock<libc::sigset_t> = LazyLock::new(|| {
    let mut set = MaybeUninit::uninit();
    unsafe { libc::sigemptyset(set.as_mut_ptr()) };
    for data in SIGNAL_TABLE {
        // If SIGHUP is being ignored (e.g., because were were run via `nohup`) don't reset it.
        // We don't special case other signals because if they're being ignored that shouldn't
        // affect processes we spawn. They should get the default behaviour for those signals.
        if data.signal == libc::SIGHUP && sighup_disposition() == libc::SIG_IGN {
            continue;
        }
        unsafe { libc::sigaddset(set.as_mut_ptr(), data.signal.code()) };
    }
    unsafe { set.assume_init() }
});

/// Ensure we did not inherit any blocked signals. See fish-shell issue 3964.
///
/// # Panics
///
/// Never: setting the mask to the empty set fails only for a `how` the
/// call does not know (EINVAL), and `SIG_SETMASK` is one it knows.
pub fn signal_unblock_all() {
    let Ok(()) = sigprocmask(SigmaskHow::SIG_SETMASK, Some(&SigSet::empty()), None) else {
        panic!("sigprocmask(SIG_SETMASK) of the empty set fails only for an unknown `how`");
    };
}

/// A `SigChecker` can be used to check if a SIGINT (or SIGHUP) has been delivered.
#[derive(Debug)]
pub struct SigChecker {
    topic: Topic,
    generation: Generation,
}

impl SigChecker {
    /// Create a new checker for the given topic.
    #[must_use]
    pub fn new(topic: Topic) -> Self {
        let mut checker = SigChecker {
            topic,
            generation: 0,
        };
        // Call check() to update our generation.
        checker.check();
        checker
    }

    /// Create a new checker for SIGHUP and SIGINT.
    #[must_use]
    pub fn new_sighupintterm() -> Self {
        Self::new(Topic::SigHupIntTerm)
    }

    /// Check if a sigint has been delivered since the last call to `check()`, or since the detector
    /// was created.
    pub fn check(&mut self) -> bool {
        let monitor = topic_monitor::principal();
        let generation = monitor.generation_for_topic(self.topic);
        let changed = self.generation != generation;
        self.generation = generation;
        changed
    }

    /// Wait until a sigint is delivered.
    pub fn wait(&self) {
        let monitor = topic_monitor::principal();
        let mut generations = GenerationsList::invalid();
        generations.set(self.topic, self.generation);
        monitor.check(&mut generations, true /* wait */);
    }
}

/// Struct describing an entry for the lookup table used to convert between signal names and signal
/// ids, etc.
struct LookupEntry {
    signal: RawSignal,
    name: &'static wstr,
    description: &'static wstr,
}

impl LookupEntry {
    const fn new(signal: i32, name: &'static wstr, description: &'static wstr) -> Self {
        Self {
            signal: RawSignal::new(signal),
            name,
            description,
        }
    }
}

// Lookup table used to convert between signal names and signal ids, etc.
#[rustfmt::skip]
const SIGNAL_TABLE: &[LookupEntry] = &[
    LookupEntry::new(libc::SIGHUP, L!("SIGHUP"), L!("Terminal hung up")),
    LookupEntry::new(libc::SIGINT, L!("SIGINT"), L!("Quit request from job control (^C)")),
    LookupEntry::new(libc::SIGQUIT, L!("SIGQUIT"), L!("Quit request from job control with core dump (^\\)")),
    LookupEntry::new(libc::SIGILL, L!("SIGILL"), L!("Illegal instruction")),
    LookupEntry::new(libc::SIGTRAP, L!("SIGTRAP"), L!("Trace or breakpoint trap")),
    LookupEntry::new(libc::SIGABRT, L!("SIGABRT"), L!("Abort")),
    LookupEntry::new(libc::SIGBUS, L!("SIGBUS"), L!("Misaligned address error")),
    LookupEntry::new(libc::SIGFPE, L!("SIGFPE"), L!("Floating point exception")),
    LookupEntry::new(libc::SIGKILL, L!("SIGKILL"), L!("Forced quit")),
    LookupEntry::new(libc::SIGUSR1, L!("SIGUSR1"), L!("User defined signal 1")),
    LookupEntry::new(libc::SIGUSR2, L!("SIGUSR2"), L!("User defined signal 2")),
    LookupEntry::new(libc::SIGSEGV, L!("SIGSEGV"), L!("Address boundary error")),
    LookupEntry::new(libc::SIGPIPE, L!("SIGPIPE"), L!("Broken pipe")),
    LookupEntry::new(libc::SIGALRM, L!("SIGALRM"), L!("Timer expired")),
    LookupEntry::new(libc::SIGTERM, L!("SIGTERM"), L!("Polite quit request")),
    LookupEntry::new(libc::SIGCHLD, L!("SIGCHLD"), L!("Child process status changed")),
    LookupEntry::new(libc::SIGCONT, L!("SIGCONT"), L!("Continue previously stopped process")),
    LookupEntry::new(libc::SIGSTOP, L!("SIGSTOP"), L!("Forced stop")),
    LookupEntry::new(libc::SIGTSTP, L!("SIGTSTP"), L!("Stop request from job control (^Z)")),
    LookupEntry::new(libc::SIGTTIN, L!("SIGTTIN"), L!("Stop from terminal input")),
    LookupEntry::new(libc::SIGTTOU, L!("SIGTTOU"), L!("Stop from terminal output")),
    LookupEntry::new(libc::SIGURG, L!("SIGURG"), L!("Urgent socket condition")),
    LookupEntry::new(libc::SIGXCPU, L!("SIGXCPU"), L!("CPU time limit exceeded")),
    LookupEntry::new(libc::SIGXFSZ, L!("SIGXFSZ"), L!("File size limit exceeded")),
    LookupEntry::new(libc::SIGVTALRM, L!("SIGVTALRM"), L!("Virtual timer expired")),
    LookupEntry::new(libc::SIGPROF, L!("SIGPROF"), L!("Profiling timer expired")),
    LookupEntry::new(libc::SIGWINCH, L!("SIGWINCH"), L!("Window size change")),
    LookupEntry::new(libc::SIGIO, L!("SIGIO"), L!("I/O on asynchronous file descriptor is possible")),
    LookupEntry::new(libc::SIGSYS, L!("SIGSYS"), L!("Bad system call")),
    LookupEntry::new(libc::SIGIOT, L!("SIGIOT"), L!("Abort (Alias for SIGABRT)")),
    LookupEntry::new(libc::SIGSTKFLT, L!("SIGSTKFLT"), L!("Stack fault")),
    LookupEntry::new(libc::SIGPWR, L!("SIGPWR"), L!("Power failure")),
];

// Return true if two strings are equal, ignoring ASCII case.
fn equals_ascii_icase(left: &wstr, right: &wstr) -> bool {
    if left.len() != right.len() {
        return false;
    }
    for (lc, rc) in left.chars().zip(right.chars()) {
        if !lc.eq_ignore_ascii_case(&rc) {
            return false;
        }
    }
    true
}

/// Test if `name` is a string describing the signal named `canonical`.
fn match_signal_name(canonical: &wstr, mut name: &wstr) -> bool {
    // Skip the "SIG" prefix if it exists.
    if name.char_count() >= 3 && equals_ascii_icase(name.slice_to(3), L!("sig")) {
        name = name.slice_from(3);
    }
    equals_ascii_icase(canonical.slice_from(3), name)
}

/// Why a text could not be read as a signal ([`RawSignal::read`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The text names no signal of the table, with or without its `SIG`,
    /// and is no positive number.
    #[error(
        "the text names no signal: no signal's name, with or without its SIG, and no positive number"
    )]
    Unknown,
}

/// A wrapper around the system signal code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct RawSignal(NonZeroI32);

impl RawSignal {
    /// Creates a new `RawSignal` to represent the passed system signal code `code`.
    ///
    /// # Panics
    ///
    /// If `code` is zero, which is no signal: every caller hands a signal's
    /// constant or a number it has checked.
    #[must_use]
    pub const fn new(code: i32) -> Self {
        match NonZeroI32::new(code) {
            None => panic!("a signal's number is never zero"),
            Some(code) => RawSignal(code),
        }
    }

    /// Return the `LookupEntry` for ourself.
    fn get_lookup_entry(self) -> Option<&'static LookupEntry> {
        SIGNAL_TABLE
            .iter()
            .find(|entry| entry.signal == self.code())
    }

    /// The signal's name as its constant is written (`SIGINT`), or `Unknown`
    /// for a number the table does not hold.
    #[must_use]
    pub fn name(&self) -> &'static wstr {
        self.get_lookup_entry()
            .map_or(L!("Unknown"), |entry| entry.name)
    }

    /// A description of the signal for a person, or `Unknown` for a number
    /// the table does not hold.
    #[must_use]
    pub fn desc(&self) -> &'static wstr {
        self.get_lookup_entry()
            .map_or(L!("Unknown"), |entry| entry.description)
    }

    /// The signal's number, as the system calls take it.
    #[must_use]
    pub fn code(&self) -> i32 {
        self.0.into()
    }

    /// Reads the signal `name` names: its constant's name with or without
    /// `SIG`, in any case of ASCII letters (`SIGINT`, `int`), or its number,
    /// which must be positive.
    ///
    /// # Errors
    ///
    /// [`Error::Unknown`] where `name` is neither.
    pub fn read(name: &wstr) -> Result<RawSignal, Error> {
        if let Some(entry) = SIGNAL_TABLE
            .iter()
            .find(|entry| match_signal_name(entry.name, name))
        {
            return Ok(entry.signal);
        }
        match fish_wcstoi(name) {
            Ok(number) if number > 0 => Ok(RawSignal::new(number)),
            _ => Err(Error::Unknown),
        }
    }
}

/// A signal is its number: compared with a number the system gives, such as
/// a constant of `libc`.
impl PartialEq<i32> for RawSignal {
    fn eq(&self, other: &i32) -> bool {
        self.code() == *other
    }
}

impl From<RawSignal> for i32 {
    fn from(value: RawSignal) -> Self {
        value.code()
    }
}

impl From<RawSignal> for NonZeroI32 {
    fn from(value: RawSignal) -> Self {
        value.0
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, RawSignal};
    use crate::prelude::*;

    #[test]
    fn a_signal_is_named_as_its_constant_is_written() {
        let signal = RawSignal::new(libc::SIGINT);
        assert_eq!(signal.name(), "SIGINT");
    }

    #[rustfmt::skip]
    #[test]
    fn a_signal_is_read_by_its_name_in_any_case_with_or_without_sig_or_by_its_positive_number() {
        assert_eq!(RawSignal::read(L!("SIGHUP")), Ok(RawSignal::new(libc::SIGHUP)));
        assert_eq!(RawSignal::read(L!("sigwinch")), Ok(RawSignal::new(libc::SIGWINCH)));
        assert_eq!(RawSignal::read(L!("TSTP")), Ok(RawSignal::new(libc::SIGTSTP)));
        assert_eq!(RawSignal::read(L!("TstP")), Ok(RawSignal::new(libc::SIGTSTP)));
        assert_eq!(RawSignal::read(L!("sigCONT")), Ok(RawSignal::new(libc::SIGCONT)));
        assert_eq!(RawSignal::read(L!("SIGFOO")), Err(Error::Unknown));
        assert_eq!(RawSignal::read(L!("")), Err(Error::Unknown));
        assert_eq!(RawSignal::read(L!("SIG")), Err(Error::Unknown));
        // A word of another script than the Latin, here Arabic.
        assert_eq!(RawSignal::read(L!("\u{633}\u{644}\u{627}\u{645}")), Err(Error::Unknown));

        assert_eq!(RawSignal::read(&libc::SIGINT.to_wstring()), Ok(RawSignal::new(libc::SIGINT)));
        assert_eq!(RawSignal::read(L!("0")), Err(Error::Unknown));
        assert_eq!(RawSignal::read(L!("-0")), Err(Error::Unknown));
        assert_eq!(RawSignal::read(L!("-1")), Err(Error::Unknown));
    }

    /// Verifies: REQ-SHELL-494. Technique: partition. Oracle: specification.
    ///
    /// A text that names no signal is refused by an error whose message says so.
    #[test]
    fn a_text_that_names_no_signal_is_refused_with_a_message_saying_so() {
        let refusal = RawSignal::read(L!("SIGFOO")).expect_err("SIGFOO names no signal");
        assert_eq!(
            refusal.to_string(),
            "the text names no signal: no signal's name, with or without its SIG, and no positive number"
        );
    }
}
