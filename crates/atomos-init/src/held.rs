// SPDX-License-Identifier: Apache-2.0

//! The console a compositor's session is shown on, held for the session's
//! life by a process of root's that runs nothing of the person's (decision
//! 0293, rule 2; [`atomos_init::boot::HOLD_THE_CONSOLE`]).
//!
//! The kernel lets a process whose controlling terminal a virtual console
//! is switch the consoles (`VT_ACTIVATE`), and it gives a console no
//! session holds to the next leader of a session without a terminal that
//! opens it. logind makes the session's console the person's file as the
//! session takes control, so any process of the person's could take a
//! console that is free -- and it becomes free when the session that holds
//! it lets it go: when its leader gives it up (`TIOCNOTTY`), when its
//! leader ends, or when its last descriptor is closed. Held by the
//! compositor, each of the three was the person's to bring about (the block
//! consolekept's measurements): the compositor runs in the person's name,
//! so the person can end it, and a compositor taken over can end its PAM
//! process and release logind's control, which closes logind's descriptor.
//!
//! So the console is held by this process instead: the leader of a session
//! of its own whose controlling terminal the console is, given it by
//! systemd (`StandardInput=tty-fail`), in root's name, which no process of
//! the person's can signal. It holds the one descriptor and does nothing
//! else -- no device, no answer to anyone -- until systemd stops it with
//! the session (`SIGTERM`), or the console is hung up under it (`SIGHUP`),
//! which only root can do and which takes the console from it: then it ends
//! with a failure, and the session, bound to it, ends with it.

use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::fs::MetadataExt as _;

use atomos_syscall::signal::{
    Masking, SignalSet, SignalfdFlags, pthread_sigmask, signalfd, signalfd_read,
};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;

/// Where the process reads its own state: its session and its controlling
/// terminal, as the kernel numbers them (proc(5)).
const OWN_STATE: &str = "/proc/self/stat";

/// The console held: the session it is the controlling terminal of, which
/// this process leads, and the console's number as the kernel gives it in
/// `/proc/<pid>/stat` (`tty_nr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Held {
    /// The session, which is this process's own.
    pub(crate) session: u32,
    /// The console's device number, as `tty_nr` encodes it.
    pub(crate) terminal: u64,
}

/// How a hold ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ended {
    /// systemd stopped it with the session (`SIGTERM`).
    Stopped,
    /// The console was hung up under it (`SIGHUP`): it holds it no longer.
    HungUp,
}

/// Why the console is not held.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    /// The process's own state could not be read.
    #[error("its own state could not be read from {OWN_STATE}")]
    State(#[source] std::io::Error),
    /// The process's own state says something proc(5) does not.
    #[error("its own state reads {0:?}, which proc(5) does not write")]
    Unread(String),
    /// The descriptor it was given is no device.
    #[error("its standard input could not be read as a device")]
    Device(#[source] std::io::Error),
    /// It leads no session: another process does.
    #[error("it leads no session (its own is session {session}, its ID {id})")]
    NoLeader {
        /// The session it is in.
        session: u32,
        /// Its own ID.
        id: u32,
    },
    /// Its standard input is not its session's controlling terminal.
    #[error(
        "its standard input (device {given:#x}) is not the controlling terminal of its session \
         (terminal {terminal:#x})"
    )]
    NotItsTerminal {
        /// The device given, as `tty_nr` encodes it.
        given: u64,
        /// Its session's controlling terminal, 0 for none.
        terminal: u64,
    },
    /// The signals it waits for could not be blocked and read.
    #[error("the signals it ends by could not be read")]
    Signals(#[source] Errno),
}

/// `console`, made sure of: the controlling terminal of the session this
/// process leads.
///
/// # Errors
///
/// [`Error::NoLeader`] and [`Error::NotItsTerminal`] where it is not, and
/// what reading the process's state or the device answered.
pub(crate) fn held(console: BorrowedFd<'_>) -> Result<Held, Error> {
    let state = std::fs::read_to_string(OWN_STATE).map_err(Error::State)?;
    let (id, session, terminal) = read_state(&state).ok_or_else(|| Error::Unread(state.clone()))?;
    if session != id {
        return Err(Error::NoLeader { session, id });
    }
    let device = std::fs::File::from(console.try_clone_to_owned().map_err(Error::Device)?)
        .metadata()
        .map_err(Error::Device)?
        .rdev();
    let given = encoded(device);
    // A session with no terminal has 0 there, which no device's number is
    // read as: refused, whatever was given.
    if terminal == 0 || given != terminal {
        return Err(Error::NotItsTerminal { given, terminal });
    }
    Ok(Held { session, terminal })
}

/// The virtual console `terminal` is, as the kernel writes `tty_nr`, by
/// its number counted from 1: a device of the consoles' major, 4, whose
/// minor is 1 to 63 (devices.txt; 0 is the console in front, and 64 on
/// the serial lines). `None` for any other terminal.
pub(crate) const fn console_number(terminal: u64) -> Option<u32> {
    let major = (terminal >> 8) & 0xfff;
    let minor = (terminal & 0xff) | ((terminal >> 12) & !0xff);
    if major == 4 && minor >= 1 && minor <= 63 {
        // At most 63: no bit is lost.
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a minor of 1 to 63, checked above"
        )]
        Some(minor as u32)
    } else {
        None
    }
}

/// `console`, held as `held` says, brought to the front -- the switch
/// asked of the kernel, which lets the process whose controlling terminal
/// the console is ask it --, and the line that says how that went. A
/// terminal that is no virtual console has no front to come to, which is
/// said; a refusal is said, and the console held all the same.
#[expect(
    clippy::disallowed_methods,
    reason = "the login screen's console brought to the front by its holder as the login screen starts after a session that opened at boot failed for good (ci/owners.tsv)"
)]
pub(crate) fn brought_to_the_front(console: BorrowedFd<'_>, held: &Held) -> String {
    match console_number(held.terminal) {
        None => format!(
            "atomos-init: the console (terminal {:#x}) is no virtual console, and is brought to \
             no front\n",
            held.terminal
        ),
        Some(number) => switched(
            number,
            atomos_syscall::fs::TerminalFd::of(console)
                .and_then(|terminal| atomos_syscall::fs::ioctl_vt_activate(terminal, number)),
        ),
    }
}

/// The line that says how the switch to `tty<number>` went, `asked` the
/// kernel's answer to it.
fn switched(number: u32, asked: Result<(), Errno>) -> String {
    match asked {
        Ok(()) => format!("atomos-init: tty{number} is asked to the front\n"),
        Err(errno) => format!(
            "atomos-init: tty{number} is not brought to the front: {}\n",
            atomos_error::said(&errno)
        ),
    }
}

/// The process's ID, its session and its controlling terminal (`tty_nr`),
/// read from its `/proc/<pid>/stat`: the first field, and the sixth and
/// seventh, counted after the command's name, which is in brackets and may
/// hold a space or a bracket itself.
fn read_state(state: &str) -> Option<(u32, u32, u64)> {
    let (id, rest) = state.split_once(" (")?;
    let (_, after) = rest.rsplit_once(") ")?;
    let mut fields = after.split(' ');
    let session = fields.nth(3)?.parse().ok()?;
    let terminal = fields.next()?.parse().ok()?;
    Some((id.parse().ok()?, session, terminal))
}

/// A device number as the C library gives it (`st_rdev`), written as the
/// kernel writes `tty_nr`: the minor's low byte, the major above it, and the
/// minor's other bits above both (`new_encode_dev`).
const fn encoded(device: u64) -> u64 {
    let major = ((device >> 8) & 0xfff) | ((device >> 32) & !0xfff);
    let minor = (device & 0xff) | ((device >> 12) & !0xff);
    (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12)
}

/// The two signals a hold ends by, blocked and read from a descriptor, so
/// that neither's default action ends the process unsaid: blocked first of
/// all, by the process's only thread, before any other could be made and
/// before the console is looked at -- a hang-up in between is read, not
/// lost.
#[derive(Debug)]
pub(crate) struct Ends {
    /// The descriptor the signals are read from.
    signals: OwnedFd,
}

impl Ends {
    /// `SIGTERM` and `SIGHUP` blocked, and a descriptor to read them from.
    ///
    /// # Errors
    ///
    /// [`Error::Signals`] where they cannot be blocked or read.
    pub(crate) fn blocked() -> Result<Self, Error> {
        let ends = SignalSet::empty()
            .with(Signal::TERM)
            .and_then(|set| set.with(Signal::HUP))
            .map_err(Error::Signals)?;
        pthread_sigmask(Masking::Block, ends).map_err(Error::Signals)?;
        let signals = signalfd(ends, SignalfdFlags::CLOEXEC).map_err(Error::Signals)?;
        Ok(Self { signals })
    }

    /// Hold the console until systemd stops this process or the console is
    /// hung up under it.
    ///
    /// # Errors
    ///
    /// [`Error::Signals`] where the descriptor cannot be read.
    pub(crate) fn awaited(self) -> Result<Ended, Error> {
        // The descriptor reads only the two signals it was made for
        // (signalfd(2)): one is the hang-up, the other systemd's stop.
        let signal = signalfd_read(self.signals.as_fd()).map_err(Error::Signals)?;
        Ok(if signal == Signal::HUP {
            Ended::HungUp
        } else {
            Ended::Stopped
        })
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd as _;

    use atomos_syscall::fs::{Mode, OFlags};
    use atomos_syscall_process::Errno;

    use super::{Error, Held, brought_to_the_front, console_number, encoded, read_state, switched};

    /// Verifies: REQ-LOGIN-169. Technique: partition -- a terminal that is
    /// no virtual console, one that is and a descriptor the kernel refuses
    /// the switch on, and the kernel's two answers. Oracle: `console_ioctl(2)`
    /// -- `VT_ACTIVATE` answers `ENOTTY` on what is no console -- and the
    /// lines the start says. Each way the switch goes is said, a refusal
    /// among them; a terminal that is no virtual console is asked nothing.
    #[test]
    fn each_way_the_switch_to_the_front_goes_is_said() {
        let null = std::fs::File::open("/dev/null").expect("/dev/null");
        let serial = Held {
            session: 1,
            terminal: encoded((4 << 8) | 64),
        };
        assert_eq!(
            brought_to_the_front(null.as_fd(), &serial),
            format!(
                "atomos-init: the console (terminal {:#x}) is no virtual console, and is brought \
                 to no front\n",
                serial.terminal
            )
        );
        let second = Held {
            session: 1,
            terminal: encoded((4 << 8) | 2),
        };
        assert_eq!(
            brought_to_the_front(null.as_fd(), &second),
            switched(2, Err(Errno::NOTTY))
        );
        assert_eq!(
            switched(2, Ok(())),
            "atomos-init: tty2 is asked to the front\n"
        );
        assert!(
            switched(2, Err(Errno::PERM))
                .starts_with("atomos-init: tty2 is not brought to the front: "),
        );
    }

    /// Verifies: REQ-LOGIN-169. Technique: boundary values of the minor, and
    /// another major. Oracle: devices.txt -- major 4, minors 1 to 63 the
    /// virtual consoles, 0 the one in front, 64 on the serial lines --, and
    /// [`encoded`] for the numbers as the kernel writes them. Only a virtual
    /// console of the consoles' own numbers is brought to the front.
    #[test]
    fn only_a_virtual_console_has_a_number_to_come_to_the_front_by() {
        let tty = |major: u64, minor: u64| encoded((major << 8) | minor);
        assert_eq!(console_number(tty(4, 1)), Some(1));
        assert_eq!(console_number(tty(4, 2)), Some(2));
        assert_eq!(console_number(tty(4, 63)), Some(63));
        assert_eq!(console_number(tty(4, 0)), None);
        assert_eq!(console_number(tty(4, 64)), None);
        assert_eq!(console_number(tty(136, 1)), None);
        assert_eq!(console_number(0), None);
    }

    #[test]
    fn a_process_s_state_is_read_past_a_name_with_brackets_and_spaces() {
        assert_eq!(
            read_state("2290 (perl) S 2287 2290 2290 1025 2290 4194368 0\n"),
            Some((2290, 2290, 1025))
        );
        assert_eq!(
            read_state("7 (a) b (c) S 1 7 7 34817 -1 0\n"),
            Some((7, 7, 34817))
        );
        assert_eq!(read_state("7 a S 1 7 7 0"), None);
        assert_eq!(read_state("7 (a) S 1 7"), None);
        assert_eq!(read_state("x (a) S 1 7 7 0 0"), None);
        assert_eq!(read_state("7 (a) S 1 7 seven 0 0"), None);
    }

    #[test]
    fn a_device_number_is_written_as_the_kernel_writes_a_terminal_s() {
        // tty1, 4:1, and a pseudo-terminal past the minor's first byte,
        // 136:300, as glibc's makedev puts them in a dev_t.
        let made = |major: u64, minor: u64| {
            ((major & 0xfff) << 8)
                | ((major & !0xfff) << 32)
                | (minor & 0xff)
                | ((minor & !0xff) << 12)
        };
        assert_eq!(encoded(made(4, 1)), 1025);
        assert_eq!(encoded(made(136, 300)), 0x2c | (0x88 << 8) | (0x100 << 12));
    }

    #[test]
    fn a_terminal_this_process_s_session_does_not_hold_is_refused() {
        // A pseudo-terminal opened with `O_NOCTTY` is no process's terminal:
        // refused whether the test's process leads no session -- the
        // harness runs it in a thread, in the session it was started in --
        // or leads one that does not hold it.
        let terminal = atomos_syscall::pseudo_terminal::open().expect("a pseudo-terminal");
        let side = atomos_syscall::fs::open(
            terminal.path(),
            OFlags::RDWR | OFlags::NOCTTY,
            Mode::empty(),
        )
        .expect("its terminal side");
        let refused = super::held(side.as_fd());
        assert!(
            matches!(
                refused,
                Err(Error::NoLeader { .. } | Error::NotItsTerminal { .. })
            ),
            "{refused:?}"
        );
        // A descriptor that is no device at all: a pipe.
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        assert!(super::held(reader.as_fd()).is_err());
    }
}
