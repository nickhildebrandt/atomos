// SPDX-License-Identifier: Apache-2.0

//! The serial peer's middle: the program foot runs for it, which hands
//! foot's bytes on to a serial line, and what comes back on the line to
//! foot, the capture reading the line's other end.
//!
//! The machine's second and third serial lines, `ttyS1` and `ttyS2`, are
//! joined to each other on the host (`atomos_qemu::machine::Machine`'s
//! `serial_loop`), as a null-modem cable joins two ports. Both are set as
//! a program sets a line: raw, 9600 baud, eight bits, no parity, one stop
//! bit. The capture reads [`PROGRAM_END`]; the relay writes what foot
//! sends to [`TERMINAL_END`]. QEMU's UART need not keep the line's pace --
//! how soon a burst crosses is measured ([`measured`]) and the recording
//! says it -- so the relay keeps it itself: no byte goes sooner than the
//! one before it and its [`BYTE`] could have reached the far end. What the
//! capture writes goes back to foot unpaced: no row times it.

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::process::Stdio;
use std::time::{Duration, Instant};

use atomos_event_loop::{EventLoop, TimeoutAction, Timer};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::fs::{Mode, OFlags, fcntl_getfl, fcntl_setfl};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::termios::{
    ControlModes, OptionalActions, OutputModes, tcgetattr, tcsetattr,
};

use super::ROLE;
use super::capture::{now, raw};
use crate::run::orphanless;
use crate::timeout::Timeout;

/// The line's speed, both ways, in bits a second: 9,600 baud, the
/// kernel's own for a serial console it is told no other.
const BAUD: u32 = 9600;

/// The line's end the capture reads and writes.
pub(super) const PROGRAM_END: &str = "/dev/ttyS1";

/// The line's end the relay writes foot's bytes to and reads the
/// capture's from.
pub(super) const TERMINAL_END: &str = "/dev/ttyS2";

/// A byte's time on the line: ten bits -- the start bit, eight, the stop
/// bit -- at 9600 baud.
pub(super) const BYTE: Duration = Duration::from_nanos(10 * 1_000_000_000 / 9600);

/// How many bytes [`measured`] writes at once.
const BURST: usize = 96;

/// The relay played: foot's terminal set raw, both ends of the line set,
/// the capture started on [`PROGRAM_END`], and the bytes handed on both
/// ways until the capture ends.
///
/// # Panics
///
/// Where the terminal or the line cannot be set, or the capture not
/// started: the recorder hears it as the capture's end without a greeting.
pub(super) fn played() {
    let terminal = std::io::stdin();
    let settings = tcgetattr(terminal.as_fd()).expect("standard input is a terminal");
    tcsetattr(terminal.as_fd(), OptionalActions::Flush, &raw(settings))
        .expect("the terminal set raw");
    let terminal_end = opened(TERMINAL_END).expect("the terminal's end of the line");
    let program_end = opened(PROGRAM_END).expect("the program's end of the line");
    let program = std::env::current_exe().expect("this program's path");
    let mut capture = orphanless(&program);
    capture
        .args(std::env::args_os().skip(1))
        .env(ROLE, "capture")
        .stdin(program_end.try_clone().expect("the program's end, again"))
        .stdout(program_end)
        .stderr(Stdio::null());
    let mut capture = capture.spawn().expect("the capture starts");

    let typed = File::from(
        terminal
            .as_fd()
            .try_clone_to_owned()
            .expect("the terminal's descriptor, again"),
    );
    let sent = terminal_end.try_clone().expect("the terminal's end, again");
    std::thread::spawn(move || paced(typed, sent));
    let mut shown = File::from(
        terminal
            .as_fd()
            .try_clone_to_owned()
            .expect("the terminal's descriptor, again"),
    );
    let mut came = terminal_end;
    std::thread::spawn(move || std::io::copy(&mut came, &mut shown));
    let _ = capture.wait();
    let _ = tcsetattr(terminal.as_fd(), OptionalActions::Flush, &settings);
}

/// The serial line `path` opened and set: raw both ways, 9600 baud, eight
/// bits, its receiver on and its modem's lines ignored -- opened without
/// waiting for a carrier, which a line joined by a socket has none of.
///
/// # Errors
///
/// Where it cannot be opened or set.
pub(super) fn opened(path: &str) -> Result<File, std::io::Error> {
    let line = File::from(atomos_syscall::fs::open(
        path,
        OFlags::RDWR | OFlags::NOCTTY | OFlags::NONBLOCK,
        Mode::from_raw_mode(0),
    )?);
    let settings = tcgetattr(line.as_fd())?;
    let set = raw(settings)
        .with_output_modes(settings.output_modes() - OutputModes::OPOST)
        .with_control_modes(
            settings.control_modes()
                | ControlModes::CS8
                | ControlModes::CREAD
                | ControlModes::CLOCAL,
        )
        .with_speed(BAUD);
    tcsetattr(line.as_fd(), OptionalActions::Flush, &set)?;
    fcntl_setfl(line.as_fd(), fcntl_getfl(line.as_fd())? - OFlags::NONBLOCK)?;
    Ok(line)
}

/// Every byte read from `typed` written to `line`, each once it could have
/// crossed it: no sooner than [`BYTE`] after the later of the one before
/// and its own read, waited for on the event loop's timer.
fn paced(mut typed: File, mut line: File) -> Result<(), std::io::Error> {
    let mut waits = EventLoop::<bool>::new().map_err(std::io::Error::other)?;
    let mut due = Instant::now();
    let mut read = vec![0; 4096];
    loop {
        let count = typed.read(&mut read)?;
        if count == 0 {
            return Ok(());
        }
        for one in &read[..count] {
            due = due.max(Instant::now()) + BYTE;
            waited(&mut waits, due)?;
            line.write_all(std::slice::from_ref(one))?;
        }
    }
}

/// Back once `due` is reached on the monotonic clock: a timer of the loop
/// `waits` inserted for it, and the loop waited on until it fired.
fn waited(waits: &mut EventLoop<bool>, due: Instant) -> Result<(), std::io::Error> {
    waits
        .handle()
        .insert_source(
            Timer::from_duration(due.saturating_duration_since(Instant::now())),
            |_, fired: &mut bool| {
                *fired = true;
                TimeoutAction::Drop
            },
        )
        .map_err(std::io::Error::other)?;
    let mut fired = false;
    while !fired {
        waits
            .dispatch(None, &mut fired)
            .map_err(std::io::Error::other)?;
    }
    Ok(())
}

/// What a burst written to one end of the line showed at the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Crossed {
    /// How many bytes were written at once.
    pub(super) bytes: usize,
    /// In how many reads they came.
    pub(super) reads: usize,
    /// The time from the write to the end of the first read.
    pub(super) first: Duration,
    /// The time from the write to the end of the last.
    pub(super) last: Duration,
}

/// [`BURST`] bytes written to [`TERMINAL_END`] at once, and read at
/// [`PROGRAM_END`]: whether the line keeps its pace, or hands them on at
/// once.
///
/// # Errors
///
/// Where a line cannot be opened, written or read, or the bytes do not
/// all come within [`Timeout::Answer`].
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
)]
pub(super) fn measured() -> Result<Crossed, std::io::Error> {
    let mut sent = opened(TERMINAL_END)?;
    let came = opened(PROGRAM_END)?;
    let start = now();
    sent.write_all(&[b'u'; BURST])?;
    let mut ends = Vec::new();
    let mut total = 0;
    let mut read = [0; BURST];
    while total < BURST {
        let mut watched = [PollFd::new(&came, PollFlags::IN)];
        let within = Timespec::from(Timeout::Answer.duration());
        if atomos_syscall::event::poll(&mut watched, Some(&within))? == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!(
                    "{total} of {BURST} bytes came within {:?}",
                    Timeout::Answer.duration()
                ),
            ));
        }
        let count = (&came).read(&mut read)?;
        if count == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        total += count;
        ends.push(now());
    }
    let since =
        |end: Option<&u64>| Duration::from_nanos(end.map_or(0, |end| end.saturating_sub(start)));
    Ok(Crossed {
        bytes: BURST,
        reads: ends.len(),
        first: since(ends.first()),
        last: since(ends.last()),
    })
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::{Read as _, Write as _};
    use std::os::fd::OwnedFd;
    use std::time::Instant;

    use super::{BYTE, paced};

    /// Verifies: roadmap M3.364. Technique: boundary. Oracle: specification.
    ///
    /// Four bytes typed at once reach the line whole and in order, and no
    /// sooner than four of a byte's times on it: each is held until the
    /// one before it could have crossed.
    #[test]
    fn bytes_typed_at_once_reach_the_line_each_a_byte_s_time_after_the_one_before() {
        let (typed, mut typing) = std::io::pipe().expect("a pipe");
        let (mut came, line) = std::io::pipe().expect("a pipe");
        typing.write_all(b"\x1b[A!").expect("the bytes typed");
        drop(typing);
        let start = Instant::now();
        paced(
            File::from(OwnedFd::from(typed)),
            File::from(OwnedFd::from(line)),
        )
        .expect("the bytes handed on");
        let took = start.elapsed();
        let mut handed = Vec::new();
        came.read_to_end(&mut handed).expect("the bytes read");
        assert_eq!(handed, b"\x1b[A!");
        assert!(took >= 4 * BYTE, "{took:?}");
    }
}
