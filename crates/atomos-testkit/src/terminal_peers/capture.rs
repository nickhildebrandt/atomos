// SPDX-License-Identifier: Apache-2.0

//! The program a peer runs: its terminal set raw, every read of it handed
//! to the recorder with the time it ended, and what the recorder asks
//! written to it.
//!
//! The terminal is its standard input, read and written: a terminal
//! emulator's pseudo-terminal, an SSH session's, a virtual terminal of the
//! kernel's opened for it, a serial line the relay ([`super::relay`])
//! joins to a terminal emulator's. The recorder is a
//! stream socket at the path [`SOCKET`] names; on it, both ways, a frame
//! is a 32-bit length and its bytes, and a frame of a read begins with the
//! 64-bit time it ended on the machine's monotonic clock, in nanoseconds
//! ([`now`]). The socket's end is the capture's: its terminal set back as
//! it was, it ends.

use std::io::{Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;

use atomos_syscall::time::{ClockId, clock_gettime};
use atomos_syscall_process::termios::{
    InputModes, LocalModes, OptionalActions, Termios, tcgetattr, tcsetattr,
};

/// The variable that names the recorder's socket.
pub(super) const SOCKET: &str = "ATOMOS_TERMINAL_PEERS_SOCKET";

/// The time on the machine's monotonic clock, in nanoseconds: the same
/// clock in every process of the machine, which a read's time and a key's
/// are compared on.
///
/// # Panics
///
/// Where the kernel has no monotonic clock.
pub(super) fn now() -> u64 {
    let time = clock_gettime(ClockId::Monotonic).expect("the monotonic clock");
    u64::try_from(time.tv_sec).unwrap_or(0) * 1_000_000_000
        + u64::try_from(time.tv_nsec).unwrap_or(0)
}

/// A frame written: its length, then its bytes.
///
/// # Errors
///
/// Where the socket cannot be written.
pub(super) fn framed(socket: &mut UnixStream, bytes: &[u8]) -> Result<(), std::io::Error> {
    let length = u32::try_from(bytes.len()).map_err(|_| std::io::ErrorKind::InvalidInput)?;
    let mut frame = length.to_le_bytes().to_vec();
    frame.extend_from_slice(bytes);
    socket.write_all(&frame)
}

/// A frame read: none where the socket ended before one began.
///
/// # Errors
///
/// Where the socket cannot be read, or ended inside a frame.
pub(super) fn unframed(socket: &mut UnixStream) -> Result<Option<Vec<u8>>, std::io::Error> {
    let mut length = [0; 4];
    match socket.read_exact(&mut length) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    let mut bytes = vec![0; usize::try_from(u32::from_le_bytes(length)).unwrap_or(0)];
    socket.read_exact(&mut bytes)?;
    Ok(Some(bytes))
}

/// `settings` made raw as cfmakeraw(3) makes them, but for the output,
/// which is left as the peer set it: each byte as it is typed, nothing
/// acted on.
pub(super) fn raw(settings: Termios) -> Termios {
    settings
        .with_local_modes(
            settings.local_modes()
                - (LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG | LocalModes::IEXTEN),
        )
        .with_input_modes(
            settings.input_modes()
                - (InputModes::ICRNL
                    | InputModes::INLCR
                    | InputModes::IGNCR
                    | InputModes::ISTRIP
                    | InputModes::IXON
                    | InputModes::IXOFF),
        )
}

/// The capture played: the terminal set raw, the recorder greeted, then
/// every read handed on and every frame written, until the recorder's end.
///
/// # Panics
///
/// Where the terminal cannot be set or read, or the recorder not reached:
/// the recorder hears it as the capture's end without a greeting.
pub(super) fn played() {
    let path = std::env::var_os(SOCKET).expect("the recorder's socket is named");
    let mut socket = UnixStream::connect(path).expect("the recorder listens");
    let terminal = std::io::stdin();
    let settings = tcgetattr(terminal.as_fd()).expect("standard input is a terminal");
    tcsetattr(terminal.as_fd(), OptionalActions::Flush, &raw(settings))
        .expect("the terminal set raw");
    framed(&mut socket, b"ready").expect("the recorder greeted");

    let mut reads = socket.try_clone().expect("the socket shared by the reader");
    std::thread::spawn(move || {
        let mut terminal = std::io::stdin().lock();
        let mut read = vec![0; 4096];
        loop {
            match terminal.read(&mut read) {
                Ok(0) | Err(_) => break,
                Ok(count) => {
                    let mut frame = now().to_le_bytes().to_vec();
                    frame.extend_from_slice(&read[..count]);
                    if framed(&mut reads, &frame).is_err() {
                        break;
                    }
                }
            }
        }
    });

    // Written through standard input's own descriptor: a terminal a peer
    // hands its program is open for both, and the console's is opened so.
    let mut written = std::fs::File::from(
        terminal
            .as_fd()
            .try_clone_to_owned()
            .expect("the terminal's descriptor, again"),
    );
    while let Ok(Some(bytes)) = unframed(&mut socket) {
        if written
            .write_all(&bytes)
            .and_then(|()| written.flush())
            .is_err()
        {
            break;
        }
    }
    let _ = tcsetattr(terminal.as_fd(), OptionalActions::Flush, &settings);
}
