// SPDX-License-Identifier: Apache-2.0

//! A machine's hypervisor, asked over its machine protocol, QMP, on a socket
//! of the machine's own: the environment a test does things to (round 14,
//! W3) -- its power button and its reset button, the cables of its cards.
//!
//! Not a QMP library: the few commands this needs, each written out, and an
//! answer read as a line that says `return` or `error`. Nothing here asserts.

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

/// A connection to a machine's QMP socket, ready for commands: for those the
/// functions below do not write out, as the harness's screen and keys.
#[derive(Debug)]
pub struct Qmp {
    writer: UnixStream,
    reader: BufReader<UnixStream>,
}

impl Qmp {
    /// Connect, read the greeting and leave negotiation mode -- waiting for
    /// the socket while QEMU is still starting.
    ///
    /// # Errors
    ///
    /// When the socket does not open in time, or QEMU does not greet or
    /// negotiate.
    pub fn connect(socket: &Path) -> Result<Self, String> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let stream = loop {
            match UnixStream::connect(socket) {
                Ok(stream) => break stream,
                Err(error) if Instant::now() > deadline => {
                    return Err(format!("QMP at {}: {error}", socket.display()));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .map_err(|error| format!("QMP: {error}"))?;
        let writer = stream
            .try_clone()
            .map_err(|error| format!("QMP: {error}"))?;
        let mut qmp = Self {
            writer,
            reader: BufReader::new(stream),
        };
        let mut greeting = String::new();
        qmp.reader
            .read_line(&mut greeting)
            .map_err(|error| format!("QMP's greeting: {error}"))?;
        qmp.execute(r#"{"execute":"qmp_capabilities"}"#)?;
        Ok(qmp)
    }

    /// Send one command and wait for its answer, passing over the events QEMU
    /// sends in between.
    ///
    /// # Errors
    ///
    /// When QEMU cannot be asked, refuses the command, or closes the
    /// connection before answering it.
    pub fn execute(&mut self, command: &str) -> Result<(), String> {
        writeln!(self.writer, "{command}").map_err(|error| format!("QMP: {error}"))?;
        loop {
            let mut line = String::new();
            let read = self
                .reader
                .read_line(&mut line)
                .map_err(|error| format!("QMP, answering {command}: {error}"))?;
            if read == 0 {
                return Err(format!("QMP closed before answering {command}"));
            }
            if line.contains("\"return\"") {
                return Ok(());
            }
            if line.contains("\"error\"") {
                return Err(format!("QMP refused {command}: {}", line.trim()));
            }
        }
    }
}

/// Press the machine's power button: ACPI's, which a guest shuts down
/// cleanly on -- its filesystems committed and unmounted.
///
/// # Errors
///
/// When QEMU cannot be asked.
pub fn power_button(socket: &Path) -> Result<(), String> {
    Qmp::connect(socket)?.execute(r#"{"execute":"system_powerdown"}"#)
}

/// Press the machine's reset button: it starts again at once, nothing shut
/// down and nothing committed -- a machine that lost its power for a moment.
///
/// # Errors
///
/// When QEMU cannot be asked.
pub fn reset(socket: &Path) -> Result<(), String> {
    Qmp::connect(socket)?.execute(r#"{"execute":"system_reset"}"#)
}

/// What a reboot the guest asks for does: start it again in place, or -- as
/// for a machine started with `-no-reboot` -- end QEMU. In place for a
/// reboot a test asks for, and back to ending it after, so that a machine
/// that reboots when nobody asked it to still ends its test.
///
/// # Errors
///
/// When QEMU cannot be asked.
pub fn reboots_in_place(socket: &Path, in_place: bool) -> Result<(), String> {
    let action = if in_place { "reset" } else { "shutdown" };
    Qmp::connect(socket)?.execute(&format!(
        r#"{{"execute":"set-action","arguments":{{"reboot":"{action}"}}}}"#
    ))
}

/// Plug the cable of the card on QEMU's network `netdev` in, or pull it out:
/// the machine sees its link come and go, as a real card's does.
///
/// # Errors
///
/// When QEMU cannot be asked, or has no such network -- or `netdev` is not a
/// name, which nothing in it is then read as more JSON for.
pub fn cable(socket: &Path, netdev: &str, plugged: bool) -> Result<(), String> {
    if netdev.is_empty()
        || !netdev
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(format!("{netdev:?} is not a network QEMU names"));
    }
    Qmp::connect(socket)?.execute(&format!(
        r#"{{"execute":"set_link","arguments":{{"name":"{netdev}","up":{plugged}}}}}"#
    ))
}

#[cfg(test)]
mod tests {
    use super::cable;

    #[test]
    fn a_network_is_a_name_and_nothing_that_would_be_read_as_more() {
        let nowhere = std::path::Path::new("/nonexistent/qmp.sock");
        for refused in ["", "card0\"", "card0,up:false", "card 0"] {
            assert_eq!(
                cable(nowhere, refused, false),
                Err(format!("{refused:?} is not a network QEMU names"))
            );
        }
    }
}
