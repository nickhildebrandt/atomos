// SPDX-License-Identifier: Apache-2.0

//! A machine's hypervisor, asked over its machine protocol, QMP, on a socket
//! of the machine's own: the environment a test does things to (round 14,
//! W3) -- its power button and its reset button, the cables of its cards.
//!
//! Not a QMP library: the few commands this needs, each written out, and an
//! answer read as a line that says `return` or `error`. Nothing here asserts.
//!
//! Each function is given the socket's address, as this process reaches it:
//! by its machine's directory's descriptor
//! ([`crate::directory::Directory::address`]), as its path may be longer than
//! a socket's address holds.

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Why QEMU could not be asked, or did not do what it was asked.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The socket did not open in time.
    #[error("QMP at {}: {why}", socket.display())]
    Unconnected {
        /// The socket.
        socket: PathBuf,
        /// What the system said.
        why: std::io::Error,
    },
    /// The connection could not be set up or written to.
    #[error("QMP: {why}")]
    Unusable {
        /// What the system said.
        why: std::io::Error,
    },
    /// QEMU did not greet.
    #[error("QMP's greeting: {why}")]
    Ungreeted {
        /// What the system said.
        why: std::io::Error,
    },
    /// The answer to a command could not be read.
    #[error("QMP, answering {command}: {why}")]
    Unanswered {
        /// The command.
        command: String,
        /// What the system said.
        why: std::io::Error,
    },
    /// QEMU closed the connection before it answered.
    #[error("QMP closed before answering {command}")]
    Closed {
        /// The command.
        command: String,
    },
    /// QEMU refused the command.
    #[error("QMP refused {command}: {answer}")]
    Refused {
        /// The command.
        command: String,
        /// Its answer, on one line.
        answer: String,
    },
    /// A network that is no name, which would be read as more JSON.
    #[error("{netdev:?} is not a network QEMU names")]
    Unnamed {
        /// What was given.
        netdev: String,
    },
}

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
    /// [`Error`] when the socket does not open in time, or QEMU does not
    /// greet or negotiate.
    pub fn connect(socket: &Path) -> Result<Self, Error> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let stream = loop {
            match UnixStream::connect(socket) {
                Ok(stream) => break stream,
                Err(error) if Instant::now() > deadline => {
                    return Err(Error::Unconnected {
                        socket: socket.to_owned(),
                        why: error,
                    });
                }
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        };
        let unusable = |why| Error::Unusable { why };
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .map_err(unusable)?;
        let writer = stream.try_clone().map_err(unusable)?;
        let mut qmp = Self {
            writer,
            reader: BufReader::new(stream),
        };
        let mut greeting = String::new();
        qmp.reader
            .read_line(&mut greeting)
            .map_err(|why| Error::Ungreeted { why })?;
        qmp.execute(r#"{"execute":"qmp_capabilities"}"#)?;
        Ok(qmp)
    }

    /// Send one command and wait for its answer, passing over the events QEMU
    /// sends in between.
    ///
    /// # Errors
    ///
    /// [`Error`] when QEMU cannot be asked, refuses the command, or closes
    /// the connection before answering it.
    pub fn execute(&mut self, command: &str) -> Result<(), Error> {
        self.asked(command).map(drop)
    }

    /// Send one command and wait for its answer, as [`Self::execute`]
    /// does: the line that holds it, `{"return": ...}`, for what QEMU
    /// answers to be read -- the devices `query-pci` lists, say.
    ///
    /// # Errors
    ///
    /// As [`Self::execute`].
    pub fn asked(&mut self, command: &str) -> Result<String, Error> {
        writeln!(self.writer, "{command}").map_err(|why| Error::Unusable { why })?;
        loop {
            let mut line = String::new();
            let read = self
                .reader
                .read_line(&mut line)
                .map_err(|why| Error::Unanswered {
                    command: command.to_owned(),
                    why,
                })?;
            if read == 0 {
                return Err(Error::Closed {
                    command: command.to_owned(),
                });
            }
            if line.contains("\"return\"") {
                return Ok(line.trim().to_owned());
            }
            if line.contains("\"error\"") {
                return Err(Error::Refused {
                    command: command.to_owned(),
                    answer: line.trim().to_owned(),
                });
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
pub fn power_button(socket: &Path) -> Result<(), Error> {
    Qmp::connect(socket)?.execute(r#"{"execute":"system_powerdown"}"#)
}

/// Press the machine's reset button: it starts again at once, nothing shut
/// down and nothing committed -- a machine that lost its power for a moment.
///
/// # Errors
///
/// When QEMU cannot be asked.
pub fn reset(socket: &Path) -> Result<(), Error> {
    Qmp::connect(socket)?.execute(r#"{"execute":"system_reset"}"#)
}

/// Stop the machine where it is, or let it run on from there: stopped, its
/// processors and its clock stand still and its cards answer nothing -- to
/// the machines beside it, a machine gone -- and run on, it carries on as
/// though no time had passed.
///
/// # Errors
///
/// When QEMU cannot be asked.
pub fn paused(socket: &Path, paused: bool) -> Result<(), Error> {
    let command = if paused { "stop" } else { "cont" };
    Qmp::connect(socket)?.execute(&format!(r#"{{"execute":"{command}"}}"#))
}

/// What a reboot the guest asks for does: start it again in place, or -- as
/// for a machine started with `-no-reboot` -- end QEMU. In place for a
/// reboot a test asks for, and back to ending it after, so that a machine
/// that reboots when nobody asked it to still ends its test.
///
/// # Errors
///
/// When QEMU cannot be asked.
pub fn reboots_in_place(socket: &Path, in_place: bool) -> Result<(), Error> {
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
pub fn cable(socket: &Path, netdev: &str, plugged: bool) -> Result<(), Error> {
    if netdev.is_empty()
        || !netdev
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(Error::Unnamed {
            netdev: netdev.to_owned(),
        });
    }
    Qmp::connect(socket)?.execute(&format!(
        r#"{{"execute":"set_link","arguments":{{"name":"{netdev}","up":{plugged}}}}}"#
    ))
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::net::UnixListener;

    use super::{Error, Qmp, cable, paused, reset};

    #[test]
    fn a_command_is_answered_past_the_events_between_or_refused_or_left_unanswered() {
        // QEMU's side, played: its greeting, the negotiation answered, then
        // an event before an answer, a refusal, and the connection closed.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let socket = directory.path().join("qmp.sock");
        let listener = UnixListener::bind(&socket).expect("bound");
        let qemu = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("connected");
            let mut writer = stream.try_clone().expect("cloned");
            let mut reader = BufReader::new(stream);
            writer
                .write_all(b"{\"QMP\": {\"version\": {}}}\n")
                .expect("greeted");
            let mut heard = Vec::new();
            for answer in [
                "{\"return\": {}}\n",
                "{\"event\": \"RESUME\"}\n{\"return\": {\"status\": \"running\"}}\n",
                "{\"error\": {\"class\": \"CommandNotFound\"}}\n",
            ] {
                let mut line = String::new();
                reader.read_line(&mut line).expect("heard");
                heard.push(line);
                writer.write_all(answer.as_bytes()).expect("said");
            }
            heard
        });
        let mut qmp = Qmp::connect(&socket).expect("greeted and negotiated");
        assert_eq!(
            qmp.asked(r#"{"execute":"query-status"}"#)
                .expect("answered"),
            r#"{"return": {"status": "running"}}"#
        );
        let refused = qmp
            .execute(r#"{"execute":"nothing"}"#)
            .expect_err("refused");
        assert_eq!(
            refused.to_string(),
            r#"QMP refused {"execute":"nothing"}: {"error": {"class": "CommandNotFound"}}"#
        );
        let heard = qemu.join().expect("QEMU's side");
        assert_eq!(
            heard,
            [
                "{\"execute\":\"qmp_capabilities\"}\n",
                "{\"execute\":\"query-status\"}\n",
                "{\"execute\":\"nothing\"}\n",
            ]
        );
        // Its side gone: what is asked now is said unanswered.
        let closed = qmp.execute(r#"{"execute":"quit"}"#).expect_err("closed");
        assert!(
            matches!(closed, Error::Closed { .. } | Error::Unusable { .. }),
            "{}",
            atomos_journal::said(&closed)
        );
    }

    #[test]
    fn a_machine_is_stopped_where_it_is_and_run_on_from_there() {
        // QEMU's side, played: greeted, negotiated, and each command
        // answered, on a connection of its own.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let socket = directory.path().join("qmp.sock");
        let listener = UnixListener::bind(&socket).expect("bound");
        let qemu = std::thread::spawn(move || {
            let mut heard = Vec::new();
            for _ in 0..2 {
                let (stream, _) = listener.accept().expect("connected");
                let mut writer = stream.try_clone().expect("cloned");
                let mut reader = BufReader::new(stream);
                writer
                    .write_all(b"{\"QMP\": {\"version\": {}}}\n")
                    .expect("greeted");
                for _ in 0..2 {
                    let mut line = String::new();
                    reader.read_line(&mut line).expect("heard");
                    heard.push(line);
                    writer.write_all(b"{\"return\": {}}\n").expect("said");
                }
            }
            heard
        });
        paused(&socket, true).expect("stopped");
        paused(&socket, false).expect("run on");
        let heard = qemu.join().expect("QEMU's side");
        assert_eq!(
            heard,
            [
                "{\"execute\":\"qmp_capabilities\"}\n",
                "{\"execute\":\"stop\"}\n",
                "{\"execute\":\"qmp_capabilities\"}\n",
                "{\"execute\":\"cont\"}\n",
            ]
        );
    }

    #[test]
    fn a_socket_that_never_opens_is_said_by_its_path() {
        // Waited for as a QEMU that is starting is, and given up on when the
        // ten seconds are over.
        let nowhere = std::path::Path::new("/nonexistent/qmp.sock");
        let why = reset(nowhere).expect_err("no QEMU there").to_string();
        assert!(why.starts_with("QMP at /nonexistent/qmp.sock: "), "{why}");
    }

    #[test]
    fn a_network_is_a_name_and_nothing_that_would_be_read_as_more() {
        let nowhere = std::path::Path::new("/nonexistent/qmp.sock");
        for refused in ["", "card0\"", "card0,up:false", "card 0"] {
            assert_eq!(
                cable(nowhere, refused, false).map_err(|error| error.to_string()),
                Err(format!("{refused:?} is not a network QEMU names"))
            );
        }
    }
}
