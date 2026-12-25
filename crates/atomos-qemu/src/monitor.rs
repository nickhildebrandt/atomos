// SPDX-License-Identifier: Apache-2.0

//! A machine's hypervisor, asked over its machine protocol, QMP, on a socket
//! of the machine's own: the environment a test does things to (round 14,
//! W3) -- its power button and its reset button, the cables of its cards, a
//! USB sound card plugged into its USB port and pulled out, and a suspended
//! machine woken as a key press wakes one -- and, on the virtual clock, how
//! far its clock is behind the host's (decision 0132).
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

use crate::machine::USB_SOUND_PORT;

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
    /// An event waited for did not come: the time was over, or the
    /// connection could not be read.
    #[error("QMP, waiting for {event}: {why}")]
    Unheard {
        /// The event.
        event: String,
        /// What the system said: `WouldBlock` or `TimedOut` for the time
        /// over.
        why: std::io::Error,
    },
    /// QEMU closed the connection before the event came: the machine ended.
    #[error("QMP closed before {event} came")]
    Ended {
        /// The event.
        event: String,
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
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt (ci/polls.tsv): a poll of QEMU's monitor socket while QEMU starts; the event would \
                              be none needed: a socket bound and listening, made here and handed \
                              to QEMU as its monitor's descriptor, is connected to at once"
                )]
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        };
        Self::greeted(stream)
    }

    /// QMP over `stream`, connected: greeted, and its commands enabled.
    ///
    /// # Errors
    ///
    /// The connection cannot be set up, or QEMU does not greet.
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-qemu depends on nothing of this project; QMP is read by the standard library's read_line, which makes an interrupted read again (CONTRIBUTING.md §5d rule 38)"
    )]
    fn greeted(stream: UnixStream) -> Result<Self, Error> {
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
        // The line in one write: QEMU acts on a command at its last brace,
        // so a line's end written apart could meet a QEMU already ended by
        // it -- a `quit` said, and its write refused.
        self.writer
            .write_all(format!("{command}\n").as_bytes())
            .map_err(|why| Error::Unusable { why })?;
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

    /// Tell QEMU to end, as `quit` does: what it wrote to its disks flushed
    /// and the process ended, rather than killed.
    ///
    /// QEMU answers, then ends the connection, and its end comes as a reset:
    /// it reads its monitor a byte at a time and acts on the command at its
    /// last brace, so it ends with the line's end still unread (measurement
    /// 0417, QEMU 10.0: 600 quits of 600 answered, then reset). So, to `quit`
    /// alone, the end of the connection is as good an answer as QEMU's own,
    /// whether it comes as an end or as a reset, and before the answer or
    /// after it; to any other command it is an error ([`Error::Closed`],
    /// [`Error::Unanswered`]). An end cannot tell a QEMU that took its leave
    /// from one that failed as it read the line: whether the process ended,
    /// and ended well, is its exit status's to say, which the owner of the
    /// process reads (atomos-testkit's `Machine::quit`).
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] when the command cannot be said -- QEMU ended
    /// before it was asked -- and [`Error::Refused`], or a read that fails
    /// otherwise, as [`Self::execute`].
    pub fn quit(mut self) -> Result<(), Error> {
        match self.asked(r#"{"execute":"quit"}"#) {
            Ok(_) | Err(Error::Closed { .. }) => Ok(()),
            Err(Error::Unanswered { why, .. })
                if why.kind() == std::io::ErrorKind::ConnectionReset =>
            {
                Ok(())
            }
            Err(error) => Err(error),
        }
    }
}

impl Qmp {
    /// Waits for the event `event` -- `SUSPEND`, `WAKEUP` -- for at most
    /// `within`, passing over the others QEMU sends before it: the line
    /// that says it. An event QEMU sent while a command was answered is
    /// passed over with the answer; so a test connects before it does what
    /// the event follows.
    ///
    /// # Errors
    ///
    /// [`Error::Unheard`] when the time is over or the connection cannot be
    /// read, [`Error::Ended`] when QEMU closes it first.
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-qemu depends on nothing of this project; QMP is read by the standard library's read_line, which makes an interrupted read again (CONTRIBUTING.md §5d rule 38)"
    )]
    pub fn awaited(&mut self, event: &str, within: Duration) -> Result<String, Error> {
        let deadline = Instant::now() + within;
        let unheard = |why| Error::Unheard {
            event: event.to_owned(),
            why,
        };
        let heard = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break Err(unheard(std::io::ErrorKind::TimedOut.into()));
            }
            let mut line = String::new();
            let read = self
                .reader
                .get_ref()
                .set_read_timeout(Some(left))
                .and_then(|()| self.reader.read_line(&mut line));
            match read {
                Ok(0) => {
                    break Err(Error::Ended {
                        event: event.to_owned(),
                    });
                }
                Ok(_) if named(&line) == Some(event) => break Ok(line.trim().to_owned()),
                Ok(_) => {}
                Err(why) => break Err(unheard(why)),
            }
        };
        // Commands are answered within the half minute again.
        let _ = self
            .reader
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(30)));
        heard
    }

    /// Plugs a USB sound card into the machine's USB port
    /// ([`crate::machine::USB_SOUND_PORT`]), or pulls it out: QEMU's
    /// `usb-audio`, a USB Audio Class speaker -- a headset's or a monitor's
    /// sound, as a person plugs one in -- played into the same audio backend
    /// as the machine's own card (`Sound::HdaAndUsbPort`). The machine sees
    /// it come and go as a real one's.
    ///
    /// # Errors
    ///
    /// As [`Self::execute`]: QEMU refuses for a machine with no USB port, a
    /// card plugged in already, or none to pull out.
    pub fn usb_sound_card(&mut self, plugged: bool) -> Result<(), Error> {
        self.execute(&if plugged {
            format!(
                r#"{{"execute":"device_add","arguments":{{"driver":"usb-audio","id":"{USB_SOUND_CARD}","bus":"usb.0","port":"{USB_SOUND_PORT}","audiodev":"sound"}}}}"#
            )
        } else {
            format!(r#"{{"execute":"device_del","arguments":{{"id":"{USB_SOUND_CARD}"}}}}"#)
        })
    }

    /// Wakes the suspended machine, as a key pressed on a sleeping PC wakes
    /// it (`system_wakeup`), and waits for its `WAKEUP` for at most
    /// `within`: the line that says it. QEMU runs the command in its main
    /// loop and answers it after, so the machine may wake -- and QEMU say
    /// `WAKEUP` -- before the answer comes; both are read here, in either
    /// order, the other events passed over.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] where QEMU refuses, as for a machine that is not
    /// asleep; [`Error::Closed`] where it closes the connection first;
    /// [`Error::Unheard`] where the answer or the event does not come in
    /// time.
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-qemu depends on nothing of this project; QMP is read by the standard library's read_line, which makes an interrupted read again (CONTRIBUTING.md §5d rule 38)"
    )]
    pub fn wake(&mut self, within: Duration) -> Result<String, Error> {
        const COMMAND: &str = r#"{"execute":"system_wakeup"}"#;
        writeln!(self.writer, "{COMMAND}").map_err(|why| Error::Unusable { why })?;
        let deadline = Instant::now() + within;
        let (mut answered, mut woken) = (false, None);
        let heard = loop {
            if answered && let Some(line) = woken.take() {
                break Ok(line);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break Err(Error::Unheard {
                    event: "WAKEUP".to_owned(),
                    why: std::io::ErrorKind::TimedOut.into(),
                });
            }
            let mut line = String::new();
            let read = self
                .reader
                .get_ref()
                .set_read_timeout(Some(left))
                .and_then(|()| self.reader.read_line(&mut line));
            match read {
                Ok(0) => {
                    break Err(Error::Closed {
                        command: COMMAND.to_owned(),
                    });
                }
                Ok(_) if named(&line) == Some("WAKEUP") => woken = Some(line.trim().to_owned()),
                Ok(_) if line.contains("\"return\"") => answered = true,
                Ok(_) if line.contains("\"error\"") => {
                    break Err(Error::Refused {
                        command: COMMAND.to_owned(),
                        answer: line.trim().to_owned(),
                    });
                }
                Ok(_) => {}
                Err(why) => {
                    break Err(Error::Unheard {
                        event: "WAKEUP".to_owned(),
                        why,
                    });
                }
            }
        };
        // Commands are answered within the half minute again.
        let _ = self
            .reader
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(30)));
        heard
    }
}

/// The name of the event a line of QMP says -- `{"timestamp": {...},
/// "event": "SUSPEND"}` -- or none for an answer, a greeting or anything
/// else.
#[must_use]
pub fn named(line: &str) -> Option<&str> {
    let (_, after) = line.split_once("\"event\"")?;
    let after = after.trim_start().strip_prefix(':')?.trim_start();
    let (name, _) = after.strip_prefix('"')?.split_once('"')?;
    Some(name)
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

/// What QEMU calls the USB sound card [`Qmp::usb_sound_card`] plugs in.
pub const USB_SOUND_CARD: &str = "usbsound";

/// How far the machine's clock is behind its host's, in milliseconds --
/// negative where it is ahead: QEMU's own account of a machine on its
/// virtual clock (`x-query-jit`, its line `Host - Guest clock`), whose time
/// leaps to its next timer whenever it idles and runs at its instructions'
/// pace while it works (measurement 0120). None where QEMU keeps no such
/// account: a machine whose processors are emulated on the host's clock.
///
/// QEMU walks every block of code it translated to answer, about 40 ms for
/// a machine that has run a while, its other work held meanwhile: asked
/// when a time is wanted, never in a loop of its own. Asked over `stream`,
/// connected to its socket by the caller -- one connection, which QEMU's
/// monitor serves one at a time.
///
/// # Errors
///
/// When QEMU cannot be asked, or refuses: a machine on KVM, which
/// translates no code and keeps the host's clock.
pub fn behind(stream: UnixStream) -> Result<Option<i64>, Error> {
    Qmp::greeted(stream)?
        .asked(r#"{"execute":"x-query-jit"}"#)
        .map(|answer| behind_in(&answer))
}

/// The milliseconds `x-query-jit`'s `answer` says the machine's clock is
/// behind the host's: the number after `Host - Guest clock`, before `ms`.
fn behind_in(answer: &str) -> Option<i64> {
    let (_, after) = answer.split_once("Host - Guest clock")?;
    let (number, _) = after.trim_start().split_once(" ms")?;
    number.parse().ok()
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::net::Shutdown;
    use std::os::unix::net::UnixListener;
    use std::time::Duration;

    use super::{Error, Qmp, behind, behind_in, cable, named, paused, reset};

    #[test]
    fn how_far_a_machine_s_clock_is_behind_is_read_from_qemu_s_account_of_it() {
        // QEMU 10's answer, as a JSON line: its text's lines escaped.
        let answer = r#"{"return": {"human-readable-text": "Accelerator settings:\nprecise single-step: no\nTranslation buffer state:\ngen code size       73207955/1073736704\n\nHost - Guest clock  -841385 ms\n"}}"#;
        assert_eq!(behind_in(answer), Some(-841_385));
        assert_eq!(
            behind_in(r#"{"return": {"human-readable-text": "Host - Guest clock  37 ms\n"}}"#),
            Some(37)
        );
        // No account: emulated on the host's clock, or a text that says
        // something else where the number is.
        assert_eq!(
            behind_in(r#"{"return": {"human-readable-text": "Translation buffer state:\n"}}"#),
            None
        );
        assert_eq!(behind_in("Host - Guest clock  soon ms"), None);
        assert_eq!(behind_in("Host - Guest clock  12"), None);
        // Asked of QEMU, played: greeted, negotiated, and answered.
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
            for said in ["{\"return\": {}}\n", &format!("{answer}\n")] {
                let mut line = String::new();
                reader.read_line(&mut line).expect("heard");
                heard.push(line);
                writer.write_all(said.as_bytes()).expect("said");
            }
            heard
        });
        let stream = std::os::unix::net::UnixStream::connect(&socket).expect("connected");
        assert_eq!(behind(stream).expect("asked"), Some(-841_385));
        assert_eq!(
            qemu.join().expect("QEMU's side").last().map(String::as_str),
            Some("{\"execute\":\"x-query-jit\"}\n")
        );
    }

    /// Verifies: a command answered past the events before its answer,
    /// refused, or never said to a QEMU that has ended (the TEST area's rows
    /// are owed, roadmap M0.129; measurement 0417). Technique: scenario,
    /// fault-injection. Oracle: specification.
    #[test]
    fn a_command_is_answered_past_the_events_between_or_refused_or_never_said_to_an_ended_qemu() {
        // QEMU's side, played: its greeting, the negotiation answered, then
        // an event before an answer, a refusal, and the connection ended.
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
            // Its end said by shutting the connection down, which ends it
            // at once: a close ends it only when the socket's last holder
            // lets go, and another may hold it a moment longer -- a process
            // reading this one's `/proc/<pid>/fd`, which holds each file it
            // reads there for the read -- so that a line said meanwhile is
            // taken, and then reset unread (measurement 0417).
            let held = writer.try_clone().expect("held elsewhere");
            writer.shutdown(Shutdown::Both).expect("ended");
            (heard, held)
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
        let (heard, held) = qemu.join().expect("QEMU's side");
        assert_eq!(
            heard,
            [
                "{\"execute\":\"qmp_capabilities\"}\n",
                "{\"execute\":\"query-status\"}\n",
                "{\"execute\":\"nothing\"}\n",
            ]
        );
        // Its socket still held: what is asked now is never said, and
        // nothing came to it.
        let gone = qmp
            .execute(r#"{"execute":"query-status"}"#)
            .expect_err("gone");
        assert!(matches!(gone, Error::Unusable { .. }), "{gone:?}");
        assert_eq!(atomos_error::said(&gone), "QMP: Broken pipe (os error 32)");
        assert_eq!((&held).read(&mut [0; 1]).expect("read"), 0);
    }

    /// How QEMU's side, played, ends once it has answered the negotiation:
    /// by shutting the connection down, which ends it at once whoever else
    /// holds its socket, or by its close where the close is the point.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Ending {
        /// At once, before anything more is said to it.
        Before,
        /// Once it has said these lines unasked -- events -- at once.
        Saying(&'static str),
        /// Not at all: it says these lines unasked and waits until the test's
        /// side has gone.
        Waiting(&'static str),
        /// Once it has read the next line and answered it.
        Answered,
        /// Not at all: it reads the next line, answers it with these lines,
        /// and waits until the test's side has gone. A test's side that gave
        /// up before the answer -- out of time -- may have gone first: the
        /// answer then reaches nobody, as a real QEMU's would, and is no
        /// failure of QEMU's side.
        AnsweredWaiting(&'static str),
        /// Once it has read the next line and refused it.
        Refused,
        /// Once it has read the next line, which it leaves unanswered.
        Unanswered,
        /// Once it has read the next line and answered with bytes that are
        /// no UTF-8, which no line of QMP is read from.
        Undecodable,
        /// Once the next line has come, of which it read the first byte: its
        /// socket closed on the rest, which resets the connection, as QEMU's
        /// own does after `quit`.
        Unread,
    }

    /// QEMU's side, played: its greeting, the negotiation answered, and its
    /// end as `ending` says: what it read of the next line, joined. The one
    /// played QEMU of these tests.
    fn qemu_ending(
        ending: Ending,
    ) -> (
        tempfile::TempDir,
        std::path::PathBuf,
        std::thread::JoinHandle<String>,
    ) {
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
            let mut heard = String::new();
            reader.read_line(&mut heard).expect("negotiated");
            writer.write_all(b"{\"return\": {}}\n").expect("answered");
            heard.clear();
            let answer = match ending {
                Ending::Before => None,
                Ending::Saying(said) => Some(said.as_bytes()),
                Ending::Waiting(said) => {
                    writer.write_all(said.as_bytes()).expect("said");
                    // Until the test's side has gone.
                    let _ = reader.read_line(&mut heard);
                    return heard;
                }
                Ending::AnsweredWaiting(said) => {
                    reader.read_line(&mut heard).expect("heard");
                    let _ = writer.write_all(said.as_bytes());
                    // Until the test's side has gone.
                    let mut rest = String::new();
                    let _ = reader.read_line(&mut rest);
                    return heard;
                }
                Ending::Unread => {
                    // Read past the buffer, which holds nothing: one byte.
                    let mut first = [0; 1];
                    let read = reader.get_mut().read(&mut first).expect("its first byte");
                    heard.push_str(std::str::from_utf8(&first[..read]).expect("ASCII"));
                    return heard;
                }
                Ending::Answered => Some(&b"{\"return\": {}}\n"[..]),
                Ending::Refused => Some(&b"{\"error\": {\"class\": \"GenericError\"}}\n"[..]),
                Ending::Unanswered => Some(&b""[..]),
                Ending::Undecodable => Some(&b"{\"return\": \"\xff\"}\n"[..]),
            };
            if !matches!(ending, Ending::Before | Ending::Saying(_)) {
                reader.read_line(&mut heard).expect("heard");
            }
            writer.write_all(answer.unwrap_or_default()).expect("said");
            writer.shutdown(Shutdown::Both).expect("ended");
            heard
        });
        (directory, socket, qemu)
    }

    /// Verifies: QEMU's leave after `quit` is its answer or its end, read as
    /// an end or a reset, and no other command's (the TEST area's rows are
    /// owed, roadmap M0.129; measurement 0417, QEMU 10.0's own end after
    /// `quit`: answered, then reset). Technique: partition, fault-injection.
    /// Oracle: specification.
    #[test]
    fn qemu_s_end_answers_a_quit_and_no_other_command() {
        let quit = "{\"execute\":\"quit\"}\n";
        // Answered, ended unanswered, and ended with the line half read: each
        // is QEMU's leave taken.
        for (ending, heard) in [
            (Ending::Answered, quit),
            (Ending::Unanswered, quit),
            (Ending::Unread, "{"),
        ] {
            let (_directory, socket, qemu) = qemu_ending(ending);
            let qmp = Qmp::connect(&socket).expect("greeted and negotiated");
            qmp.quit()
                .unwrap_or_else(|why| panic!("{ending:?}: {}", atomos_error::said(&why)));
            assert_eq!(qemu.join().expect("QEMU's side"), heard, "{ending:?}");
        }
        // Refused, it stays refused; and QEMU gone before it is said, it is
        // never said.
        let (_directory, socket, qemu) = qemu_ending(Ending::Refused);
        let refused = Qmp::connect(&socket)
            .expect("greeted and negotiated")
            .quit()
            .expect_err("refused");
        assert_eq!(
            atomos_error::said(&refused),
            r#"QMP refused {"execute":"quit"}: {"error": {"class": "GenericError"}}"#
        );
        assert_eq!(qemu.join().expect("QEMU's side"), quit);
        let (_directory, socket, qemu) = qemu_ending(Ending::Before);
        let qmp = Qmp::connect(&socket).expect("greeted and negotiated");
        assert_eq!(qemu.join().expect("QEMU's side"), "");
        let unsaid = qmp.quit().expect_err("never said");
        assert_eq!(
            atomos_error::said(&unsaid),
            "QMP: Broken pipe (os error 32)"
        );
        // Its answer unreadable: no leave taken.
        let (_directory, socket, qemu) = qemu_ending(Ending::Undecodable);
        let unread = Qmp::connect(&socket)
            .expect("greeted and negotiated")
            .quit()
            .expect_err("unreadable");
        assert_eq!(
            atomos_error::said(&unread),
            r#"QMP, answering {"execute":"quit"}: stream did not contain valid UTF-8"#
        );
        assert_eq!(qemu.join().expect("QEMU's side"), quit);
        // Any other command: the same two ends are errors, each said.
        let status = r#"{"execute":"query-status"}"#;
        for (ending, said) in [
            (
                Ending::Unanswered,
                format!("QMP closed before answering {status}"),
            ),
            (
                Ending::Unread,
                format!("QMP, answering {status}: Connection reset by peer (os error 104)"),
            ),
        ] {
            let (_directory, socket, qemu) = qemu_ending(ending);
            let mut qmp = Qmp::connect(&socket).expect("greeted and negotiated");
            let lost = qmp.execute(status).expect_err("lost");
            assert_eq!(atomos_error::said(&lost), said, "{ending:?}");
            qemu.join().expect("QEMU's side");
        }
    }

    #[test]
    fn an_event_is_named_by_its_line_and_nothing_else_is_an_event() {
        for (line, name) in [
            (
                r#"{"timestamp": {"seconds": 1, "microseconds": 2}, "event": "SUSPEND"}"#,
                Some("SUSPEND"),
            ),
            (r#"{"event":"WAKEUP","timestamp":{}}"#, Some("WAKEUP")),
            (r#"{"event" :  "RESUME"}"#, Some("RESUME")),
            (r#"{"return": {"status": "suspended"}}"#, None),
            (r#"{"QMP": {"version": {}}}"#, None),
            (r#"{"event": 7}"#, None),
            (r#"{"event" "SUSPEND"}"#, None),
            (r#"{"event": "SUSPEND"#, None),
            ("", None),
        ] {
            assert_eq!(named(line), name, "{line}");
        }
    }

    #[test]
    fn a_suspend_and_a_wakeup_are_heard_in_turn_past_the_other_events() {
        let (_directory, socket, qemu) = qemu_ending(Ending::Saying(
            "{\"event\": \"RESUME\"}\n\
             {\"timestamp\": {}, \"event\": \"SUSPEND\"}\n\
             {\"timestamp\": {}, \"event\": \"WAKEUP\"}\n",
        ));
        let mut qmp = Qmp::connect(&socket).expect("greeted and negotiated");
        let within = Duration::from_secs(30);
        assert_eq!(
            qmp.awaited("SUSPEND", within).expect("suspended"),
            r#"{"timestamp": {}, "event": "SUSPEND"}"#
        );
        assert!(qmp.awaited("WAKEUP", within).is_ok());
        // QEMU gone before the next: the machine ended.
        let ended = qmp.awaited("SUSPEND", within).expect_err("ended");
        assert_eq!(ended.to_string(), "QMP closed before SUSPEND came");
        qemu.join().expect("QEMU's side");
    }

    #[test]
    fn an_event_that_does_not_come_in_time_is_said_unheard() {
        let (_directory, socket, qemu) = qemu_ending(Ending::Waiting("{\"event\": \"RESUME\"}\n"));
        let mut qmp = Qmp::connect(&socket).expect("greeted and negotiated");
        let unheard = qmp
            .awaited("WAKEUP", Duration::from_millis(200))
            .expect_err("not in time");
        assert!(matches!(unheard, Error::Unheard { .. }), "{unheard:?}");
        let said = atomos_error::said(&unheard);
        assert!(said.starts_with("QMP, waiting for WAKEUP: "), "{said}");
        // No time at all: said so before anything is read.
        let none = qmp.awaited("WAKEUP", Duration::ZERO).expect_err("no time");
        assert_eq!(none.to_string(), "QMP, waiting for WAKEUP: timed out");
        drop(qmp);
        qemu.join().expect("QEMU's side");
    }

    /// QEMU's side, played for `connections` connections in turn: each
    /// greeted, its negotiation and its one command answered with
    /// `answer`; the commands heard, in their order.
    fn qemu_hearing(
        connections: usize,
        answer: &'static str,
    ) -> (
        tempfile::TempDir,
        std::path::PathBuf,
        std::thread::JoinHandle<Vec<String>>,
    ) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let socket = directory.path().join("qmp.sock");
        let listener = UnixListener::bind(&socket).expect("bound");
        let qemu = std::thread::spawn(move || {
            let mut heard = Vec::new();
            for _ in 0..connections {
                let (stream, _) = listener.accept().expect("connected");
                let mut writer = stream.try_clone().expect("cloned");
                let mut reader = BufReader::new(stream);
                writer
                    .write_all(b"{\"QMP\": {\"version\": {}}}\n")
                    .expect("greeted");
                for said in ["{\"return\": {}}\n", answer] {
                    let mut line = String::new();
                    reader.read_line(&mut line).expect("heard");
                    heard.push(line);
                    writer.write_all(said.as_bytes()).expect("said");
                }
            }
            heard
        });
        (directory, socket, qemu)
    }

    #[test]
    fn a_usb_sound_card_is_plugged_into_the_usb_port_on_the_machine_s_backend_and_pulled_out() {
        let (_directory, socket, qemu) = qemu_hearing(1, "{\"return\": {}}\n");
        let mut qmp = Qmp::connect(&socket).expect("greeted and negotiated");
        qmp.usb_sound_card(true).expect("plugged in");
        drop(qmp);
        let (_directory, socket, unplugged) = qemu_hearing(1, "{\"return\": {}}\n");
        let mut qmp = Qmp::connect(&socket).expect("greeted and negotiated");
        qmp.usb_sound_card(false).expect("pulled out");
        assert_eq!(
            [
                qemu.join().expect("QEMU's side"),
                unplugged.join().expect("QEMU's side")
            ]
            .concat(),
            [
                "{\"execute\":\"qmp_capabilities\"}\n",
                "{\"execute\":\"device_add\",\"arguments\":{\"driver\":\"usb-audio\",\"id\":\"usbsound\",\
                 \"bus\":\"usb.0\",\"port\":\"4\",\"audiodev\":\"sound\"}}\n",
                "{\"execute\":\"qmp_capabilities\"}\n",
                "{\"execute\":\"device_del\",\"arguments\":{\"id\":\"usbsound\"}}\n",
            ]
        );
        // Refused -- a machine with no USB port -- it is said so.
        let (_directory, socket, qemu) = qemu_hearing(
            1,
            "{\"error\": {\"class\": \"GenericError\", \"desc\": \"Bus 'usb.0' not found\"}}\n",
        );
        let mut qmp = Qmp::connect(&socket).expect("greeted and negotiated");
        let refused = qmp.usb_sound_card(true).expect_err("no USB port");
        assert!(matches!(refused, Error::Refused { .. }), "{refused:?}");
        qemu.join().expect("QEMU's side");
    }

    #[test]
    fn a_suspended_machine_is_woken_and_its_wakeup_heard_before_or_after_the_answer() {
        // As QEMU 10 said it on atomos-build13, 2026-12-24: the machine
        // awake, and WAKEUP said, before the command's answer.
        let woken = "{\"timestamp\": {\"seconds\": 1, \"microseconds\": 2}, \"event\": \"WAKEUP\"}";
        for answer in [
            "{\"event\": \"RESUME\"}\n{\"timestamp\": {\"seconds\": 1, \"microseconds\": 2}, \"event\": \"WAKEUP\"}\n{\"return\": {}}\n",
            "{\"return\": {}}\n{\"timestamp\": {\"seconds\": 1, \"microseconds\": 2}, \"event\": \"WAKEUP\"}\n",
        ] {
            let (_directory, socket, qemu) = qemu_hearing(1, answer);
            let mut qmp = Qmp::connect(&socket).expect("greeted and negotiated");
            assert_eq!(qmp.wake(Duration::from_secs(30)).expect("woken"), woken);
            assert_eq!(
                qemu.join().expect("QEMU's side"),
                [
                    "{\"execute\":\"qmp_capabilities\"}\n",
                    "{\"execute\":\"system_wakeup\"}\n",
                ]
            );
        }
        // Refused -- a machine that is not asleep -- it is said so.
        let (_directory, socket, qemu) = qemu_hearing(
            1,
            "{\"error\": {\"class\": \"GenericError\", \"desc\": \"Unable to wake up: guest is not in suspended state\"}}\n",
        );
        let mut qmp = Qmp::connect(&socket).expect("greeted and negotiated");
        let refused = qmp.wake(Duration::from_secs(30)).expect_err("awake");
        assert!(matches!(refused, Error::Refused { .. }), "{refused:?}");
        qemu.join().expect("QEMU's side");
        // Answered, and no WAKEUP in time: unheard.
        let (_directory, socket, qemu) = qemu_ending(Ending::AnsweredWaiting("{\"return\": {}}\n"));
        let mut qmp = Qmp::connect(&socket).expect("greeted and negotiated");
        let unheard = qmp.wake(Duration::from_millis(200)).expect_err("no wakeup");
        assert!(
            atomos_error::said(&unheard).starts_with("QMP, waiting for WAKEUP: "),
            "{unheard:?}"
        );
        drop(qmp);
        qemu.join().expect("QEMU's side");
        // No time at all: said so before anything is read.
        let (_directory, socket, qemu) = qemu_ending(Ending::AnsweredWaiting("{\"return\": {}}\n"));
        let mut qmp = Qmp::connect(&socket).expect("greeted and negotiated");
        let none = qmp.wake(Duration::ZERO).expect_err("no time");
        assert_eq!(none.to_string(), "QMP, waiting for WAKEUP: timed out");
        drop(qmp);
        qemu.join().expect("QEMU's side");
        // QEMU gone once it heard the command, before either: closed.
        let (_directory, socket, qemu) = qemu_hearing(1, "");
        let mut qmp = Qmp::connect(&socket).expect("greeted and negotiated");
        let closed = qmp.wake(Duration::from_secs(30)).expect_err("gone");
        assert!(matches!(closed, Error::Closed { .. }), "{closed:?}");
        qemu.join().expect("QEMU's side");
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
