// SPDX-License-Identifier: Apache-2.0

//! The signer at work: systemd's socket, one connection at a time.
//!
//! The socket is systemd's (`atomos-device-signer.socket`, `Accept=no`),
//! handed to the service as its standard input (`StandardInput=socket`). A
//! connection is accepted, its caller judged before a byte of it is read --
//! the unit of the system's manager whose own group holds the process the
//! kernel names (`atomos-peer`) --, its one request read, one record of a
//! `SOCK_SEQPACKET` socket, within [`PATIENCE`], judged against the admissions, done, and
//! answered. The signer ends once no connection came for [`IDLE`]: systemd
//! starts it again for the next, and an image whose caller is done holds no
//! idle process with the TPM open.

use std::io::{Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;
use atomos_journal::Priority;
use atomos_journal::message::Message;
use atomos_journal::message::device_signer::{
    DEVICE_SIGNER_CALLER_REFUSED, DEVICE_SIGNER_OPERATION_DONE, DEVICE_SIGNER_OPERATION_REFUSED,
};
use atomos_journal::notify::{Heartbeat, Supervisor};
use atomos_signer::admission::Admissions;
use atomos_signer::protocol::{Answer, Operation, Request};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;

use crate::operations::Machine;

/// How long a caller has to send its request.
pub const PATIENCE: Duration = Duration::from_secs(5);

/// How long the signer waits for a connection before it ends.
pub const IDLE: Duration = Duration::from_secs(30);

/// The signer: its socket, whom it admits, where it reads who asks, and the
/// machine it does what is asked on.
#[derive(Debug)]
pub struct Signer {
    /// systemd's listening socket.
    listener: UnixListener,
    /// The image's admissions.
    admissions: Admissions,
    /// Where a process's control group is read: `/proc` on a machine.
    processes: PathBuf,
    /// The machine.
    machine: Machine,
}

/// What a connection came to, as the journal is told it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Served {
    /// How much it matters.
    pub priority: Priority,
    /// The catalogue's message it is an instance of.
    pub message: &'static Message,
    /// What was asked, by whom, and what came of it.
    pub line: String,
}

impl Signer {
    /// A signer on `listener`, admitting `admissions`, reading who asks under
    /// `processes`, doing it on `machine`.
    #[must_use]
    pub fn new(
        listener: UnixListener,
        admissions: Admissions,
        processes: PathBuf,
        machine: Machine,
    ) -> Self {
        Self {
            listener,
            admissions,
            processes,
            machine,
        }
    }

    /// Connections answered one after another, each said to `journal`, until
    /// none came for `idle`; `supervisor` told the signer is alive at every
    /// beat of its watchdog ([`Heartbeat`], D-20261224-1434-20), by the loop
    /// that waits for them, which waits no longer.
    ///
    /// # Errors
    ///
    /// What the kernel said where the socket could not be waited on.
    #[expect(
        clippy::disallowed_methods,
        reason = "a failed accept's backoff (atomos_journal::accepting): the descriptor or the \
                  memory it wanted comes back when something is closed, which no event says"
    )]
    pub fn serve(
        &self,
        idle: Duration,
        journal: &mut dyn FnMut(Served),
        supervisor: &mut dyn Supervisor,
    ) -> Result<(), std::io::Error> {
        self.serve_from(
            idle,
            || self.listener.accept().map(|(stream, _)| stream),
            std::thread::sleep,
            (journal, supervisor),
        )
    }

    /// [`Self::serve`], each connection taken by `accept`, and a failure to
    /// accept waited out by `pause`.
    fn serve_from(
        &self,
        idle: Duration,
        mut accept: impl FnMut() -> Result<UnixStream, std::io::Error>,
        mut pause: impl FnMut(Duration),
        (journal, supervisor): (&mut dyn FnMut(Served), &mut dyn Supervisor),
    ) -> Result<(), std::io::Error> {
        let mut backoff = atomos_journal::accepting::Backoff::default();
        let mut heartbeat = Heartbeat::of(supervisor, Instant::now());
        // When it last took a connection, or tried to: idle from then on.
        let mut since = Instant::now();
        loop {
            heartbeat.beat(supervisor, Instant::now());
            let left = idle.saturating_sub(since.elapsed());
            // Waited on even with nothing left, so that a socket shut down
            // is said rather than taken for an idle one.
            if !self.called_within(heartbeat.within(left, Instant::now()))? {
                if left.is_zero() {
                    return Ok(());
                }
                continue;
            }
            let accepted = accept();
            since = Instant::now();
            match accepted {
                Ok(stream) => {
                    if let Some((priority, message, line)) = backoff.accepted(atomos_signer::SOCKET)
                    {
                        journal(Served {
                            priority,
                            message,
                            line,
                        });
                    }
                    journal(self.answered(stream));
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {
                    return Err(error);
                }
                Err(error) => {
                    let (waited, said) = backoff.failed(atomos_signer::SOCKET, &error);
                    if let Some((priority, message, line)) = said {
                        journal(Served {
                            priority,
                            message,
                            line,
                        });
                    }
                    pause(waited.min(idle));
                }
            }
        }
    }

    /// Whether a caller connected within `idle`: `poll(2)` on the socket,
    /// a signal's interruption waiting out what is left.
    ///
    /// # Errors
    ///
    /// What the kernel said where the socket could not be waited on, or
    /// that it was shut down.
    fn called_within(&self, idle: Duration) -> Result<bool, std::io::Error> {
        let deadline = Instant::now() + idle;
        let mut watched = [PollFd::new(&self.listener, PollFlags::IN)];
        let count = atomos_syscall::io::retry_on_intr(|| {
            let left = Timespec::from(deadline.saturating_duration_since(Instant::now()));
            atomos_syscall::event::poll(&mut watched, Some(&left))
        })?;
        if watched[0]
            .revents()
            .intersects(PollFlags::HUP | PollFlags::ERROR | PollFlags::NVAL)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "it was shut down",
            ));
        }
        Ok(count > 0)
    }

    /// One connection: judged, read, done, answered.
    #[must_use]
    pub fn answered(&self, stream: UnixStream) -> Served {
        let judged =
            atomos_peer::Caller::of(&stream).and_then(|caller| caller.system_unit(&self.processes));
        let (pid, unit) = match judged {
            Ok(judged) => (
                judged.pid(),
                judged
                    .verdict()
                    .as_ref()
                    .map(|placement| placement.unit.clone()),
            ),
            Err(refusal) => {
                return Served {
                    priority: Priority::Warning,
                    message: &DEVICE_SIGNER_CALLER_REFUSED,
                    line: format!(
                        "a caller who could not be told was refused: {}",
                        atomos_error::said(&refusal)
                    ),
                };
            }
        };
        let caller = match &unit {
            Some(unit) => format!("{unit} (process {pid})"),
            None => format!("process {pid}, in no unit of the system's manager,"),
        };
        let mut connection = Uninterrupted::new(stream, PATIENCE);
        connection.set_deadline(Some(std::time::Instant::now() + PATIENCE));
        // Whoever may ask for nothing is refused before its request is
        // read: it never holds the one connection the signer answers at a
        // time for as long as a request may take to come.
        let admitted_to_any = unit.as_deref().is_some_and(|unit| {
            Operation::ALL
                .into_iter()
                .any(|operation| self.admissions.admits(unit, operation))
        });
        if !admitted_to_any {
            let line = format!("{caller} is not admitted to any operation: refused, unread");
            answered_unread(&mut connection, &Answer::Refused(line.clone()));
            return Served {
                priority: Priority::Warning,
                message: &DEVICE_SIGNER_CALLER_REFUSED,
                line,
            };
        }
        let request = match read(&mut connection) {
            Ok(request) => request,
            Err(error) => {
                let line = format!("{caller} sent no request: {}", atomos_error::said(&error));
                answer(&mut connection, &Answer::Refused(line.clone()));
                return Served {
                    priority: Priority::Warning,
                    message: &DEVICE_SIGNER_CALLER_REFUSED,
                    line,
                };
            }
        };
        let operation = request.operation();
        let admitted = unit
            .as_deref()
            .is_some_and(|unit| self.admissions.admits(unit, operation));
        if !admitted {
            let line =
                format!("{caller} asked for {operation}, and is not admitted to it: refused");
            answer(&mut connection, &Answer::Refused(line.clone()));
            return Served {
                priority: Priority::Warning,
                message: &DEVICE_SIGNER_CALLER_REFUSED,
                line,
            };
        }
        let (served, said) = match self.machine.done(&request) {
            Ok(done) => (
                Served {
                    priority: Priority::Info,
                    message: &DEVICE_SIGNER_OPERATION_DONE,
                    line: format!("{caller} asked for {operation}: done"),
                },
                done,
            ),
            Err(refusal) => {
                let why = atomos_error::said(&refusal);
                (
                    Served {
                        priority: Priority::Warning,
                        message: &DEVICE_SIGNER_OPERATION_REFUSED,
                        line: format!("{caller} asked for {operation}: refused, {why}"),
                    },
                    Answer::Refused(why),
                )
            }
        };
        answer(&mut connection, &said);
        served
    }
}

/// The one request on `connection`: its first record.
fn read(connection: &mut Uninterrupted<UnixStream>) -> Result<Request, Error> {
    let record = atomos_signer::client::record_of(connection).map_err(Error::Unreceived)?;
    Ok(Request::read(&record)?)
}

/// `said` written on `connection`; a caller gone before it is answered
/// loses only its answer.
fn answer(connection: &mut Uninterrupted<UnixStream>, said: &Answer) {
    let _gone: Result<std::io::Result<()>, _> =
        said.encoded().map(|record| connection.write_all(&record));
}

/// `said` written on `connection` whose request is not read, and the
/// connection left so that the answer reaches the caller: its reading shut,
/// so that nothing more comes, and what came before taken off, which then
/// ends at once -- a socket closed with a record unread resets its peer,
/// whose answer is lost with it (Linux's `unix_release_sock`).
fn answered_unread(connection: &mut Uninterrupted<UnixStream>, said: &Answer) {
    answer(connection, said);
    let _shut = connection.get_ref().shutdown(std::net::Shutdown::Read);
    while matches!(connection.read(&mut [0; 1]), Ok(1..)) {}
}

/// Why a request or the image's admissions could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The connection brought no record.
    #[error("nothing could be received")]
    Unreceived(#[source] std::io::Error),
    /// Its record is no request of the protocol.
    #[error(transparent)]
    Unread(#[from] atomos_signer::protocol::Unread),
    /// The image's admissions could not be read.
    #[error("{} could not be read", path.display())]
    Unopened {
        /// Where they are kept.
        path: PathBuf,
        /// What the kernel said.
        #[source]
        why: std::io::Error,
    },
    /// The image's admissions are no list of admissions.
    #[error("{} is no list of admissions", path.display())]
    Unlisted {
        /// Where they are kept.
        path: PathBuf,
        /// Why.
        #[source]
        why: atomos_signer::admission::Refused,
    },
}

/// The admissions the image keeps at `path`, where it keeps any.
///
/// # Errors
///
/// [`Error::Unopened`] where `path` cannot be read, [`Error::Unlisted`]
/// where its text is no list of admissions.
pub fn admissions(path: &Path) -> Result<Admissions, Error> {
    let text = std::fs::read_to_string(path).map_err(|why| Error::Unopened {
        path: path.to_owned(),
        why,
    })?;
    Admissions::read(&text).map_err(|why| Error::Unlisted {
        path: path.to_owned(),
        why,
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_journal::notify::{SHORTEST_BEAT, Supervisor, Systemd};
    use atomos_signer::protocol::Operation;

    use super::{Error, Machine, Served, Signer, admissions};

    /// systemd as the test hears it, watching for `watchdog`.
    struct Told {
        said: Vec<String>,
        watchdog: Option<Duration>,
    }

    impl Supervisor for Told {
        fn tell(&mut self, state: &str) {
            self.said.push(state.to_owned());
        }

        fn watchdog(&self) -> Option<Duration> {
            self.watchdog
        }
    }

    /// Requirement: D-20261224-1434-20 item 1 -- the signer, watched as
    /// every service of atomos's own that runs until it is stopped, tells
    /// systemd it is alive while it waits for a caller, its wait cut at
    /// each beat, and ends idle as before. Technique: a watchdog of two
    /// shortest beats and nobody connecting for a hundred. Oracle:
    /// `sd_watchdog_enabled(3)` -- told every half of the watchdog's time;
    /// a wait not cut would wait the hundred out at once, and tell nothing.
    #[test]
    fn the_signer_is_alive_at_every_beat_while_nobody_asks() {
        let directory = tempfile::tempdir().expect("a directory");
        let listener = std::os::unix::net::UnixListener::bind(directory.path().join("socket"))
            .expect("listening");
        let mut told = Told {
            said: Vec::new(),
            watchdog: Some(SHORTEST_BEAT * 2),
        };
        signer(listener, directory.path())
            .serve(SHORTEST_BEAT * 100, &mut drop::<Served>, &mut told)
            .expect("ended idle");
        assert_ne!(told.said, Vec::<String>::new());
        assert!(
            told.said.iter().all(|said| said == "WATCHDOG=1"),
            "{:?}",
            told.said
        );
    }

    /// Verifies: REQ-TPM-9. Technique: fault-injection. Oracle: specification.
    #[test]
    fn the_image_s_admissions_are_read_and_a_list_missing_or_not_one_named_by_its_path() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("admitted");
        assert!(matches!(admissions(&path), Err(Error::Unopened { .. })));
        std::fs::write(&path, "a.service journal-anchor.create\n").expect("written");
        assert!(
            admissions(&path)
                .expect("read")
                .admits("a.service", Operation::CreateJournalAnchor)
        );
        std::fs::write(&path, "a.service\n").expect("written");
        let refused = admissions(&path).expect_err("refused");
        assert!(matches!(refused, Error::Unlisted { .. }), "{refused:?}");
        assert!(
            atomos_error::said(&refused)
                .starts_with(&format!("{} is no list of admissions: ", path.display())),
            "{refused:?}"
        );
    }

    /// A signer admitting nobody on `listener`, its machine's TPM never
    /// asked, reading who asks under `directory`.
    fn signer(listener: std::os::unix::net::UnixListener, directory: &std::path::Path) -> Signer {
        Signer::new(
            listener,
            atomos_signer::admission::Admissions::of([]),
            directory.join("processes"),
            Machine::new(
                atomos_cryptography::tpm::Device::Emulator { port: 1 },
                directory.join("root"),
                None,
            ),
        )
    }

    /// Verifies: REQ-TPM-9. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_connection_not_accepted_is_waited_out_and_accepting_again_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let socket = directory.path().join("socket");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("listening");
        let _caller = std::os::unix::net::UnixStream::connect(&socket).expect("connected");
        let signer = signer(listener, directory.path());
        // An interruption, then too many open files (EMFILE) three times
        // in a row -- the third not said, as no power of two --, then the
        // connection.
        let mut failures = std::collections::VecDeque::from([
            std::io::Error::from(std::io::ErrorKind::Interrupted),
            std::io::Error::from_raw_os_error(24),
            std::io::Error::from_raw_os_error(24),
            std::io::Error::from_raw_os_error(24),
        ]);
        let mut paused = Vec::new();
        let mut said = Vec::new();
        let mut messages = Vec::new();
        signer
            .serve_from(
                Duration::from_millis(100),
                || {
                    failures
                        .pop_front()
                        .map_or_else(|| signer.listener.accept().map(|(stream, _)| stream), Err)
                },
                |pause| paused.push(pause),
                (
                    &mut |served| {
                        messages.push(served.message.name);
                        said.push(served.line);
                    },
                    &mut Systemd::default(),
                ),
            )
            .expect("served");
        assert_eq!(paused.len(), 3, "each failure waited out: {paused:?}");
        assert!(
            said.iter().any(|line| line
                == &format!(
                    "{}: accepting again, after 3 failure(s) in a row",
                    atomos_signer::SOCKET
                )),
            "{said:?}"
        );
        assert_eq!(
            said.len(),
            4,
            "the first and second failure, the recovery, the connection: {said:?}"
        );
        // Each an instance of its message: the backoff's two, then the
        // caller, admitted to nothing, refused.
        assert_eq!(
            messages,
            [
                "connection-not-accepted",
                "connection-not-accepted",
                "accepting-again",
                "device-signer-caller-refused",
            ],
            "{said:?}"
        );
    }

    /// Verifies: REQ-TPM-9. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_socket_that_takes_no_connection_or_was_shut_down_ends_the_signer() {
        let directory = tempfile::tempdir().expect("a directory");
        let socket = directory.path().join("socket");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("listening");
        let _caller = std::os::unix::net::UnixStream::connect(&socket).expect("connected");
        let invalid = signer(listener, directory.path())
            .serve_from(
                Duration::from_millis(100),
                || Err(std::io::Error::from(std::io::ErrorKind::InvalidInput)),
                drop::<Duration>,
                (&mut drop::<Served>, &mut Systemd::default()),
            )
            .expect_err("ended");
        assert_eq!(invalid.kind(), std::io::ErrorKind::InvalidInput);
        // A stream socket that never listened is hung up (poll(2)).
        let unlistened = atomos_syscall::net::socket(
            atomos_syscall::net::AddressFamily::UNIX,
            atomos_syscall::net::SocketType::STREAM,
            None,
        )
        .expect("a socket");
        let shut = signer(unlistened.into(), directory.path())
            .serve(
                Duration::from_millis(100),
                &mut drop::<Served>,
                &mut Systemd::default(),
            )
            .expect_err("ended");
        assert_eq!(shut.kind(), std::io::ErrorKind::BrokenPipe);
        assert_eq!(shut.to_string(), "it was shut down");
    }
}
