// SPDX-License-Identifier: Apache-2.0

//! The signer at work: systemd's socket, one connection at a time.
//!
//! The socket is systemd's (`atomos-device-signer.socket`, `Accept=no`),
//! handed to the service as its standard input (`StandardInput=socket`). A
//! connection is accepted, its caller judged before a byte of it is read --
//! the unit of the system's manager whose own group holds the process the
//! kernel names (`atomos-peer`) --, its one request read, one record of a
//! `SOCK_SEQPACKET` socket, judged against the admissions, done, and
//! answered. The signer ends once no connection came for [`IDLE`]: systemd
//! starts it again for the next, and an image whose caller is done holds no
//! idle process with the TPM open.
//!
//! **What a caller can hold open, and what it cannot.** [`PATIENCE`] bounds
//! the waits on the caller alone: the request's read, from the accept on,
//! and then the answer's write, from when it is written, each on its own.
//! The TPM's work between them is the signer's and is bounded by its own
//! attempts (`atomos_cryptography::tpm`: a policy session a measurement
//! broke started again at most 30 times): a deadline set at the accept
//! over the whole exchange let a slow start's retries spend it, and the
//! answer's write then timed out untried -- what the TPM signed was lost
//! and the caller read an empty record (`ce31ffc8c9a`'s QEMU signer tests,
//! 4 of 12 red, 2027-01-01). A caller that says nothing is still let go
//! after [`PATIENCE`]; one that never reads its answer holds nothing: a
//! record written on a connected `SOCK_SEQPACKET` socket waits only for
//! the writer's own send buffer (`sock_alloc_send_pskb`), which one
//! answer never fills, and never for the peer's queue, which Linux does
//! not count for a connected pair (`unix_dgram_sendmsg`).
//!
//! **An answer is said once it is given.** The journal is told an
//! operation was done only once its answer was written; an answer that
//! could not be written is said as lost, naming the act and why
//! ([`DEVICE_SIGNER_ANSWER_LOST`]). A caller that asks again is done for
//! again, and nothing of the lost answer stays: the signer keeps no state,
//! and its operations leave none in the TPM -- a key made is kept by its
//! caller alone, never loaded or made persistent there, and a signature or
//! a quote counts nothing.

use std::io::{Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::{Clock, Monotonic, Uninterrupted};
use atomos_journal::Priority;
use atomos_journal::message::device_signer::{
    DEVICE_SIGNER_ANSWER_LOST, DEVICE_SIGNER_OPERATION_DONE, DEVICE_SIGNER_OPERATION_REFUSED,
};
use atomos_journal::notify::{Supervisor, Watch};
use atomos_signer::admission::Admissions;
use atomos_signer::protocol::{Answer, Operation, Request};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;

use crate::journal::caller_refused;
use crate::operations::Machine;

/// How long a caller has to send its request, and then to take its
/// answer: each wait on the caller's, never the signer's own work.
pub const PATIENCE: Duration = Duration::from_secs(5);

/// How long the signer waits for a connection before it ends.
pub const IDLE: Duration = Duration::from_secs(30);

/// The signer: its socket, whom it admits, where it reads who asks, the
/// machine it does what is asked on, and the clock its waits on a caller
/// are reckoned on.
#[derive(Debug)]
pub struct Signer<C = Monotonic> {
    /// systemd's listening socket.
    listener: UnixListener,
    /// The image's admissions.
    admissions: Admissions,
    /// Where a process's control group is read: `/proc` on a machine.
    processes: PathBuf,
    /// The machine.
    machine: Machine,
    /// The machine's monotonic clock; a test's, which moves the time the
    /// TPM's work takes.
    clock: C,
}

/// What a connection came to, as the journal is told it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Served {
    /// How much it matters.
    pub priority: Priority,
    /// The catalogue's message it is an instance of.
    pub message: &'static atomos_catalogue::Entry,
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
            clock: Monotonic,
        }
    }
}

impl<C: Clock + Clone> Signer<C> {
    /// The same signer, its waits on a caller reckoned on `clock`: a test's,
    /// on which the TPM's work takes as long as the test dates it
    /// (CONTRIBUTING.md §5d rule 44).
    #[must_use]
    pub fn with_clock<D: Clock + Clone>(self, clock: D) -> Signer<D> {
        Signer {
            listener: self.listener,
            admissions: self.admissions,
            processes: self.processes,
            machine: self.machine,
            clock,
        }
    }

    /// Connections answered one after another, each said to `journal`, until
    /// none came for `idle`; `supervisor` told the signer is alive at every
    /// half of its watchdog's time ([`Watch`], D-20261224-1434-20), by the
    /// loop that waits for them, which waits no longer.
    ///
    /// # Errors
    ///
    /// What the kernel said where the socket could not be waited on.
    #[expect(
        clippy::disallowed_methods,
        reason = "a failed accept's backoff (atomos_serving::accepting): the descriptor or the \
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
        let mut backoff = atomos_serving::accepting::Failures::default();
        let mut watch = Watch::of(&*supervisor, Instant::now());
        // When it last took a connection, or tried to: idle from then on.
        let mut since = Instant::now();
        loop {
            let now = Instant::now();
            let left = idle.saturating_sub(since.elapsed());
            let within = watch
                .until(supervisor, now, None)
                .map_or(left, |until| until.saturating_duration_since(now).min(left));
            // Waited on even with nothing left, so that a socket shut down
            // is said rather than taken for an idle one.
            if !self.called_within(within)? {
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
    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted until lane servingusers3 takes it onto the event loop, by 2027-03-26 (ci/owners.tsv, decision 0149)"
    )]
    fn called_within(&self, idle: Duration) -> Result<bool, std::io::Error> {
        let mut watched = [PollFd::new(&self.listener, PollFlags::IN)];
        let count = atomos_syscall::event::poll(&mut watched, Some(&Timespec::from(idle)))?;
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

    /// One connection: judged, read, done, answered, and what it came to
    /// -- an operation said done only once its answer was given.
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
                return caller_refused(format!(
                    "a caller who could not be told was refused: {}",
                    atomos_error::said(&refusal)
                ));
            }
        };
        let caller = match &unit {
            Some(unit) => format!("{unit} (process {pid})"),
            None => format!("process {pid}, in no unit of the system's manager,"),
        };
        let mut connection = Uninterrupted::new(stream, PATIENCE).with_clock(self.clock.clone());
        // The request's wait, from the accept on.
        connection.set_deadline(Some(self.clock.now() + PATIENCE));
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
            let told = self.answered_unread(&mut connection, &Answer::Refused(line.clone()));
            return said_as(told, caller_refused(line));
        }
        let request = match read(&mut connection) {
            Ok(request) => request,
            Err(error) => {
                let line = format!("{caller} sent no request: {}", atomos_error::said(&error));
                let told = self.answer(&mut connection, &Answer::Refused(line.clone()));
                return said_as(told, caller_refused(line));
            }
        };
        let operation = request.operation();
        let admitted = unit
            .as_deref()
            .is_some_and(|unit| self.admissions.admits(unit, operation));
        if !admitted {
            let line =
                format!("{caller} asked for {operation}, and is not admitted to it: refused");
            let told = self.answer(&mut connection, &Answer::Refused(line.clone()));
            return said_as(told, caller_refused(line));
        }
        match self.machine.done(&request) {
            // Said done only once it is answered.
            Ok(done) => match self.answer(&mut connection, &done) {
                Ok(()) => Served {
                    priority: Priority::Info,
                    message: &DEVICE_SIGNER_OPERATION_DONE,
                    line: format!("{caller} asked for {operation}: done"),
                },
                Err(why) => lost(
                    &format!("{caller} asked for {operation}, which the TPM did"),
                    &why,
                ),
            },
            Err(refusal) => {
                let why = atomos_error::said(&refusal);
                let line = format!("{caller} asked for {operation}: refused, {why}");
                let told = self.answer(&mut connection, &Answer::Refused(why));
                said_as(
                    told,
                    Served {
                        priority: Priority::Warning,
                        message: &DEVICE_SIGNER_OPERATION_REFUSED,
                        line,
                    },
                )
            }
        }
    }

    /// `said` written on `connection`, within [`PATIENCE`] from now: the
    /// caller's wait to take it, on its own, whatever the request's read or
    /// the TPM's work took before.
    ///
    /// # Errors
    ///
    /// [`Error::Unencoded`] where the answer is no record of the protocol,
    /// [`Error::Unsent`] where the caller was gone or took nothing in time.
    fn answer(&self, connection: &mut Answered<C>, said: &Answer) -> Result<(), Error> {
        connection.set_deadline(Some(self.clock.now() + PATIENCE));
        let record = said.encoded().map_err(Error::Unencoded)?;
        connection.write_all(&record).map_err(Error::Unsent)
    }

    /// `said` written on `connection` whose request is not read, and the
    /// connection left so that the answer reaches the caller: its reading
    /// shut, so that nothing more comes, and what came before taken off,
    /// which then ends at once -- a socket closed with a record unread
    /// resets its peer, whose answer is lost with it (Linux's
    /// `unix_release_sock`).
    ///
    /// # Errors
    ///
    /// As [`Self::answer`].
    fn answered_unread(&self, connection: &mut Answered<C>, said: &Answer) -> Result<(), Error> {
        let told = self.answer(connection, said);
        let _shut = connection.get_ref().shutdown(std::net::Shutdown::Read);
        while matches!(connection.read(&mut [0; 1]), Ok(1..)) {}
        told
    }
}

/// A connection the signer answers, its waits on the caller reckoned on
/// `C`.
type Answered<C> = Uninterrupted<UnixStream, C>;

/// What the journal is told of a refusal: `served`, where the refusal was
/// given; where it was not, that it was lost, its line the act.
fn said_as(told: Result<(), Error>, served: Served) -> Served {
    match told {
        Ok(()) => served,
        Err(why) => lost(&served.line, &why),
    }
}

/// An answer to `act` not given, and why ([`DEVICE_SIGNER_ANSWER_LOST`]).
fn lost(act: &str, why: &Error) -> Served {
    Served {
        priority: Priority::Warning,
        message: &DEVICE_SIGNER_ANSWER_LOST,
        line: format!(
            "{act}, and the answer could not be given: {}",
            atomos_error::said(why)
        ),
    }
}

/// The one request on `connection`: its first record.
fn read<C: Clock>(connection: &mut Answered<C>) -> Result<Request, Error> {
    let record = atomos_signer::client::record_of(connection).map_err(Error::Unreceived)?;
    Ok(Request::read(&record)?)
}

/// Why a request or the image's admissions could not be read, or an answer
/// not given.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The connection brought no record.
    #[error("nothing could be received")]
    Unreceived(#[source] std::io::Error),
    /// Its record is no request of the protocol.
    #[error(transparent)]
    Unread(#[from] atomos_signer::protocol::Unread),
    /// The answer is no record of the protocol.
    #[error("the answer is no record of the protocol")]
    Unencoded(#[source] atomos_signer::protocol::Unread),
    /// The caller was gone, or took nothing in time.
    #[error("the caller did not take it")]
    Unsent(#[source] std::io::Error),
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

    use atomos_journal::notify::{ALIVE, Systemd, Told};
    use atomos_signer::protocol::Operation;

    use super::{Error, Machine, Served, Signer, admissions};

    /// Requirement: D-20261224-1434-20 item 1 -- the signer, watched as
    /// every service of atomos's own that runs until it is stopped, tells
    /// systemd it is alive while it waits for a caller, its wait cut at
    /// each beat, and ends idle as before. Technique: a watchdog of two
    /// milliseconds and nobody connecting for a hundred. Oracle:
    /// `sd_watchdog_enabled(3)` -- told every half of the watchdog's time;
    /// a wait not cut would wait the hundred out at once, and tell nothing.
    #[test]
    fn the_signer_is_alive_at_every_beat_while_nobody_asks() {
        let directory = atomos_testkit::shallow::directory("signer-beat").expect("a directory");
        let listener = std::os::unix::net::UnixListener::bind(directory.path().join("socket"))
            .expect("listening");
        let told = Told::watched(Duration::from_millis(2));
        signer(listener, directory.path())
            .serve(
                Duration::from_millis(100),
                &mut drop::<Served>,
                &mut told.clone(),
            )
            .expect("ended idle");
        let said = told.states();
        assert_ne!(said, Vec::<String>::new());
        assert!(said.iter().all(|said| said == ALIVE), "{said:?}");
    }

    /// Verifies: REQ-TPM-9. Technique: fault-injection. Oracle: specification.
    #[test]
    fn the_image_s_admissions_are_read_and_a_list_missing_or_not_one_named_by_its_path() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("admitted");
        assert!(matches!(admissions(&path), Err(Error::Unopened { .. })));
        std::fs::write(&path, "a.service journal-anchor.check\n").expect("written");
        assert!(
            admissions(&path)
                .expect("read")
                .admits("a.service", Operation::CheckJournalAnchor)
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

    /// Verifies: REQ-TPM-33, REQ-TPM-9. Technique: fault-injection.
    /// Oracle: specification. The breaker of an image that admits a unit
    /// other than Setup's installation unit to make a key: its list is no
    /// list, the unit and the operation named, and the signer serves none
    /// of it; the same line for the installation's unit is read.
    #[test]
    fn a_list_admitting_a_key_s_making_to_another_unit_than_the_installation_is_no_list() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("admitted");
        for operation in [
            "journal-anchor.create",
            "brake-checkpoint.create",
            "attestation.create",
        ] {
            std::fs::write(&path, format!("a.service {operation}\n")).expect("written");
            let refused = admissions(&path).expect_err("refused");
            assert!(matches!(refused, Error::Unlisted { .. }), "{refused:?}");
            assert!(
                atomos_error::said(&refused).ends_with(&format!(
                    "a.service is admitted to {operation}, which makes a key: only \
                     atomos-setup.service makes keys, at the installation"
                )),
                "{refused:?}"
            );
            std::fs::write(&path, format!("atomos-setup.service {operation}\n")).expect("written");
            assert!(admissions(&path).expect("read").admits(
                "atomos-setup.service",
                Operation::named(operation).expect("one")
            ));
        }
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
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_connection_not_accepted_is_waited_out_and_accepting_again_said() {
        let directory = atomos_testkit::shallow::directory("signer-serving").expect("a directory");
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
                        messages.push(served.message.id);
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

    /// Verifies: REQ-TPM-37. Technique: fault-injection. Oracle:
    /// specification. An answer longer than the protocol carries is never
    /// sent cut short: nothing is written, and it is said lost, naming the
    /// act and why, as any answer not given.
    #[test]
    fn an_answer_the_protocol_cannot_carry_is_not_given_and_said_lost_with_why() {
        use std::io::Read as _;
        let directory = atomos_testkit::shallow::directory("signer-serving").expect("a directory");
        let listener = std::os::unix::net::UnixListener::bind(directory.path().join("socket"))
            .expect("listening");
        let signer = signer(listener, directory.path());
        let (mine, theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
        let mut connection = atomos_cryptography::tls::Uninterrupted::new(mine, super::PATIENCE);
        let unsent = signer
            .answer(
                &mut connection,
                &atomos_signer::protocol::Answer::Signed(vec![0; 5000]),
            )
            .expect_err("not given");
        assert!(matches!(unsent, Error::Unencoded(_)), "{unsent:?}");
        drop(connection);
        let mut written = Vec::new();
        (&theirs).read_to_end(&mut written).expect("the end");
        assert!(written.is_empty(), "{written:?}");
        let said = super::lost(
            "a.service (process 1) asked for attestation.quote, which the TPM did",
            &unsent,
        );
        assert_eq!(said.message.id, "device-signer-answer-lost");
        assert_eq!(
            said.line,
            "a.service (process 1) asked for attestation.quote, which the TPM did, and the \
             answer could not be given: the answer is no record of the protocol: a field of \
             5000 bytes, more than the 4200 it may be"
        );
    }

    /// Verifies: REQ-TPM-9. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_socket_that_takes_no_connection_or_was_shut_down_ends_the_signer() {
        let directory = atomos_testkit::shallow::directory("signer-serving").expect("a directory");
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
