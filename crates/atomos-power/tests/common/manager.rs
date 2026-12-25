// SPDX-License-Identifier: Apache-2.0

//! systemd's manager played on a socket of the test's own, as it answers
//! on its private socket (`/run/systemd/private`, systemd 257): each
//! connection authenticated with `EXTERNAL` and spoken to without a bus,
//! each call kept with its object, interface, member, destination and
//! arguments, and answered as the test says -- a job, another job, a
//! refusal, an answer of another shape, or a job late.

use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, channel};
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_dbus::authentication::Guid;
use atomos_dbus::message::Message;
use atomos_dbus::names::ObjectPath;
use atomos_dbus::peer_to_peer::PeerConnection;
use atomos_dbus::value::Value;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall_process::Errno;
use atomos_testkit::timeout::Timeout;

/// The job the played manager names.
pub(crate) const JOB: &str = "/org/freedesktop/systemd1/job/42";

/// The job the played manager names for [`Answer::Next`]: the one after
/// [`JOB`].
pub(crate) const NEXT: &str = "/org/freedesktop/systemd1/job/43";

/// The error a refusal is, as systemd names one.
pub(crate) const REFUSAL: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.systemd1.TransactionIsDestructive",
);

/// How the played manager answers a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    /// With [`JOB`].
    Job,
    /// With [`NEXT`].
    Next,
    /// With [`JOB`], its connection taken up and its answer each sent
    /// only after the wait.
    Late(Duration),
    /// With the error [`REFUSAL`].
    Refused,
    /// With a string, where a job's path belongs.
    Garbled,
}

/// A call the played manager was made.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Called {
    /// Its object.
    pub(crate) path: String,
    /// Its interface.
    pub(crate) interface: String,
    /// Its member.
    pub(crate) member: String,
    /// Its destination.
    pub(crate) destination: String,
    /// Its arguments.
    pub(crate) arguments: Vec<Value>,
}

/// systemd's manager, played.
pub(crate) struct Manager {
    directory: tempfile::TempDir,
    calls: Receiver<Called>,
    /// The test's end of a pair whose other end the manager's thread polls
    /// beside its listener: closed as the manager is dropped, which the
    /// thread hears as its end hung up.
    stop: Option<UnixStream>,
    thread: Option<JoinHandle<()>>,
}

impl Manager {
    /// The manager listening, answering its calls by `answers` in turn and
    /// by the last once they are used up.
    pub(crate) fn start(answers: &[Answer]) -> Self {
        // A socket's address holds 107 bytes of its path: a shallow
        // directory, wherever the checkout lies (§5d rule 31).
        let directory = atomos_testkit::shallow::directory("manager")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let listener = UnixListener::bind(directory.path().join("private"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        listener
            .set_nonblocking(true)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let (sender, calls) = channel();
        let (stop, stopping) =
            UnixStream::pair().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut answers = answers.to_vec();
        let thread = std::thread::spawn(move || {
            loop {
                // A connection asked for, or the stop: whichever the kernel
                // says first, for as long as the manager lives.
                let mut ready = [
                    PollFd::new(&listener, PollFlags::IN),
                    PollFd::new(&stopping, PollFlags::IN),
                ];
                match poll(&mut ready, None) {
                    Ok(_) | Err(Errno::INTR) => {}
                    Err(error) => panic!("the manager's poll: {}", atomos_error::said(&error)),
                }
                if !ready[1].revents().is_empty() {
                    return;
                }
                // A connection that went before it was taken leaves nothing
                // to accept: the listener does not wait.
                let Ok((stream, _)) = listener.accept() else {
                    continue;
                };
                let answer = if answers.len() > 1 {
                    answers.remove(0)
                } else {
                    answers[0]
                };
                if let Some(called) = answered(OwnedFd::from(stream), answer) {
                    let _ = sender.send(called);
                }
            }
        });
        Self {
            directory,
            calls,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    /// Where it listens, as a D-Bus address.
    pub(crate) fn address(&self) -> String {
        format!("unix:path={}", self.socket().display())
    }

    /// Its socket.
    pub(crate) fn socket(&self) -> PathBuf {
        self.directory.path().join("private")
    }

    /// The next call it was made, within a test's wait for an answer.
    pub(crate) fn called(&self) -> Called {
        atomos_testkit::waited::received(&self.calls, Timeout::Answer)
            .unwrap_or_else(|error| panic!("no call came: {}", atomos_error::said(&error)))
    }
}

impl Drop for Manager {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// One connection served: its call read, kept and answered by `answer`.
fn answered(socket: OwnedFd, answer: Answer) -> Option<Called> {
    let within = Timeout::Answer.duration();
    let late = || {
        if let Answer::Late(wait) = answer {
            #[expect(
                clippy::disallowed_methods,
                reason = "answered late on purpose, by the wait the test asks for"
            )]
            std::thread::sleep(wait);
        }
    };
    late();
    let mut connection = PeerConnection::accept(socket, Guid::new([7; 16]), within).ok()?;
    let call = connection.receive(within).ok()??;
    let called = Called {
        path: call.path().map_or_default(ToString::to_string),
        interface: call.interface().map_or_default(ToString::to_string),
        member: call.member().map_or_default(ToString::to_string),
        destination: call.destination().map_or_default(ToString::to_string),
        arguments: call.body().map_or_default(<[Value]>::to_vec),
    };
    late();
    let job = |job: &str| {
        Message::method_return(&call).and_then(|reply| {
            reply.with_body(vec![Value::ObjectPath(
                ObjectPath::read(job).expect("a job's path"),
            )])
        })
    };
    let reply = match answer {
        Answer::Job | Answer::Late(_) => job(JOB),
        Answer::Next => job(NEXT),
        Answer::Refused => Message::error(&call, REFUSAL, "refused by the test"),
        Answer::Garbled => Message::method_return(&call)
            .and_then(|reply| reply.with_body(vec![Value::from("no job")])),
    }
    .expect("an answer");
    connection.send(&reply, within).ok()?;
    Some(called)
}
