// SPDX-License-Identifier: Apache-2.0

//! systemd's manager played on a socket of the test's own, as it answers
//! on its private socket (`/run/systemd/private`, systemd 257): each
//! connection authenticated with `EXTERNAL` and spoken to without a bus,
//! each call kept with its object, interface, member, destination and
//! arguments, and answered as the test says -- a job, another job, a
//! refusal, an answer of another shape, or a job late.

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_dbus::authentication::Guid;
use atomos_dbus::message::Message;
use atomos_dbus::names::ObjectPath;
use atomos_dbus::peer_to_peer::PeerConnection;
use atomos_dbus::value::Value;
use atomos_testkit::timeout::Timeout;

/// The job the played manager names.
pub(crate) const JOB: &str = "/org/freedesktop/systemd1/job/42";

/// The job the played manager names for [`Answer::Next`]: the one after
/// [`JOB`].
pub(crate) const NEXT: &str = "/org/freedesktop/systemd1/job/43";

/// The error a refusal is, as systemd names one.
pub(crate) const REFUSAL: &str = "org.freedesktop.systemd1.TransactionIsDestructive";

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
    stopped: Arc<AtomicBool>,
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
        let stopped = Arc::new(AtomicBool::new(false));
        let answers = Arc::new(Mutex::new(answers.to_vec()));
        let thread = {
            let stopped = Arc::clone(&stopped);
            std::thread::spawn(move || {
                // Ordering: Relaxed -- a stop flag that is only polled; on seeing it the
                // thread ends and reads nothing the test wrote before setting it.
                while !stopped.load(Ordering::Relaxed) {
                    let Ok((stream, _)) = listener.accept() else {
                        #[expect(
                            clippy::disallowed_methods,
                            reason = "debt (ci/pauses.tsv): the listener asked every 5 ms for a connection; the event it should wait on instead: the listener readable, polled beside a descriptor of the stop"
                        )]
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    };
                    let answer = {
                        let mut answers = answers.lock().expect("the answers");
                        if answers.len() > 1 {
                            answers.remove(0)
                        } else {
                            answers[0]
                        }
                    };
                    if let Some(called) = answered(OwnedFd::from(stream), answer) {
                        let _ = sender.send(called);
                    }
                }
            })
        };
        Self {
            directory,
            calls,
            stopped,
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
        self.calls
            .recv_timeout(Timeout::Answer.duration())
            .unwrap_or_else(|error| panic!("no call came: {}", atomos_error::said(&error)))
    }
}

impl Drop for Manager {
    fn drop(&mut self) {
        // Ordering: Relaxed -- a flag alone, which guards no other memory: no ordering
        // is needed beyond its own, and the join below waits for the thread.
        self.stopped.store(true, Ordering::Relaxed);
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
