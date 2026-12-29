// SPDX-License-Identifier: GPL-3.0-or-later

//! Varlink on GLib's main loop: a connection to a service's socket over
//! GIO, a call sent, and its replies read as they come, each a JSON object
//! ended by a NUL byte (decision 0136), read and written by
//! `atomos-varlink`'s messages. GIO's own asynchronous reads keep the main
//! thread free (the rulebook, R12.1 and R12.4); `atomos-varlink`'s client
//! waits, and is for programs without a main loop.
//!
//! What a service sends is cut into replies, and bounded, by
//! `atomos-varlink`'s one framer, as its own connection's is: a reply
//! longer than [`LIMIT`] ends the connection, and no read takes more than
//! the framer has room for (the rulebook, R18.2); and so is how long it is
//! waited for -- a call's reply,
//! and a stream's first, within the deadline the caller gives. A stream's
//! later replies come as what they tell changes, and are waited for as
//! long as the stream is followed.
//!
//! A stream is followed with no timer (decision 0217 as amended
//! 2026-12-24): a service's socket is systemd's, which holds it from
//! `sockets.target` on and starts the service for a connection, queued
//! until the service accepts it (systemd.socket(5)), so no wait stands in
//! for a service not started yet or restarting. A call that cannot be
//! made -- the socket missing, or refusing -- is said once, and the follow
//! ends; a stream that ends after it took a reply is called again at
//! once, and that connection is what starts its service again; one that
//! ends before it took any is said, and the follow ends ([`follow`]).

use std::path::Path;

use atomos_varlink::framer::{self, Framer};
use atomos_varlink::message::{self, Call, Message, Reply};
use gio::prelude::*;

/// The longest reply read: a power state or a network model's answer is a
/// few kilobytes.
pub const LIMIT: usize = 1024 * 1024;

/// How much is read at a time.
const CHUNK: usize = 16 * 1024;

/// Why a call failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The socket could not be reached, read or written.
    #[error("the service's socket failed")]
    Socket(#[source] glib::Error),
    /// The service ended the connection before its reply ended.
    #[error("the service ended the connection")]
    Ended,
    /// A reply longer than [`LIMIT`], or more sent ahead of being read
    /// than the framer holds.
    #[error("the service's replies break their bounds")]
    Framing(#[from] framer::Error),
    /// What came is no reply.
    #[error("the service's reply breaks the protocol")]
    Protocol(#[from] message::Error),
    /// The service sent a call where a reply belongs.
    #[error("the service sent a call where a reply belongs")]
    NoReply,
    /// The service answered with an error.
    #[error("the service answered {0}")]
    Failed(String),
    /// The service did not answer within the deadline.
    #[error("the service did not answer within {0:?}")]
    Silent(std::time::Duration),
}

impl Error {
    /// Whether the service answered with the error `name`.
    #[must_use]
    pub fn is(&self, name: &str) -> bool {
        matches!(self, Self::Failed(failed) if failed == name)
    }
}

/// Varlink's own error for a call the service does not allow the caller.
pub const PERMISSION_DENIED: &str = "org.varlink.service.PermissionDenied";

/// A connection to a service.
#[derive(Debug)]
pub struct Connection {
    /// The socket's connection, kept open while it is read.
    connection: gio::SocketConnection,
    /// What came and is not read yet.
    framer: Framer,
}

impl Connection {
    /// A connection to the socket at `path`.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`] where the socket cannot be reached.
    pub async fn open(path: &Path) -> Result<Self, Error> {
        let address = gio::UnixSocketAddress::new(path);
        let connection = gio::SocketClient::new()
            .connect_future(&address)
            .await
            .map_err(Error::Socket)?;
        Ok(Self {
            connection,
            framer: Framer::new(LIMIT),
        })
    }

    /// Sends `call`.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`] where it could not be written.
    pub async fn send(&self, call: &Call) -> Result<(), Error> {
        let mut bytes = call.json();
        bytes.push(0);
        self.connection
            .output_stream()
            .write_all_future(bytes, glib::Priority::DEFAULT)
            .await
            .map_err(|(_, error)| Error::Socket(error))?;
        Ok(())
    }

    /// The next reply: its parameters and whether another follows.
    ///
    /// # Errors
    ///
    /// [`Error`] where none came, or it is an error's.
    pub async fn receive(&mut self) -> Result<Reply, Error> {
        loop {
            if let Some(framed) = self.framer.pop()? {
                return match message::read(&framed.message)? {
                    Message::Reply(reply) => match &reply.error {
                        Some(error) => Err(Error::Failed(error.clone())),
                        None => Ok(reply),
                    },
                    Message::Call(_) => Err(Error::NoReply),
                };
            }
            let room = self.framer.room()?.min(CHUNK);
            let read = self
                .connection
                .input_stream()
                .read_bytes_future(room, glib::Priority::DEFAULT)
                .await
                .map_err(Error::Socket)?;
            if read.is_empty() {
                return Err(Error::Ended);
            }
            self.framer.push(&read)?;
        }
    }
}

/// A connection to the socket at `path`, `call` sent on it.
///
/// # Errors
///
/// [`Error::Socket`] where the socket cannot be reached or written.
async fn sent(path: &Path, call: &Call) -> Result<Connection, Error> {
    let connection = Connection::open(path).await?;
    connection.send(call).await?;
    Ok(connection)
}

/// `method` called once on the socket at `path` with `parameters`, and its
/// reply, within `deadline`.
///
/// # Errors
///
/// [`Error`] where the call could not be made, was refused, or was not
/// answered in time.
pub async fn call(
    path: &Path,
    method: &str,
    parameters: atomos_json::Map<String, atomos_json::Value>,
    deadline: std::time::Duration,
) -> Result<Reply, Error> {
    let answered = async {
        sent(path, &Call::new(method, parameters))
            .await?
            .receive()
            .await
    };
    glib::future_with_timeout(deadline, answered)
        .await
        .map_err(|_| Error::Silent(deadline))?
}

/// What a follower does after a reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    /// Reads the stream's next reply.
    Continue,
    /// Ends the stream and calls again at once, on a new connection: a
    /// stream that asks to be subscribed to anew.
    Again,
}

/// Follows `call`, a call with `more`, on the socket at `path`, its first
/// reply within `deadline`: each reply, and the failure that ends a
/// stream, handed to `each`, which says after a reply what comes next
/// ([`Flow`]); what it says after a failure is not read, as the failure
/// ended the stream. A call that cannot be made -- the connection or the
/// call's sending fails -- is handed on once, and the follow ends.
///
/// A stream's end is the event it is called again on, at once: the service
/// stopped or started again, and the connection made again is what
/// systemd starts it again for. A stream that ran -- it took a reply that
/// continues, or was asked for anew -- is called again whatever ended it.
/// One that ended before it ran -- the connection ended or failed under
/// it, or its one reply was final -- is called once more, and a second
/// such in a row ends the follow: a service that ends every stream so,
/// failing or not, is not called again as fast as the loop turns. An
/// answer that refuses the call -- an error answered, a reply that breaks
/// the protocol, no first reply within `deadline` -- ends a stream that
/// has not run, and the follow with it. A service that keeps failing is
/// bounded by its unit's restarts: once systemd gives its socket up, the
/// connection fails and the follow ends.
pub async fn follow(
    path: std::path::PathBuf,
    call: Call,
    deadline: std::time::Duration,
    mut each: impl FnMut(Result<Reply, Error>) -> Flow,
) {
    // Whether the stream before this one ended before it ran.
    let mut unran = false;
    loop {
        let mut connection = match sent(&path, &call).await {
            Ok(connection) => connection,
            Err(error) => {
                each(Err(error));
                return;
            }
        };
        let mut taken = false;
        let mut ran = false;
        loop {
            let reply = if taken {
                connection.receive().await
            } else {
                glib::future_with_timeout(deadline, connection.receive())
                    .await
                    .unwrap_or(Err(Error::Silent(deadline)))
            };
            match reply {
                Ok(reply) => {
                    let continues = reply.continues;
                    taken = true;
                    if each(Ok(reply)) == Flow::Again {
                        ran = true;
                        break;
                    }
                    // The service's final reply ends the stream, though it
                    // may keep the connection open.
                    if !continues {
                        break;
                    }
                    ran = true;
                }
                Err(error) => {
                    let ended = matches!(error, Error::Ended | Error::Socket(_));
                    each(Err(error));
                    if !taken && !ended {
                        return;
                    }
                    break;
                }
            }
        }
        if !ran && unran {
            return;
        }
        unran = !ran;
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, Write};
    use std::os::unix::net::UnixListener;

    use atomos_testkit::timeout::Timeout;

    use super::{CHUNK, Call, Connection, Error, LIMIT, PERMISSION_DENIED, Reply, call, framer};

    // Each test's directory for its socket is a shallow one, as the code under
    // test connects to it by its path (§5d rule 31).

    /// A service that answers the one call it is sent with `bytes`, and
    /// then ends the connection; and what a call to it ends in.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn answered(bytes: Vec<u8>) -> Result<Reply, Error> {
        let directory = atomos_testkit::shallow::directory("settings")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let path = directory.path().join("socket");
        let listener = UnixListener::bind(&path)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let service = std::thread::spawn(move || {
            let (stream, _) = listener
                .accept()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let mut call = Vec::new();
            let mut reader = std::io::BufReader::new(&stream);
            reader
                .read_until(0, &mut call)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            // A client that stops reading a reply too long ends the
            // connection: what is not written then is not the test's.
            let _ = (&stream).write_all(&bytes);
        });
        let reply = glib::MainContext::new().block_on(call(
            &path,
            "de.ts13.atomos.Test.Ask",
            atomos_json::Map::new(),
            Timeout::Answer.duration(),
        ));
        service
            .join()
            .unwrap_or_else(|_| panic!("the test's service panicked"));
        reply
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_call_on_a_connection_the_service_closed_is_the_socket_s_failure() {
        let directory = atomos_testkit::shallow::directory("settings")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let path = directory.path().join("socket");
        let listener = UnixListener::bind(&path)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let service = std::thread::spawn(move || {
            // Accepted and closed at once, before anything is read.
            drop(listener.accept());
        });
        let sent = glib::MainContext::new().block_on(async {
            let connection = Connection::open(&path).await?;
            service
                .join()
                .unwrap_or_else(|_| panic!("the test's service panicked"));
            connection
                .send(&Call::new(
                    "de.ts13.atomos.Test.Ask",
                    atomos_json::Map::new(),
                ))
                .await
        });
        assert!(matches!(sent, Err(Error::Socket(_))), "{sent:?}");
    }

    #[test]
    fn a_reply_is_read_up_to_its_nul_byte() {
        let reply = answered(b"{\"parameters\": {\"a\": 1}}\0".to_vec());
        assert!(
            reply
                .as_ref()
                .is_ok_and(|reply| reply.parameters.contains_key("a")),
            "{reply:?}"
        );
    }

    #[test]
    fn an_error_answered_is_the_call_s_failure() {
        let reply = answered(format!("{{\"error\": \"{PERMISSION_DENIED}\"}}\0").into_bytes());
        assert!(
            reply
                .as_ref()
                .is_err_and(|error| error.is(PERMISSION_DENIED) && !error.is("x")),
            "{reply:?}"
        );
    }

    #[test]
    fn a_call_where_a_reply_belongs_is_refused() {
        let reply = answered(b"{\"method\": \"de.ts13.atomos.Test.Back\"}\0".to_vec());
        assert!(matches!(reply, Err(Error::NoReply)), "{reply:?}");
    }

    #[test]
    fn a_reply_of_the_limit_is_read_and_one_a_byte_longer_is_not() {
        let of = |length: usize| {
            let head = b"{\"parameters\": {\"a\": \"";
            let tail = b"\"}}";
            let mut bytes = head.to_vec();
            bytes.resize(length - tail.len(), b'x');
            bytes.extend_from_slice(tail);
            assert_eq!(bytes.len(), length);
            bytes.push(0);
            bytes
        };
        let reply = answered(of(LIMIT));
        assert!(reply.is_ok(), "{:?}", reply.map(|_| ()));
        let reply = answered(of(LIMIT + 1));
        assert!(
            matches!(reply, Err(Error::Framing(framer::Error::TooLong(LIMIT)))),
            "{reply:?}"
        );
    }

    #[test]
    fn a_reply_longer_than_the_limit_ends_the_call() {
        // Refused once its unended bytes pass the limit, before it is held
        // whole: the framer's bound, said with its cause.
        let reply = answered(vec![b' '; LIMIT + CHUNK]);
        assert!(
            matches!(reply, Err(Error::Framing(framer::Error::TooLong(LIMIT)))),
            "{reply:?}"
        );
        let Err(error) = reply else {
            panic!("a reply past the limit read");
        };
        assert_eq!(
            atomos_error::said(&error),
            format!(
                "the service's replies break their bounds: a message is longer than the \
                 {LIMIT} bytes the connection takes"
            )
        );
    }

    #[test]
    fn a_connection_ended_within_a_reply_is_said() {
        let reply = answered(b"{\"parameters\":".to_vec());
        assert!(matches!(reply, Err(Error::Ended)), "{reply:?}");
        assert!(!Error::Ended.is(PERMISSION_DENIED));
    }

    /// A stream followed with no timer (decision 0217 as amended
    /// 2026-12-24): its call answered once the service accepts the
    /// connection its socket queued, made again at once after a stream
    /// that took a reply, and the follow ended where a call cannot be made
    /// or a stream took no reply.
    mod following {
        use std::cell::RefCell;
        use std::io::{BufRead, ErrorKind, Write};
        use std::os::unix::net::{UnixListener, UnixStream};
        use std::path::{Path, PathBuf};
        use std::rc::Rc;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        use atomos_testkit::timeout::Timeout;

        use crate::varlink::{Call, Error, Flow, Reply, follow};

        /// A reply after which more follow.
        const MORE: &[u8] = b"{\"parameters\": {}, \"continues\": true}\0";

        /// A stream's final reply.
        const FINAL: &[u8] = b"{\"parameters\": {}}\0";

        /// A call that asks for more replies, as a page follows a service.
        fn subscription() -> Call {
            Call {
                method: String::from("de.ts13.atomos.Test.Follow"),
                more: true,
                ..Call::default()
            }
        }

        /// A socket listening at `path`, as systemd's socket unit holds one
        /// for its service.
        fn listening(path: &Path) -> UnixListener {
            UnixListener::bind(path)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        }

        /// The next connection `listener` queued.
        #[expect(
            clippy::disallowed_methods,
            reason = "a test's own server accepts its own client (decision 0381)"
        )]
        fn accepted(listener: &UnixListener) -> UnixStream {
            listener.accept().map_or_else(
                |error| panic!("{}", atomos_error::said(&error)),
                |(stream, _)| stream,
            )
        }

        /// The call on `stream` read whole, up to its NUL byte.
        fn read_call(stream: &UnixStream) {
            let mut call = Vec::new();
            std::io::BufReader::new(stream)
                .read_until(0, &mut call)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }

        /// The call on `stream` read, and answered with `reply`.
        fn answer(stream: &UnixStream, reply: &[u8]) {
            read_call(stream);
            let mut writer = stream;
            writer
                .write_all(reply)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }

        /// The class of what a follower was handed: a reply, the end of its
        /// connection, a socket's failure, or another failure as it is said.
        fn class(handed: &Result<Reply, Error>) -> String {
            match handed {
                Ok(_) => String::from("reply"),
                Err(Error::Ended) => String::from("ended"),
                Err(Error::Socket(_)) => String::from("socket"),
                Err(other) => other.to_string(),
            }
        }

        /// The classes of what a follower was handed, in order ([`class`]).
        type Handed = Rc<RefCell<Vec<String>>>;

        /// A follower's `each` that records the class of what it is handed
        /// ([`class`]) and says after a reply what `after` says of the
        /// replies handed so far; and the record.
        fn recorded(
            after: impl Fn(usize) -> Flow + 'static,
        ) -> (Handed, impl FnMut(Result<Reply, Error>) -> Flow + 'static) {
            let handed: Handed = Rc::default();
            let record = Rc::clone(&handed);
            let each = move |result: Result<Reply, Error>| {
                record.borrow_mut().push(class(&result));
                after(
                    record
                        .borrow()
                        .iter()
                        .filter(|kind| kind.as_str() == "reply")
                        .count(),
                )
            };
            (handed, each)
        }

        /// The subscription followed on the socket at `path` until the
        /// follow ends, within an answer's bound.
        fn followed_to_its_end(path: PathBuf, each: impl FnMut(Result<Reply, Error>) -> Flow) {
            let ended = glib::MainContext::new().block_on(glib::future_with_timeout(
                Timeout::Answer.duration(),
                follow(path, subscription(), Timeout::Answer.duration(), each),
            ));
            assert!(ended.is_ok(), "the follow went on past an answer's bound");
        }

        /// Turns `context` until `done` holds. Each turn blocks in the
        /// context's own poll, woken by the dispatch that changes what
        /// `done` reads -- or by an answer's bound, whose timeout source
        /// marks it passed, which fails the test saying `what`.
        fn turned_until(context: &glib::MainContext, what: &str, done: impl Fn() -> bool) {
            let passed = Arc::new(AtomicBool::new(false));
            let bound = glib::timeout_source_new(
                Timeout::Answer.duration(),
                None,
                glib::Priority::DEFAULT,
                {
                    let passed = Arc::clone(&passed);
                    move || {
                        passed.store(true, Ordering::SeqCst);
                        glib::ControlFlow::Break
                    }
                },
            );
            bound.attach(Some(context));
            while !done() {
                assert!(
                    !passed.load(Ordering::SeqCst),
                    "{what}: not within an answer's bound"
                );
                context.iteration(true);
            }
            bound.destroy();
        }

        /// Requirement: a call to a service systemd has not started yet is
        /// answered once the service runs, on the one connection it was
        /// made on. Technique: state transition -- the socket listening and
        /// its service not accepting, then the service accepting. Oracle:
        /// systemd.socket(5) and listen(2) (a listening socket queues a
        /// connection until it is accepted).
        #[test]
        #[expect(
            clippy::disallowed_methods,
            reason = "a test's own server accepts its own client (decision 0381)"
        )]
        fn a_call_waits_in_the_socket_s_queue_until_its_service_accepts_it() {
            let directory = atomos_testkit::shallow::directory("settings")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let path = directory.path().join("socket");
            let listener = listening(&path);
            listener
                .set_nonblocking(true)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let (handed, each) = recorded(|_| Flow::Continue);
            let (done, finished) = std::sync::mpsc::channel::<()>();
            let context = glib::MainContext::new();
            context
                .with_thread_default(|| {
                    let following = glib::spawn_future_local(follow(
                        path,
                        subscription(),
                        Timeout::Answer.duration(),
                        each,
                    ));
                    // The service starts only once the call waits in the
                    // socket's queue, as systemd starts it for a connection.
                    let waiting: RefCell<Option<UnixStream>> = RefCell::default();
                    turned_until(&context, "the call waits in the socket's queue", || {
                        match listener.accept() {
                            Ok((stream, _)) => {
                                *waiting.borrow_mut() = Some(stream);
                                true
                            }
                            Err(error) if error.kind() == ErrorKind::WouldBlock => false,
                            Err(error) => panic!("{}", atomos_error::said(&error)),
                        }
                    });
                    let stream = waiting
                        .take()
                        .unwrap_or_else(|| panic!("no call waited in the queue"));
                    stream
                        .set_nonblocking(false)
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                    let service = std::thread::spawn(move || {
                        answer(&stream, MORE);
                        let _ = finished.recv();
                    });
                    turned_until(&context, "the reply is handed on", || {
                        !handed.borrow().is_empty()
                    });
                    assert_eq!(*handed.borrow(), ["reply"]);
                    // The connection answered was the one call made: the
                    // socket's queue holds none besides.
                    assert!(
                        matches!(listener.accept(), Err(error) if error.kind() == ErrorKind::WouldBlock),
                        "the socket's queue holds a second call"
                    );
                    following.abort();
                    let _ = done.send(());
                    service
                        .join()
                        .unwrap_or_else(|_| panic!("the test's service panicked"));
                })
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }

        /// Requirement: a stream that ended after it took a reply is called
        /// again at once, and a call that cannot be made is said once and
        /// ends the follow. Technique: equivalence partitioning of a
        /// stream's end, a case of each class in one sequence -- the
        /// service ends the connection after a reply (called again, and
        /// answered by the service accepting next), then ends it once its
        /// socket is gone (the call cannot be made: the follow ends).
        /// Oracle: systemd.socket(5) (a connection made again is what
        /// starts a service again), connect(2) (no socket at the path, no
        /// connection), the Varlink specification (a connection ended ends
        /// its call).
        #[test]
        fn a_stream_ended_after_a_reply_is_called_again_until_its_socket_is_gone() {
            let directory = atomos_testkit::shallow::directory("settings")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let path = directory.path().join("socket");
            let listener = listening(&path);
            let socket = path.clone();
            let service = std::thread::spawn(move || {
                // The first connection ended after its reply.
                answer(&accepted(&listener), MORE);
                // The second's reply; its socket then gone while the stream
                // is held, and the stream ended.
                let held = accepted(&listener);
                answer(&held, MORE);
                drop(listener);
                std::fs::remove_file(&socket)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                drop(held);
            });
            let (handed, each) = recorded(|_| Flow::Continue);
            followed_to_its_end(path, each);
            assert_eq!(
                *handed.borrow(),
                ["reply", "ended", "reply", "ended", "socket"]
            );
            service
                .join()
                .unwrap_or_else(|_| panic!("the test's service panicked"));
        }

        /// Requirement: a service whose socket is not there -- the Network
        /// Manager's on an image without it -- is said once, and the follow
        /// ends. Technique: equivalence partitioning, the class of a call
        /// that cannot be made on its first connection. Oracle: connect(2)
        /// (no socket at the path, no connection).
        #[test]
        fn a_socket_that_is_not_there_is_said_once_and_the_follow_ends() {
            let directory = atomos_testkit::shallow::directory("settings")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let (handed, each) = recorded(|_| Flow::Continue);
            followed_to_its_end(directory.path().join("socket"), each);
            assert_eq!(*handed.borrow(), ["socket"]);
        }

        /// Requirement: a stream that ends before it took a reply -- the
        /// service stopped under the call -- is called once more, and a
        /// second that ends so ends the follow, each end said. Technique:
        /// equivalence partitioning, the class of a stream's end with no
        /// reply taken, twice in a row. Oracle: the Varlink specification
        /// (a connection ended before the reply ends the call), listen(2)
        /// (a connection made waits in the socket's queue until it is
        /// accepted).
        #[test]
        #[expect(
            clippy::disallowed_methods,
            reason = "a test's own server accepts its own client (decision 0381)"
        )]
        fn a_stream_ended_before_any_reply_is_called_once_more_and_a_second_ends_the_follow() {
            let directory = atomos_testkit::shallow::directory("settings")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let path = directory.path().join("socket");
            let listener = listening(&path);
            let service = std::thread::spawn(move || {
                // Each call read whole, and its connection ended unanswered.
                read_call(&accepted(&listener));
                read_call(&accepted(&listener));
                listener
            });
            let (handed, each) = recorded(|_| Flow::Continue);
            followed_to_its_end(path, each);
            assert_eq!(*handed.borrow(), ["ended", "ended"]);
            let listener = service
                .join()
                .unwrap_or_else(|_| panic!("the test's service panicked"));
            listener
                .set_nonblocking(true)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert!(
                matches!(listener.accept(), Err(error) if error.kind() == ErrorKind::WouldBlock),
                "the socket's queue holds a second call"
            );
        }

        /// What a follower was handed by the time a service of the test's
        /// own -- each of two calls answered with `reply`, its connection
        /// then held open, as Varlink lets a service hold it -- answered
        /// the second, the follower saying after each reply what `after`
        /// says.
        fn called_twice(
            reply: &'static [u8],
            after: impl Fn(usize) -> Flow + 'static,
        ) -> Vec<String> {
            let directory = atomos_testkit::shallow::directory("settings")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let path = directory.path().join("socket");
            let listener = listening(&path);
            let (done, finished) = std::sync::mpsc::channel::<()>();
            let service = std::thread::spawn(move || {
                let held: Vec<UnixStream> = (0..2)
                    .map(|_| {
                        let stream = accepted(&listener);
                        answer(&stream, reply);
                        stream
                    })
                    .collect();
                let _ = finished.recv();
                drop(held);
            });
            let (handed, each) = recorded(after);
            let context = glib::MainContext::new();
            context
                .with_thread_default(|| {
                    let following = glib::spawn_future_local(follow(
                        path,
                        subscription(),
                        Timeout::Answer.duration(),
                        each,
                    ));
                    turned_until(&context, "the second call is answered", || {
                        handed.borrow().len() == 2
                    });
                    following.abort();
                })
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let _ = done.send(());
            service
                .join()
                .unwrap_or_else(|_| panic!("the test's service panicked"));
            handed.borrow().clone()
        }

        /// Requirement: a stream whose one reply is final ends with it, on
        /// a connection the service keeps open, and is called once more; a
        /// second such ends the follow, no third call made. Technique:
        /// state transition, a final reply twice in a row. Oracle: the
        /// Varlink specification (a reply without `continues` is the call's
        /// last), listen(2) (a call made waits in the socket's queue).
        #[test]
        #[expect(
            clippy::disallowed_methods,
            reason = "a test's own server accepts its own client (decision 0381)"
        )]
        fn a_stream_s_final_reply_is_called_once_more_and_a_second_ends_the_follow() {
            let directory = atomos_testkit::shallow::directory("settings")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let path = directory.path().join("socket");
            let listener = listening(&path);
            let (done, finished) = std::sync::mpsc::channel::<()>();
            let service = std::thread::spawn(move || {
                let held: Vec<UnixStream> = (0..2)
                    .map(|_| {
                        let stream = accepted(&listener);
                        answer(&stream, FINAL);
                        stream
                    })
                    .collect();
                let _ = finished.recv();
                drop(held);
                listener
            });
            let (handed, each) = recorded(|_| Flow::Continue);
            followed_to_its_end(path, each);
            let _ = done.send(());
            assert_eq!(*handed.borrow(), ["reply", "reply"]);
            let listener = service
                .join()
                .unwrap_or_else(|_| panic!("the test's service panicked"));
            listener
                .set_nonblocking(true)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert!(
                matches!(listener.accept(), Err(error) if error.kind() == ErrorKind::WouldBlock),
                "the socket's queue holds a third call"
            );
        }

        /// Requirement: a stream its follower asks for anew after a reply
        /// is called again at once. Technique: state transition, the first
        /// reply answered with [`Flow::Again`] on a connection the service
        /// holds open. Oracle: decision 0217, point 4 (a stream that asks
        /// to be subscribed to anew is subscribed to again).
        #[test]
        fn a_stream_asked_for_anew_is_called_again_at_once() {
            assert_eq!(
                called_twice(MORE, |taken| if taken == 1 {
                    Flow::Again
                } else {
                    Flow::Continue
                }),
                ["reply", "reply"]
            );
        }
    }
}
