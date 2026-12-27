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

/// What a follower does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    /// After a reply, reads the next; after a failure, calls again once
    /// the wait after a failure is over.
    Continue,
    /// Calls again on a new connection: at once where the stream had
    /// taken a reply in -- a stream that asks to be subscribed to anew --,
    /// after the wait where it had not, so that a stream that never takes
    /// is not called again and again.
    Again,
}

/// How long a follower first waits before it calls again after a failure:
/// the service restarting, or not started yet.
pub const RETRY: std::time::Duration = std::time::Duration::from_secs(2);

/// The longest wait after failures in a row, each wait twice the one
/// before: a service that stays away, or refuses, is asked once a minute.
pub const RETRY_LIMIT: std::time::Duration = std::time::Duration::from_mins(1);

/// Follows `call`, a call with `more`, on the socket at `path`, its first
/// reply within `deadline`: each reply -- or the failure that ended the
/// stream -- handed to `each`, which says what comes next ([`Flow`]). The
/// wait after a failure starts at [`RETRY`] and doubles up to
/// [`RETRY_LIMIT`] while the failures follow one another; a reply taken in
/// starts it again. A reply that says no more follow (`continues` false)
/// ends the stream, which is called again after the first wait.
pub async fn follow(
    path: std::path::PathBuf,
    call: Call,
    deadline: std::time::Duration,
    mut each: impl FnMut(Result<Reply, Error>) -> Flow,
) {
    let mut wait = RETRY;
    loop {
        let mut taken = false;
        let flow = match sent(&path, &call).await {
            Ok(mut connection) => loop {
                let reply = if taken {
                    connection.receive().await
                } else {
                    glib::future_with_timeout(deadline, connection.receive())
                        .await
                        .unwrap_or(Err(Error::Silent(deadline)))
                };
                match reply.map(|reply| (reply.continues, each(Ok(reply)))) {
                    Ok((true, Flow::Continue)) => taken = true,
                    // The service's final reply ends the stream, though
                    // it may keep the connection open: called again after
                    // the first wait, as after a stream that ended.
                    Ok((false, Flow::Continue)) => {
                        taken = true;
                        break Flow::Continue;
                    }
                    Ok((_, Flow::Again)) => break Flow::Again,
                    Err(error) => break each(Err(error)),
                }
            },
            Err(error) => each(Err(error)),
        };
        if taken {
            wait = RETRY;
        }
        if !(taken && flow == Flow::Again) {
            glib::timeout_future(wait).await;
            wait = (wait * 2).min(RETRY_LIMIT);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use atomos_testkit::timeout::Timeout;

    use super::{
        CHUNK, Call, Connection, Error, Flow, LIMIT, PERMISSION_DENIED, Reply, call, follow, framer,
    };

    /// A directory for a test's socket: a shallow one, as the code under
    /// test connects to it by its path (§5d rule 31).
    fn shallow() -> tempfile::TempDir {
        atomos_testkit::shallow::directory("settings")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// A service that answers the one call it is sent with `bytes`, and
    /// then ends the connection; and what a call to it ends in.
    fn answered(bytes: Vec<u8>) -> Result<Reply, Error> {
        let directory = shallow();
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
    fn a_call_on_a_connection_the_service_closed_is_the_socket_s_failure() {
        let directory = shallow();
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
    fn a_stream_s_final_reply_ends_it_and_it_is_followed_again() {
        let directory = shallow();
        let path = directory.path().join("socket");
        let listener = UnixListener::bind(&path)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let (done, finished) = std::sync::mpsc::channel::<()>();
        let service = std::thread::spawn(move || {
            // Each call answered with one final reply, its connection then
            // kept open, as Varlink lets a service keep it.
            let mut held = Vec::new();
            for _ in 0..2 {
                let (stream, _) = listener
                    .accept()
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                let mut call = Vec::new();
                std::io::BufReader::new(&stream)
                    .read_until(0, &mut call)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                (&stream)
                    .write_all(b"{\"parameters\": {}}\0")
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                held.push(stream);
            }
            let _ = finished.recv();
        });
        let context = glib::MainContext::new();
        let taken = std::rc::Rc::new(std::cell::Cell::new(0));
        context
            .with_thread_default(|| {
                let counted = taken.clone();
                let following = glib::spawn_future_local(follow(
                    path,
                    Call {
                        method: String::from("de.ts13.atomos.Test.Follow"),
                        more: true,
                        ..Call::default()
                    },
                    Timeout::Answer.duration(),
                    move |reply| {
                        assert!(reply.is_ok(), "{:?}", reply.map(|_| ()));
                        counted.set(counted.get() + 1);
                        Flow::Continue
                    },
                ));
                // Each turn blocks in the context's own poll, woken by the dispatch
                // that counts a reply -- or by the bound's timeout source, which
                // marks it passed.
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
                bound.attach(Some(&context));
                while taken.get() < 2 {
                    assert!(
                        !passed.load(Ordering::SeqCst),
                        "the stream was not followed again after its final reply"
                    );
                    context.iteration(true);
                }
                bound.destroy();
                following.abort();
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let _ = done.send(());
        service
            .join()
            .unwrap_or_else(|_| panic!("the test's service panicked"));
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
}
