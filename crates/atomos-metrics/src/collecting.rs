// SPDX-License-Identifier: Apache-2.0

//! A reader's side: one provider read -- connected to at its socket,
//! `Describe` and `List` called with `more`, every reply waited for by one
//! deadline -- and its replies read as families ([`crate::wire::read`]),
//! bounded in count ([`crate::wire::METRICS`]), in a message's length
//! ([`MESSAGE`]), in all its bytes ([`BYTES`]) and in time: a provider that
//! does not answer in its time is told apart from one that answers what is
//! no reading, and holds up nothing beyond its deadline.

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_json::Map;
use atomos_varlink::client::Client;
use atomos_varlink::connection::Error as Connection;
use atomos_varlink::message::Call;

use crate::wire::{DESCRIBE, LIST, Problem, Read, Replies, read};

/// The longest reply a reader takes, in bytes.
pub const MESSAGE: usize = 64 << 10;

/// The most bytes one provider's reading holds, its replies' together.
pub const BYTES: usize = 4 << 20;

atomos_error::error! {
    /// Why a provider could not be read.
    #[derive(Debug)]
    pub enum Error {
        /// Its socket could not be connected to: it is not there, or nobody
        /// listens.
        #[error("its socket could not be connected to")]
        Unreached(#[source] Connection),
        /// It did not answer within its time.
        #[error("it did not answer within {0:?}")]
        Late(Duration),
        /// The connection failed, or carried what is no Varlink.
        #[error("its connection failed")]
        Connection(#[source] Connection),
        /// Its replies are more bytes than [`BYTES`].
        #[error("its replies are more than {BYTES} bytes")]
        Large,
        /// Its replies are no reading: why.
        #[error(transparent)]
        Problem(#[from] Problem),
    }
}

/// The replies to `method`, called with `more` on `client`, by `deadline`:
/// the deadline asked before every reply, so that a provider that keeps
/// answering is cut off at it, and every byte the connection carried
/// counted, white space a provider padded its replies with among them.
fn called(
    client: &mut Client,
    method: &str,
    (deadline, within): (Instant, Duration),
) -> Result<Replies, Error> {
    let late = |error: Connection| match error {
        Connection::TimedOut(_) => Error::Late(within),
        other => Error::Connection(other),
    };
    let left = || {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            Err(Error::Late(within))
        } else {
            Ok(left)
        }
    };
    let mut call = Call::new(method, Map::new());
    call.more = true;
    client.send(&call, Vec::new(), left()?).map_err(late)?;
    let mut replies = Replies::default();
    while !replies.ended {
        let answer = client.receive(left()?).map_err(late)?;
        if client.received_bytes() > BYTES as u64 {
            return Err(Error::Large);
        }
        replies.took(answer.reply)?;
    }
    Ok(replies)
}

/// The families of the provider of `interface`, at `socket`, read within
/// `within`.
///
/// # Errors
///
/// [`Error`]: unreached, late, a failed connection, too large, or no
/// reading.
pub fn collect(socket: &Path, interface: &str, within: Duration) -> Result<Read, Error> {
    let deadline = (Instant::now() + within, within);
    let mut client = Client::connect(socket, MESSAGE, within).map_err(|error| match error {
        // A provider whose queue stays full is late, as one that does not answer.
        Connection::TimedOut(_) => Error::Late(within),
        other => Error::Unreached(other),
    })?;
    let described = called(&mut client, DESCRIBE, deadline)?;
    let listed = called(&mut client, LIST, deadline)?;
    Ok(read(interface, &described.parameters, &listed.parameters)?)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::{BufReader, Read as _, Write as _};
    use std::os::unix::net::UnixListener;
    use std::time::Duration;

    use super::{BYTES, Error, MESSAGE, collect};
    use crate::family::{Family, LabelSet, Number, Subject};
    use crate::serving::serve;
    use crate::{label_name, metric_name};

    fn families(count: usize) -> Vec<Family> {
        vec![Family::gauge(
            metric_name!("Example", "Seen"),
            "Seen, per name",
            (0..count)
                .map(|index| {
                    (
                        Subject::from(
                            LabelSet::new().with(label_name!("name"), format!("{index:04096}")),
                        ),
                        Number::from(1_u32),
                    )
                })
                .collect::<BTreeMap<_, _>>(),
        )]
    }

    /// A provider that answers each connection it is given as `answer`.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn provider(
        answer: impl Fn(std::os::unix::net::UnixStream) + Send + 'static,
    ) -> (atomos_testkit::shallow::Directory, std::path::PathBuf) {
        let directory = atomos_testkit::shallow::directory("metrics-provider")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let socket = directory.path().join("de.ts13.atomos.Example");
        let listener = UnixListener::bind(&socket)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                answer(stream);
            }
        });
        (directory, socket)
    }

    fn served(count: usize) -> impl Fn(std::os::unix::net::UnixStream) + Send + 'static {
        move |stream| {
            let mut output = stream
                .try_clone()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let _ = serve(
                &mut BufReader::new(stream),
                &mut output,
                "atomos-example",
                &mut || Ok(families(count)),
            );
        }
    }

    /// A provider read over its socket gives the families it made.
    #[test]
    fn a_provider_is_read_over_its_socket() {
        let (_directory, socket) = provider(served(3));
        let read = collect(&socket, "de.ts13.atomos.Example", Duration::from_secs(10));
        assert_eq!(read.map(|read| read.families).ok(), Some(families(3)));
    }

    /// Partition of what goes wrong: no socket; a provider that never
    /// answers, read no longer than its time; one that ends the
    /// connection; replies past the bound.
    #[test]
    fn a_provider_that_does_not_answer_is_told_apart() {
        let directory = atomos_testkit::shallow::directory("metrics-provider")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let absent = collect(
            &directory.path().join("de.ts13.atomos.Absent"),
            "de.ts13.atomos.Absent",
            Duration::from_secs(1),
        );
        assert!(matches!(absent, Err(Error::Unreached(_))), "{absent:?}");

        let (_silent, socket) = provider(|stream| {
            let mut stream = stream;
            let mut sink = Vec::new();
            let _ = stream.read_to_end(&mut sink);
        });
        let started = std::time::Instant::now();
        let late = collect(
            &socket,
            "de.ts13.atomos.Example",
            Duration::from_millis(300),
        );
        assert!(matches!(late, Err(Error::Late(_))), "{late:?}");
        assert!(started.elapsed() < Duration::from_secs(5));
        // No time at all: late before it connects (decision 0136 point 2).
        let spent = collect(&socket, "de.ts13.atomos.Example", Duration::ZERO);
        assert!(
            matches!(spent, Err(Error::Late(within)) if within.is_zero()),
            "{spent:?}"
        );
        // A queue of one, which one connection never taken fills: late as
        // one that does not answer, at its time.
        let full = directory.path().join("de.ts13.atomos.Full");
        let listener = UnixListener::bind(&full)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        atomos_syscall::net::listen(&listener, 0)
            .unwrap_or_else(|errno| panic!("{}", atomos_error::said(&errno)));
        let _queued = std::os::unix::net::UnixStream::connect(&full)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let given = Duration::from_millis(300);
        let unconnected = collect(&full, "de.ts13.atomos.Full", given);
        assert!(
            matches!(unconnected, Err(Error::Late(within)) if within == given),
            "{unconnected:?}"
        );

        let (_ending, socket) = provider(|stream| {
            let mut stream = stream;
            let _ = stream.write_all(b"");
        });
        let ended = collect(&socket, "de.ts13.atomos.Example", Duration::from_secs(5));
        assert!(matches!(ended, Err(Error::Connection(_))), "{ended:?}");

        let (_large, socket) = provider(served(BYTES / 4096 + 1));
        let large = collect(&socket, "de.ts13.atomos.Example", Duration::from_secs(30));
        assert!(matches!(large, Err(Error::Large)), "{large:?}");
        assert_eq!(
            atomos_error::said(&Error::Large),
            "its replies are more than 4194304 bytes"
        );
    }

    /// One reply that goes on, a family described again and again: a
    /// provider's answer as the reader bounds it.
    const AGAIN: &str = "{\"parameters\":{\"name\":\"de.ts13.atomos.Example.Seen\",\"description\":\"\",                         \"type\":\"gauge\"},\"continues\":true";

    /// Boundary values of what a provider sends without end: replies padded
    /// with white space to almost a message's length each are counted as
    /// they came, and pass the bound in bytes long before the bound in
    /// count; replies that trickle in are cut off at the deadline, though
    /// each comes in time.
    #[test]
    fn a_provider_that_answers_without_end_is_cut_off() {
        let (_padded, socket) = provider(|stream| {
            let mut stream = stream;
            let reply = format!("{AGAIN}{}}}\0", " ".repeat(MESSAGE - AGAIN.len() - 16));
            while stream.write_all(reply.as_bytes()).is_ok() {}
        });
        let padded = collect(&socket, "de.ts13.atomos.Example", Duration::from_secs(30));
        assert!(matches!(padded, Err(Error::Large)), "{padded:?}");

        let (_trickling, socket) = provider(|stream| {
            let mut stream = stream;
            let reply = format!("{AGAIN}}}\0");
            while stream.write_all(reply.as_bytes()).is_ok() {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "the subject is a while: a provider whose replies trickle in, each in time, and whose whole answer takes longer than the reader waits"
                )]
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let started = std::time::Instant::now();
        let trickling = collect(
            &socket,
            "de.ts13.atomos.Example",
            Duration::from_millis(300),
        );
        assert!(matches!(trickling, Err(Error::Late(_))), "{trickling:?}");
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
