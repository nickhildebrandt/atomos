// SPDX-License-Identifier: Apache-2.0

//! Fetching what Debian's archive publishes about itself (Q-079).
//!
//! One file by its address, bounded in size and in time, with the same
//! patience and the same trust store as a registry gets. Nothing here believes
//! what comes back: the archive's files are signed, and whoever fetched one
//! checks the signature before reading a line of it (§13). Plain HTTP is
//! therefore fine, and it is what apt asks the archive with.

use std::time::Instant;

use crate::client::{ANSWER, CONNECT, RESOLVE, archive_agent, body_budget};

/// Why a file could not be fetched.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The archive answered, and not with the file.
    #[error("{url} answered {status}")]
    Refused {
        /// What was asked for.
        url: String,
        /// What it said.
        status: u16,
    },

    /// Nothing usable came back.
    #[error("{url}: {why}")]
    Unfetched {
        /// What was asked for.
        url: String,
        /// What went wrong, in words.
        why: String,
    },
}

/// Fetching from the archive, over connections kept between requests: a
/// build asks one server a dozen questions in a row.
#[derive(Debug)]
pub struct Archive {
    agent: ureq::Agent,
}

impl Default for Archive {
    fn default() -> Self {
        Self {
            agent: archive_agent(),
        }
    }
}

impl Archive {
    /// Fetch a file of at most `limit` bytes.
    ///
    /// # Errors
    ///
    /// As [`fetch`].
    pub fn fetch(&self, url: &str, limit: u64) -> Result<Vec<u8>, Error> {
        fetched(&self.agent, url, limit)
    }

    /// Fetch a package of `size` bytes: over the connections kept between
    /// requests, or -- one of at least [`ALONE`] -- over a connection of its
    /// own, opened for it and closed after it. One kept connection that had
    /// fetched others side by side had shared the line with them and kept
    /// only a share of it afterwards, where a new one takes the whole line
    /// (measurement 0085).
    ///
    /// # Errors
    ///
    /// As [`fetch`]: a body larger than `size` among them.
    pub fn fetch_package(&self, url: &str, size: u64) -> Result<Vec<u8>, Error> {
        // One byte more than the file is: the client counts a body that
        // fills its limit as one past it, and the size is held to exactly
        // afterwards.
        let limit = size.saturating_add(1);
        if size >= ALONE {
            fetch(url, limit)
        } else {
            self.fetch(url, limit)
        }
    }
}

/// How large a package is fetched alone, over a connection of its own and
/// after the smaller ones: eight mebibytes. One connection fills the line
/// with a file that size (measurement 0085).
pub const ALONE: u64 = 8 << 20;

/// Fetch a file of at most `limit` bytes.
///
/// # Errors
///
/// [`Error::Refused`] for an answer that is not the file -- a 404 for a suite
/// that does not exist -- and [`Error::Unfetched`] for no answer, a slow one,
/// or one longer than `limit`.
pub fn fetch(url: &str, limit: u64) -> Result<Vec<u8>, Error> {
    fetched(&archive_agent(), url, limit)
}

fn fetched(agent: &ureq::Agent, url: &str, limit: u64) -> Result<Vec<u8>, Error> {
    let unfetched = |why: String| Error::Unfetched {
        url: url.to_owned(),
        why,
    };
    let started = Instant::now();
    tracing::trace!("GET {url}");
    let mut response = agent
        .get(url)
        .config()
        .timeout_recv_body(Some(body_budget(limit)))
        .build()
        .call()
        .map_err(|error| unfetched(said(&error, limit)))?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(Error::Refused {
            url: url.to_owned(),
            status,
        });
    }
    let body = response
        .body_mut()
        .with_config()
        .limit(limit)
        .read_to_vec()
        .map_err(|error| unfetched(said(&error, limit)))?;
    tracing::debug!(
        "GET {url}: {} bytes in {:.1?}",
        body.len(),
        started.elapsed()
    );
    Ok(body)
}

/// What the client said, as a person reads it: a timeout names the part of
/// the conversation that stopped and how long it was given.
fn said(error: &ureq::Error, limit: u64) -> String {
    match error {
        ureq::Error::Timeout(ureq::Timeout::Resolve) => {
            format!("no name lookup in {RESOLVE:?}")
        }
        ureq::Error::Timeout(ureq::Timeout::Connect | ureq::Timeout::SendRequest) => {
            format!("no connection in {CONNECT:?}")
        }
        ureq::Error::Timeout(ureq::Timeout::RecvResponse) => {
            format!("no answer in {ANSWER:?}")
        }
        ureq::Error::Timeout(ureq::Timeout::RecvBody) => {
            format!("not all of it in {:?}", body_budget(limit))
        }
        ureq::Error::BodyExceedsLimit(_) => format!("longer than the {limit} bytes it may be"),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;

    use super::{ALONE, Archive, Error, fetch, said};

    /// An archive of the test's own on the loopback, answering one request
    /// with `answer` whole: its address.
    fn answering(answer: &'static [u8]) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let at = listener.local_addr().expect("its address");
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut asked = [0u8; 1024];
                let _ = stream.read(&mut asked);
                let _ = stream.write_all(answer);
            }
        });
        format!("http://{at}/dists/trixie/InRelease")
    }

    #[test]
    fn the_file_is_fetched_and_what_is_not_it_is_refused_or_unfetched() {
        let fetched = Archive::default()
            .fetch(
                &answering(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"),
                64,
            )
            .expect("fetched");
        assert_eq!(fetched, b"hello");
        // A package, small over the kept connections and large over one of
        // its own: the same bytes, and no more of them than its size.
        let archive = Archive::default();
        let small = archive
            .fetch_package(
                &answering(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"),
                5,
            )
            .expect("fetched");
        assert_eq!(small, b"hello");
        let large = vec![b'x'; usize::try_from(ALONE).expect("small enough")];
        let answer: &'static [u8] = Vec::leak(
            [
                format!("HTTP/1.1 200 OK\r\nContent-Length: {ALONE}\r\n\r\n").as_bytes(),
                &large,
            ]
            .concat(),
        );
        let fetched_alone = archive
            .fetch_package(&answering(answer), ALONE)
            .expect("fetched alone");
        assert_eq!(fetched_alone, large);
        let longer = archive.fetch_package(
            &answering(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nhello!"),
            4,
        );
        assert!(matches!(longer, Err(Error::Unfetched { .. })), "{longer:?}");
        let missing = fetch(
            &answering(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"),
            64,
        );
        assert!(
            matches!(missing, Err(Error::Refused { status: 404, .. })),
            "{missing:?}"
        );
        let long = fetch(
            &answering(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789"),
            4,
        );
        assert!(
            matches!(&long, Err(Error::Unfetched { why, .. }) if why == "longer than the 4 bytes it may be"),
            "{long:?}"
        );
        // Nobody there: no answer at all -- at a port held where nothing
        // listens, which one given up would not stay.
        let (_held, at) = atomos_testkit::listening::refusing();
        assert!(matches!(
            fetch(&format!("http://{at}/"), 64),
            Err(Error::Unfetched { .. })
        ));
    }

    #[test]
    fn a_timeout_names_the_part_that_stopped_and_how_long_it_was_given() {
        use ureq::{Error as Said, Timeout};
        for (error, begins) in [
            (Said::Timeout(Timeout::Resolve), "no name lookup in "),
            (Said::Timeout(Timeout::Connect), "no connection in "),
            (Said::Timeout(Timeout::SendRequest), "no connection in "),
            (Said::Timeout(Timeout::RecvResponse), "no answer in "),
            (Said::Timeout(Timeout::RecvBody), "not all of it in "),
        ] {
            let words = said(&error, 1024);
            assert!(
                words.starts_with(begins),
                "{}: {words}",
                atomos_journal::said(&error)
            );
        }
    }
}
