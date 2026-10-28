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
}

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
