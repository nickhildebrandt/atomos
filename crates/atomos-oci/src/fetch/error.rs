// SPDX-License-Identifier: Apache-2.0

//! Why a file could not be had ([`Error`]), and the one rule every reader
//! of a refusal goes by ([`Error::absent`]): a module of its own, the
//! fetcher's errors apart from the scheduler that makes them.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// Why a file could not be had.
#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    /// The last place it is at answered with something that is not it.
    #[error("{url} answered {status}")]
    Refused {
        /// What was asked for.
        url: String,
        /// What it said.
        status: u16,
    },
    /// None of the places it is at gave it.
    #[error("no place it is at gave it: {}", each(tried))]
    Nowhere {
        /// What each place came to, in the order they were asked.
        tried: Vec<Error>,
    },
    /// Nothing usable came back from the last place it is at.
    #[error("{url}: {why}")]
    Unfetched {
        /// What was asked for.
        url: String,
        /// What went wrong, in words.
        why: String,
    },
    /// What came back is not the file asked for: other bytes, or more.
    #[error("{url} is not the file asked for: {why}")]
    NotNamed {
        /// Where it was fetched from.
        url: String,
        /// How it differs.
        why: String,
    },
    /// What was asked for cannot be a file of the cache: its SHA-256 is no
    /// sixty-four lower-case hexadecimal digits, or it names no place.
    #[error("{sha256} cannot name a file of the cache at {}", into.display())]
    Unnameable {
        /// Its SHA-256, as given.
        sha256: String,
        /// Where it was to be kept.
        into: PathBuf,
    },
    /// A file this build asked for ahead could not be had, and its
    /// fetching stopped.
    #[error("stopped: {why}")]
    Stopped {
        /// What stopped it, said whole.
        why: String,
    },
    /// Neither the file nor its host's queue moved for longer than any of
    /// its transfers may take: a transfer that never ended.
    #[error("{url}: nothing moved for {quiet:?}, longer than a transfer may take")]
    Stalled {
        /// Where it was being fetched from.
        url: String,
        /// How long nothing moved.
        quiet: Duration,
    },
    /// Another build holds the file's lock and wrote nothing to it for
    /// longer than all its attempts may take: stopped, or frozen.
    #[error(
        "{} is held by another build that wrote nothing of it for {quiet:?}",
        into.display()
    )]
    Held {
        /// Where the file is kept.
        into: PathBuf,
        /// How long nothing was written.
        quiet: Duration,
    },
    /// It was redirected where atomos follows no redirect: from HTTPS to
    /// plain HTTP, or to another scheme for a file no hash holds.
    #[error("{from} was redirected to {to}: {}", crossed(*downgrade))]
    Redirected {
        /// The address redirected: what was asked for, or a redirect's.
        from: String,
        /// Where it was redirected to.
        to: String,
        /// Whether the redirect left HTTPS for plain HTTP.
        downgrade: bool,
    },
    /// A file of the cache could not be written or read.
    #[error("{}", path.display())]
    Io {
        /// Where.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: Arc<std::io::Error>,
    },
}

impl Error {
    /// Whether a place said it has not got the file -- `404 Not Found` or
    /// `410 Gone` -- which hands it to the next place: the one rule every
    /// reader of a refusal goes by.
    #[must_use]
    pub fn absent(&self) -> bool {
        matches!(
            self,
            Self::Refused {
                status: 404 | 410,
                ..
            }
        )
    }
}

/// The line a redirect atomos refuses crossed: down from HTTPS to plain
/// HTTP, where it was a `downgrade`, or from one scheme to another.
const fn crossed(downgrade: bool) -> &'static str {
    if downgrade {
        "down from HTTPS to plain HTTP, which atomos never follows"
    } else {
        "another scheme for a file no hash holds, which atomos does not follow"
    }
}

/// What each place came to, as [`Error::Nowhere`] says them.
fn each(tried: &[Error]) -> String {
    tried
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}
