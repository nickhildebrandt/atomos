// SPDX-License-Identifier: Apache-2.0

//! An answer to a request of the one HTTPS client's: its status, the
//! headers a caller reads, the addresses it was redirected through, and
//! its body -- read whole or as a stream, never more of it than the caller
//! says.

use std::fmt;
use std::io;

use ureq::ResponseExt as _;

use crate::{Address, Error};

/// An answer to a [`crate::Request`].
pub struct Response {
    answer: ureq::http::Response<ureq::Body>,
}

/// Its status alone: a header or the address may carry what is not the
/// log's.
impl fmt::Debug for Response {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Response")
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

impl Response {
    /// The answer the HTTP library gave.
    pub(crate) fn new(answer: ureq::http::Response<ureq::Body>) -> Self {
        Self { answer }
    }

    /// Its status.
    #[must_use]
    pub fn status(&self) -> u16 {
        self.answer.status().as_u16()
    }

    /// The value of its header `name`, which is read whatever its case:
    /// none where it has none, or one that is no text.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.answer
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
    }

    /// Every address the request was asked at, in order, the first the one
    /// asked for and the last the one that answered -- where its client
    /// keeps them ([`crate::Configuration::redirect_history`]); none where
    /// it does not.
    #[must_use]
    pub fn history(&self) -> Vec<Address> {
        self.answer
            .get_redirect_history()
            .unwrap_or_default()
            .iter()
            .cloned()
            .map(Address::new)
            .collect()
    }

    /// Its body, of at most `most` bytes.
    ///
    /// # Errors
    ///
    /// [`Error::BodyTooLong`] where it is longer, and [`Error`] where it
    /// could not be read whole -- one cut short is an [`Error::Io`] of the
    /// kind [`io::ErrorKind::UnexpectedEof`].
    pub fn body(&mut self, most: u64) -> Result<Vec<u8>, Error> {
        self.answer
            .body_mut()
            .with_config()
            .limit(most.saturating_add(1))
            .read_to_vec()
            .map_err(Error::of)
    }

    /// Its body as text, of at most `most` bytes.
    ///
    /// # Errors
    ///
    /// [`Error`] as [`Response::body`], and an [`Error::Io`] where it is no
    /// UTF-8.
    pub fn text(&mut self, most: u64) -> Result<String, Error> {
        self.answer
            .body_mut()
            .with_config()
            .limit(most.saturating_add(1))
            .read_to_string()
            .map_err(Error::of)
    }

    /// Its body as it arrives, of at most `most` bytes -- `u64::MAX` for as
    /// many as come.
    #[must_use]
    pub fn reader(&mut self, most: u64) -> Reader<'_> {
        Reader {
            body: self
                .answer
                .body_mut()
                .with_config()
                .limit(most.saturating_add(1))
                .reader(),
        }
    }
}

/// A body read as it arrives ([`Response::reader`]). A read that fails
/// fails with the system's error, of its kind -- one cut short of the kind
/// [`io::ErrorKind::UnexpectedEof`] -- or with an [`Error`] of this crate's
/// beneath it, which [`Error::from`] finds again: a body longer than its
/// most, a step out of time.
pub struct Reader<'a> {
    body: ureq::BodyReader<'a>,
}

impl fmt::Debug for Reader<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Reader").finish_non_exhaustive()
    }
}

impl io::Read for Reader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.body.read(buffer).map_err(|error| {
            if !matches!(error.get_ref(), Some(inner) if inner.is::<ureq::Error>()) {
                return error;
            }
            let kind = error.kind();
            io::Error::new(kind, Error::of(ureq::Error::from(error)))
        })
    }
}
