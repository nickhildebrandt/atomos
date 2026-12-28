// SPDX-License-Identifier: Apache-2.0

//! MET Norway asked for a cell's forecast over HTTPS -- the one way out of
//! the service, through the one client atomos has ([`atomos_https`]), held
//! to the forecasts' policy ([`atomos_http_agent::policy::FORECASTS`]): OpenSSL
//! with the machine's own trust store, HTTPS alone, MET's host alone, over
//! IPv4 -- IPv6 is off as a stack on every atomos machine, so an address of
//! it is never tried, and the unit gives the service no IPv6 socket -- no
//! redirect followed, no connection kept for the next fetch, the whole
//! fetch within [`DEADLINE`], and no more than [`LARGEST_TRANSFER`] bytes
//! read.
//!
//! **The request is MET's terms kept** (decision 0206, point 4): `GET` of
//! [`MET`] with the cell's centre and nothing else in its query, the
//! [`crate::USER_AGENT`] that names the client and the project and nothing
//! of a person, `Accept-Encoding: gzip`, and `If-Modified-Since` with the
//! `Last-Modified` held where one is. What happens with the answer --
//! when to ask, what to keep, how long to wait after a 429 or a 403 -- is
//! [`crate::service`]'s.
//!
//! **The address is the program's own.** The program makes its fetcher with
//! [`Fetcher::met`], and nothing it reads -- no argument, no variable of
//! its environment, no file -- names another: [`Fetcher::new`] takes an
//! address only from code that links the library, which is what a test
//! does to stand a publisher of its own on the loopback for MET.

use std::time::Duration;

use atomos_archive_decoder::{Bounds, Gzip, PRESET_MEMORY, decode};
use atomos_forecasts_interface::forecast::{self, LARGEST};
use atomos_forecasts_interface::reply::Cause;

use crate::answer::{self, Answer};
use crate::cell::Cell;

/// MET's complete forecast of a position, `locationforecast/2.0/complete`.
pub const MET: &str = "https://api.met.no/weatherapi/locationforecast/2.0/complete";

/// How long a whole fetch may take, from its connection to its answer's
/// last byte: the forecasts' policy's deadline.
pub const DEADLINE: Duration = atomos_http_agent::policy::FORECASTS.deadline();

/// The most bytes read of an answer as it came, packed or not: MET's
/// complete answer is some 90 KB, 15 KB packed.
pub const LARGEST_TRANSFER: u64 = 1 << 20;

/// The bound a forecast's body is read within: [`LARGEST_TRANSFER`] bytes,
/// in the time of the whole fetch.
const TRANSFER: atomos_http_agent::Bound =
    atomos_http_agent::Bound::new(LARGEST_TRANSFER, DEADLINE);

/// The longest `Last-Modified` kept to be sent back: an HTTP date is 29
/// bytes.
const LONGEST_DATE: usize = 64;

/// What MET answered.
#[derive(Debug, Clone, PartialEq)]
pub enum Fetched {
    /// A forecast: 200, or 203 where the product is deprecated.
    Forecast {
        /// What it holds.
        answer: Answer,
        /// Its `Last-Modified`, where it gave an HTTP date.
        modified: Option<String>,
        /// Whether MET answered 203: the product is deprecated.
        deprecated: bool,
    },
    /// The forecast held is MET's still (304).
    Unchanged,
    /// MET throttles the machine (429).
    Throttled,
    /// MET refuses the machine (403).
    Refused,
}

/// A request's outcome, and how long MET said its answer is current: its
/// `Expires` and its `Date`, as given, where it gave them -- the service
/// reads them (RFC 9111, 4.2.1), a forecast's and a failure's alike.
#[derive(Debug)]
pub struct Fetch {
    /// Its `Expires`.
    pub expires: Option<String>,
    /// Its `Date`.
    pub date: Option<String>,
    /// What it answered, or why it is no answer the service takes.
    pub outcome: Result<Fetched, Error>,
}

impl Fetch {
    /// A request that came to nothing for `why`, before any answer.
    fn failed(why: Error) -> Self {
        Self {
            expires: None,
            date: None,
            outcome: Err(why),
        }
    }
}

/// Why MET's answer is no forecast.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// MET could not be asked, or did not answer in time.
    #[error("MET could not be asked")]
    Unasked(#[source] atomos_http_agent::Failure),
    /// Its answer was cut short, or did not come whole in time.
    #[error("MET's answer could not be read whole")]
    Unread(#[source] atomos_http_agent::Unread),
    /// It answered with another status than a forecast's.
    #[error("MET answered {0}")]
    Status(u16),
    /// Its answer is packed otherwise than with gzip.
    #[error("MET's answer is packed as {0:?}, which was not asked for")]
    Encoding(String),
    /// Its answer is longer than [`LARGEST_TRANSFER`], or unpacks to more
    /// than [`LARGEST`].
    #[error("MET's answer is longer than the 1 MiB read")]
    TooLarge,
    /// Its answer is no gzip stream, or a broken one.
    #[error("MET's answer is no stream packed with gzip")]
    Unpacking,
    /// Its answer is no forecast.
    #[error("MET's answer is no forecast")]
    Malformed(#[source] forecast::Error),
}

impl Error {
    /// The cause the interface names it by.
    #[must_use]
    pub fn cause(&self) -> Cause {
        match self {
            Self::Unasked(_) | Self::Unread(_) | Self::Status(_) => Cause::Network,
            Self::Encoding(_) | Self::TooLarge | Self::Unpacking | Self::Malformed(_) => {
                Cause::Malformed
            }
        }
    }
}

/// What an answer said in its head.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Head {
    /// Its status.
    pub status: u16,
    /// Its `Last-Modified`.
    pub modified: Option<String>,
    /// Its `Expires`.
    pub expires: Option<String>,
    /// Its `Date`.
    pub date: Option<String>,
    /// Its `Content-Encoding`.
    pub encoding: Option<String>,
}

/// MET, asked over one client.
///
/// No connection is kept for the next fetch -- the policy's
/// [`atomos_http_agent::policy::Idle::Closed`] says why (decision 0206, as
/// amended on 2026-12-22; measurement 0190) -- nor is a TLS session
/// resumed: atomos's client hands no session it was given to a connection
/// after it (atomos-cryptography's `Stream::resumed` says so), so each
/// fetch's handshake agrees its key anew, and MET cannot link one person's
/// connection to another's by the ticket it issued.
#[derive(Debug)]
pub struct Fetcher {
    client: atomos_https::Client,
    base: String,
}

impl Fetcher {
    /// MET itself, at [`MET`], on the machine's trust store: the program's
    /// one fetcher.
    #[must_use]
    pub fn met() -> Self {
        Self::new(
            atomos_https::Client::new(atomos_http_agent::policy::FORECASTS),
            MET,
        )
    }

    /// The forecasts at `base`, asked over `client`: a publisher a test
    /// stands for MET, trusted alone, and its host handed to the client
    /// ([`atomos_https::Client::reaching`]).
    #[must_use]
    pub fn new(client: atomos_https::Client, base: &str) -> Self {
        Self {
            client,
            base: base.to_owned(),
        }
    }

    /// The address `cell` is asked at.
    #[must_use]
    pub fn address(&self, cell: &Cell) -> String {
        format!("{}?{}", self.base, cell.query())
    }

    /// What MET answers for `cell` at `now`, asked whether the forecast it
    /// last modified at `modified` changed.
    #[must_use]
    pub fn fetch(&self, cell: &Cell, modified: Option<&str>, now: i64) -> Fetch {
        let address = self.address(cell);
        let mut request = self
            .client
            .get(&address)
            .header("User-Agent", crate::USER_AGENT)
            .header("Accept-Encoding", "gzip");
        if let Some(modified) = modified {
            request = request.header("If-Modified-Since", modified);
        }
        let response = match request.call(TRANSFER) {
            Ok(response) => response,
            Err(why) => return Fetch::failed(Error::Unasked(why)),
        };
        let said = |name: &str| response.header(name).map(str::to_owned);
        let head = Head {
            status: response.status(),
            modified: said("last-modified"),
            expires: said("expires"),
            date: said("date"),
            encoding: said("content-encoding"),
        };
        let body = if matches!(head.status, 200 | 203) {
            response.read().map_err(|why| match why {
                atomos_http_agent::Unread::Oversized { .. } => Error::TooLarge,
                why => Error::Unread(why),
            })
        } else {
            Ok(Vec::new())
        };
        Fetch {
            outcome: body.and_then(|body| answered(&head, &body, now)),
            expires: head.expires,
            date: head.date,
        }
    }
}

/// `packed`, a stream packed with gzip, unpacked to [`LARGEST`] at most.
fn unpacked(packed: &[u8]) -> Result<Vec<u8>, Error> {
    let bounds = Bounds {
        expanded_bytes: u64::try_from(LARGEST).unwrap_or(u64::MAX),
        memory_bytes: PRESET_MEMORY,
    };
    decode(Gzip, packed, bounds).map_err(|error| match error {
        atomos_archive_decoder::Error::Expanded { .. } => Error::TooLarge,
        _ => Error::Unpacking,
    })
}

/// `modified`, where it is an HTTP date, read at `now`, short enough to be
/// sent back.
fn date(modified: Option<&String>, now: i64) -> Option<String> {
    modified
        .filter(|text| text.len() <= LONGEST_DATE && crate::time::http_date(text, now).is_some())
        .cloned()
}

/// What an answer with `head` and `body` -- as it came, read in whole for
/// a forecast's status alone -- says, read at `now`.
///
/// # Errors
///
/// [`Error`], where it is no forecast or no status the service reads.
pub fn answered(head: &Head, body: &[u8], now: i64) -> Result<Fetched, Error> {
    match head.status {
        200 | 203 => {
            let plain = match head.encoding.as_deref() {
                None | Some("identity") => body.to_vec(),
                Some("gzip") => unpacked(body)?,
                Some(other) => return Err(Error::Encoding(other.to_owned())),
            };
            Ok(Fetched::Forecast {
                answer: answer::read(&plain).map_err(Error::Malformed)?,
                modified: date(head.modified.as_ref(), now),
                deprecated: head.status == 203,
            })
        }
        304 => Ok(Fetched::Unchanged),
        429 => Ok(Fetched::Throttled),
        403 => Ok(Fetched::Refused),
        status => Err(Error::Status(status)),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use atomos_archive_encoder::{Encoder, Encoding};
    use atomos_forecasts_interface::forecast::LARGEST;
    use atomos_forecasts_interface::reply::Cause;

    use super::{Error, Fetched, Head, answered, unpacked};

    /// MET's answer for Oslo, trimmed.
    fn oslo() -> Vec<u8> {
        std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/met/oslo-complete.json"
        ))
        .expect("the fixture")
    }

    /// `bytes` packed with gzip.
    fn packed(bytes: &[u8]) -> Vec<u8> {
        let mut packing = Encoder::new(Encoding::Gzip(6), Vec::new()).expect("an encoder");
        packing.write_all(bytes).expect("packed");
        packing.finish().expect("packed")
    }

    /// A moment of the tests', in seconds since 1970.
    const NOW: i64 = 1_797_816_664;

    fn head(status: u16) -> Head {
        Head {
            status,
            modified: Some("Mon, 21 Dec 2026 01:07:01 GMT".to_owned()),
            expires: Some("Mon, 21 Dec 2026 01:37:13 GMT".to_owned()),
            date: Some("Mon, 21 Dec 2026 01:07:13 GMT".to_owned()),
            encoding: None,
        }
    }

    #[test]
    fn a_forecast_is_read_with_its_dates_plain_or_packed_and_a_203_says_so() {
        let Ok(Fetched::Forecast {
            answer,
            modified,
            deprecated,
        }) = answered(&head(200), &oslo(), NOW)
        else {
            panic!("a forecast");
        };
        assert_eq!(answer.updated, 1_797_812_932);
        assert_eq!(modified.as_deref(), Some("Mon, 21 Dec 2026 01:07:01 GMT"));
        assert!(!deprecated);
        let packed_head = Head {
            encoding: Some("gzip".to_owned()),
            ..head(203)
        };
        let Ok(Fetched::Forecast {
            answer: unpacked_answer,
            deprecated,
            ..
        }) = answered(&packed_head, &packed(&oslo()), NOW)
        else {
            panic!("a forecast");
        };
        assert!(deprecated);
        assert_eq!(unpacked_answer, answer);
        let identity = Head {
            encoding: Some("identity".to_owned()),
            ..head(200)
        };
        assert!(answered(&identity, &oslo(), NOW).is_ok());
        // A Last-Modified that is no date, or too long, is not sent back.
        for modified in [
            "yesterday",
            &format!("{} Mon, 21 Dec 2026 01:07:01 GMT", " ".repeat(40)),
        ] {
            let Ok(Fetched::Forecast { modified, .. }) = answered(
                &Head {
                    modified: Some(modified.to_owned()),
                    ..head(200)
                },
                &oslo(),
                NOW,
            ) else {
                panic!("a forecast");
            };
            assert_eq!(modified, None);
        }
    }

    #[test]
    fn each_status_is_what_the_service_reads_or_a_failure_with_its_cause() {
        assert_eq!(
            answered(&head(304), b"", NOW).ok(),
            Some(Fetched::Unchanged)
        );
        assert_eq!(
            answered(&head(429), b"", NOW).ok(),
            Some(Fetched::Throttled)
        );
        assert_eq!(answered(&head(403), b"", NOW).ok(), Some(Fetched::Refused));
        let error = answered(&head(500), b"", NOW).expect_err("a failure");
        assert_eq!(error.to_string(), "MET answered 500");
        assert_eq!(error.cause(), Cause::Network);
        let brotli = Head {
            encoding: Some("br".to_owned()),
            ..head(200)
        };
        let error = answered(&brotli, b"", NOW).expect_err("a failure");
        assert_eq!(
            error.to_string(),
            "MET's answer is packed as \"br\", which was not asked for"
        );
        assert_eq!(error.cause(), Cause::Malformed);
        let error = answered(&head(200), b"[]", NOW).expect_err("a failure");
        assert_eq!(
            atomos_error::said(&error),
            "MET's answer is no forecast: answer is no object"
        );
        assert_eq!(error.cause(), Cause::Malformed);
    }

    #[test]
    fn a_packed_answer_unpacks_within_its_bound_or_not_at_all() {
        assert_eq!(unpacked(&packed(b"{}")).expect("unpacked"), b"{}");
        assert!(matches!(unpacked(b"plain"), Err(Error::Unpacking)));
        // A bomb: two mebibytes of spaces, packed to a few kilobytes.
        let bomb = packed(&vec![b' '; 2 * LARGEST]);
        assert!(bomb.len() < 16 * 1024, "{}", bomb.len());
        assert!(matches!(unpacked(&bomb), Err(Error::TooLarge)));
        assert_eq!(Error::TooLarge.cause(), Cause::Malformed);
        assert_eq!(Error::Unpacking.cause(), Cause::Malformed);
        assert_eq!(
            Error::Unpacking.to_string(),
            "MET's answer is no stream packed with gzip"
        );
        assert_eq!(
            Error::TooLarge.to_string(),
            "MET's answer is longer than the 1 MiB read"
        );
    }
}
