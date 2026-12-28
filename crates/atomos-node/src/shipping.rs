// SPDX-License-Identifier: Apache-2.0

//! A batch sent, and what the receiver's answer means for the cursor
//! (the OTLP specification's OTLP/HTTP, "Failures" and "Throttling"):
//!
//! | The receiver answers | The cursor | Then |
//! | --- | --- | --- |
//! | 2xx | moved past the batch | the next batch at once; records the receiver says it refused (`partial_success`) said as a warning |
//! | 400 in protocol buffers, the request's encoding | moved past the batch | the batch is said as refused, at error: the receiver called the records malformed, and asking again cannot change that |
//! | 400 in anything else -- a store's word that it cannot decode the request, a TLS front's page | moved past the batch | the batch is said as unread, at error: a fault of the path, which the same bytes sent again would meet again (decision 0122 §5 as amended 2026-12-27) |
//! | 413 | kept | the batch halved and sent again |
//! | 429, 502, 503, 504 | kept | sent again after `Retry-After` where it is longer than the backoff, or the backoff |
//! | a redirect | kept | sent again after the backoff, to the receiver the project names: no redirect is followed |
//! | any other status, or none | kept | sent again after the backoff |
//!
//! Only a 400 -- the receiver's own "these records are wrong", or a
//! request it did not read -- lets a batch go unacknowledged: a receiver
//! that is away, overloaded, misconfigured or refuses the machine's
//! certificate (401, 403, 404) is asked again until it takes the batch,
//! and the entries wait in the journal meanwhile. The specification calls
//! a 4xx other than 429 not retryable; atomos keeps asking for them all but
//! 400, since a receiver set up wrongly is mended, and what it missed
//! meanwhile must still arrive -- while a 400 answers the bytes themselves,
//! which asking again with them cannot change.
//!
//! The backoff begins at [`FIRST_WAIT`] and doubles to [`LONGEST_WAIT`],
//! each wait drawn between half of it and all of it, so that a fleet whose
//! receiver comes back does not come back to it at one instant.

use std::time::Duration;

use atomos_archive_methods::{Gzip, Zstd};
use atomos_http::coding::Coding;

use crate::otlp;

/// `zstd`, as a request is sent it: Zstandard at libzstd's own default
/// level, 3, whose window keeps to RFC 9659's (measurement 0455: on two
/// test machines' journals and a model of metrics Zstandard -3 is smaller
/// than gzip -6 in less processor time).
pub const ZSTANDARD: Zstd = Zstd(3);

/// `gzip`, as a request is sent it: zlib's own default level, 6.
pub const GZIP: Gzip = Gzip(6);

/// The first wait after a batch that was not taken.
pub const FIRST_WAIT: Duration = Duration::from_secs(1);

/// The longest: five minutes, after which a receiver back is found within
/// that much.
pub const LONGEST_WAIT: Duration = Duration::from_secs(300);

/// The most kept of what a receiver says of a batch it refuses, in bytes
/// as read: a byte that is no UTF-8 is read as U+FFFD, three.
pub const MOST_SAID: usize = 512;

/// What a batch sent came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Taken: the cursor moves past it.
    Taken {
        /// How many records the receiver said it refused of it, and why.
        refused: Option<(u64, String)>,
    },
    /// Refused as malformed: the cursor moves past it all the same.
    Malformed {
        /// What the receiver said.
        why: String,
    },
    /// Refused whole in no encoding of OTLP's: the receiver, or what fronts
    /// it, did not read the request -- a content coding its version does not
    /// decode, a front's page. A fault of the path, not of the records, said
    /// as one; the cursor moves past it all the same, as OTLP/HTTP says of
    /// every `400` ("not retryable"), rather than the same bytes being sent
    /// for ever.
    Faulted {
        /// What the receiver answered, and in what type.
        why: String,
    },
    /// Too large for the receiver: sent again in halves.
    TooLarge,
    /// Not taken now: sent again after a wait.
    Later {
        /// The wait the receiver asked for, where it asked.
        after: Option<Duration>,
        /// Why, for the journal.
        why: String,
    },
}

/// What a receiver said, `body`, as kept: read as text to [`MOST_SAID`]
/// bytes, cut on a character, and where it said more, saying so.
fn excerpt(body: &[u8]) -> String {
    let mut kept = String::new();
    for chunk in body.utf8_chunks() {
        let valid = chunk.valid();
        let fits = valid.floor_char_boundary(MOST_SAID - kept.len());
        kept.push_str(valid.get(..fits).unwrap_or_default());
        let unread = !chunk.invalid().is_empty();
        if fits < valid.len() || (unread && kept.len() + '\u{fffd}'.len_utf8() > MOST_SAID) {
            return format!(
                "{kept} [cut short at {MOST_SAID} bytes of the {} it said]",
                body.len()
            );
        }
        if unread {
            kept.push('\u{fffd}');
        }
    }
    kept
}

/// What the receiver's answer -- its `status`, its body, its `Retry-After`
/// at `now`, seconds since 1970 -- means for the batch.
#[must_use]
pub fn judged(
    status: u16,
    (body, content_type): (&[u8], Option<&str>),
    retry_after: Option<&str>,
    now: u64,
) -> Outcome {
    match status {
        200..=299 => match otlp::answer::read(body) {
            Ok(answer) if answer.rejected_log_records > 0 || !answer.error_message.is_empty() => {
                Outcome::Taken {
                    refused: Some((answer.rejected_log_records, answer.error_message)),
                }
            }
            Ok(_) => Outcome::Taken { refused: None },
            // The records were taken; only what the receiver said of them
            // does not read.
            Err(error) => Outcome::Taken {
                refused: Some((0, atomos_error::said(&error))),
            },
        },
        // The receiver's own "these records are wrong" answers in OTLP's
        // encoding; a 400 in any other -- a store's word that it cannot
        // decode the request, the page a TLS front answers a certificate it
        // does not take with -- is no judgement of the records but a fault
        // of the path, which the same bytes sent again would meet again.
        400 if content_type.is_some_and(otlp_encoded) => Outcome::Malformed { why: excerpt(body) },
        400 => Outcome::Faulted {
            why: format!(
                "the receiver answered 400 in {}: {}",
                content_type.unwrap_or("no type"),
                excerpt(body)
            ),
        },
        413 => Outcome::TooLarge,
        429 | 502 | 503 | 504 => Outcome::Later {
            after: retry_after
                .and_then(|after| atomos_http_agent::retry_after(after, now))
                .map(|seconds| Duration::from_secs(seconds).min(LONGEST_WAIT)),
            why: format!("the receiver answered {status}"),
        },
        // A redirect is not followed: a POST sent on as a GET would be
        // answered 200 without the records.
        other => Outcome::Later {
            after: None,
            why: format!("the receiver answered {other}"),
        },
    }
}

/// Whether `content_type` is the encoding the request was sent in,
/// protocol buffers, which an OTLP/HTTP receiver answers in (the
/// specification's "Response"): a 400 in any other -- a gateway's JSON, a
/// TLS front's page -- is no receiver's judgement of the records.
fn otlp_encoded(content_type: &str) -> bool {
    let media = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    media == otlp::CONTENT_TYPE
}

/// The waits between batches that were not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backoff {
    /// The next wait, before it is drawn.
    next: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Self { next: FIRST_WAIT }
    }
}

impl Backoff {
    /// The wait after one more batch not taken -- between half of the next
    /// and all of it, as `draw`, from nought to one, places it -- and the
    /// next doubled, to [`LONGEST_WAIT`] at most.
    pub fn failed(&mut self, draw: f64) -> Duration {
        let wait = self.next.mul_f64(0.5 + draw.clamp(0.0, 1.0) / 2.0);
        self.next = (self.next * 2).min(LONGEST_WAIT);
        wait
    }

    /// A batch taken: the next wait the first again.
    pub fn taken(&mut self) {
        self.next = FIRST_WAIT;
    }
}

/// A draw from nought to one, from the machine's randomness; one half
/// where there is none to be had.
#[must_use]
pub fn draw() -> f64 {
    atomos_cryptography::random::public_array::<2>().map_or(0.5, |bytes| {
        f64::from(u16::from_le_bytes(bytes)) / f64::from(u16::MAX)
    })
}

/// `body`, a request of OpenTelemetry's -- the journal's logs, or a reading
/// of the metrics -- sent to `url` by `client`, one of the shipper's policy
/// ([`atomos_http_agent::policy::NODE`]) which reaches `url`'s host, coded in
/// `coding`, as the settings say it ([`crate::settings::Settings::coding`]),
/// or as it is in `identity`: what came of it. The request's bound,
/// [`crate::program::LARGEST_REQUEST`], is its size before it is coded, so
/// that a receiver's own bound -- after decoding, as the OTLP specification
/// asks of it -- is never met.
#[must_use]
pub fn sent(
    client: &atomos_https::Client,
    url: &str,
    body: &[u8],
    coding: Coding,
    now: u64,
) -> Outcome {
    let request = client.post(url).header("Content-Type", otlp::CONTENT_TYPE);
    let answered = match coding {
        Coding::Zstd => request.send_coded(body, ZSTANDARD, ANSWER),
        Coding::Gzip => request.send_coded(body, GZIP, ANSWER),
        Coding::Identity => request.send(body, ANSWER),
    };
    let answer = match answered {
        Ok(answer) => answer,
        Err(error) => {
            return Outcome::Later {
                after: None,
                why: atomos_error::said(&error),
            };
        }
    };
    let status = answer.status();
    let header = |name: &str| answer.header(name).map(str::to_owned);
    let (retry_after, content_type) = (header("retry-after"), header("content-type"));
    // What a receiver says back is small; an answer longer, or one that
    // does not arrive whole, is judged by its status alone.
    let body = answer.read().unwrap_or_default();
    judged(
        status,
        (&body, content_type.as_deref()),
        retry_after.as_deref(),
        now,
    )
}

/// The most of a receiver's answer read, in the time a batch is given: the
/// shipper's policy's deadline -- HTTPS alone, no redirect followed, a
/// connection made in ten seconds and the whole of a batch in a minute.
const ANSWER: atomos_http_agent::Bound =
    atomos_http_agent::Bound::new(64 << 10, atomos_http_agent::policy::NODE.deadline());

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Backoff, FIRST_WAIT, LONGEST_WAIT, MOST_SAID, Outcome, draw, judged};

    /// The content type a receiver of OTLP/HTTP answers in.
    const OTLP: Option<&str> = Some("application/x-protobuf");

    #[test]
    fn a_batch_taken_is_taken_with_what_the_receiver_refused_of_it() {
        assert_eq!(
            judged(200, (b"", OTLP), None, 0),
            Outcome::Taken { refused: None }
        );
        assert_eq!(
            judged(204, (b"", OTLP), None, 0),
            Outcome::Taken { refused: None }
        );
        // partial_success { rejected_log_records: 2, error_message: "bad" }
        let partial = [0x0a, 0x07, 0x08, 0x02, 0x12, 0x03, b'b', b'a', b'd'];
        assert_eq!(
            judged(200, (&partial, OTLP), None, 0),
            Outcome::Taken {
                refused: Some((2, "bad".to_owned()))
            }
        );
        // A message alone is a warning too.
        let warned = [0x0a, 0x05, 0x12, 0x03, b'o', b'l', b'd'];
        assert_eq!(
            judged(200, (&warned, OTLP), None, 0),
            Outcome::Taken {
                refused: Some((0, "old".to_owned()))
            }
        );
        // Taken all the same where what the receiver said does not read.
        let Outcome::Taken {
            refused: Some((0, why)),
        } = judged(200, (&[0xff], OTLP), None, 0)
        else {
            panic!("taken, its answer said unread");
        };
        assert_ne!(why, "");
    }

    #[test]
    fn a_batch_refused_as_malformed_says_what_the_receiver_said_of_it() {
        assert_eq!(
            judged(400, (b"no body", OTLP), None, 0),
            Outcome::Malformed {
                why: "no body".to_owned()
            }
        );
        let said = |body: &[u8]| match judged(400, (body, OTLP), None, 0) {
            Outcome::Malformed { why } => why,
            outcome => panic!("malformed, not {outcome:?}"),
        };
        // Within the bound, whole; past it, cut short and saying so.
        assert_eq!(said(&[b'a'; MOST_SAID]), "a".repeat(MOST_SAID));
        assert_eq!(
            said(&[b'a'; 2000]),
            format!(
                "{} [cut short at 512 bytes of the 2000 it said]",
                "a".repeat(MOST_SAID)
            )
        );
        // Bytes that are no UTF-8 count as kept, three each, and the bound
        // cuts on a character: the continuous fuzzing's find in the
        // Console's reader of a process (2026-12-28), in the same shape.
        assert_eq!(
            said(&[0xff; MOST_SAID]),
            format!(
                "{} [cut short at 512 bytes of the 512 it said]",
                "\u{fffd}".repeat(MOST_SAID / 3)
            )
        );
        let mut split = vec![b'a'; MOST_SAID - 1];
        split.extend_from_slice("\u{e9}".as_bytes());
        assert_eq!(
            said(&split),
            format!(
                "{} [cut short at 512 bytes of the 513 it said]",
                "a".repeat(MOST_SAID - 1)
            )
        );
        assert_eq!(said(b"a\xffb"), "a\u{fffd}b");
        assert_eq!(judged(413, (b"", OTLP), None, 0), Outcome::TooLarge);
        // The type as a receiver may spell it.
        assert!(matches!(
            judged(400, (b"no", Some("Application/X-Protobuf; x=y")), None, 0),
            Outcome::Malformed { .. }
        ));
    }

    #[test]
    fn a_400_in_no_encoding_of_otlp_s_is_a_fault_of_the_path_not_sent_again() {
        // A store's word that it cannot read a coding, and the page a TLS
        // front answers a certificate it does not take with: neither is
        // the receiver's judgement of the records, and neither is asked
        // again with the same bytes.
        for (body, content_type, said) in [
            (
                &b"unsupported contentType: br"[..],
                Some("text/plain; charset=utf-8"),
                "the receiver answered 400 in text/plain; charset=utf-8: unsupported \
                 contentType: br",
            ),
            (
                b"<html>No required SSL certificate was sent",
                Some("text/html"),
                "the receiver answered 400 in text/html: <html>No required SSL certificate \
                 was sent",
            ),
            (b"{}", None, "the receiver answered 400 in no type: {}"),
        ] {
            assert_eq!(
                judged(400, (body, content_type), None, 0),
                Outcome::Faulted {
                    why: said.to_owned()
                }
            );
        }
        let Outcome::Faulted { why } = judged(400, (&[b'a'; 2000], None), None, 0) else {
            panic!("faulted");
        };
        assert_eq!(
            why,
            format!(
                "the receiver answered 400 in no type: {} [cut short at 512 bytes of the 2000 it \
                 said]",
                "a".repeat(MOST_SAID)
            )
        );
    }

    #[test]
    fn a_batch_not_taken_waits_as_long_as_the_receiver_asks() {
        assert_eq!(
            judged(429, (b"", OTLP), Some("7"), 1000),
            Outcome::Later {
                after: Some(Duration::from_secs(7)),
                why: "the receiver answered 429".to_owned()
            }
        );
        assert_eq!(
            judged(503, (b"", OTLP), Some("Thu, 01 Jan 1970 00:00:10 GMT"), 4),
            Outcome::Later {
                after: Some(Duration::from_secs(6)),
                why: "the receiver answered 503".to_owned()
            }
        );
        assert_eq!(
            judged(504, (b"", OTLP), Some("86400"), 0),
            Outcome::Later {
                after: Some(LONGEST_WAIT),
                why: "the receiver answered 504".to_owned()
            }
        );
        assert_eq!(
            judged(502, (b"", OTLP), Some("soon"), 0),
            Outcome::Later {
                after: None,
                why: "the receiver answered 502".to_owned()
            }
        );
        // The receiver's refusal of the machine, or a receiver set up
        // wrongly, is asked again after the backoff.
        for status in [401, 403, 404, 408, 500] {
            assert_eq!(
                judged(status, (b"", OTLP), Some("7"), 0),
                Outcome::Later {
                    after: None,
                    why: format!("the receiver answered {status}")
                }
            );
        }
    }

    #[test]
    fn the_backoff_doubles_to_its_longest_and_begins_again_once_taken() {
        let mut backoff = Backoff::default();
        assert_eq!(backoff.failed(1.0), FIRST_WAIT);
        assert_eq!(backoff.failed(0.0), FIRST_WAIT);
        assert_eq!(backoff.failed(1.0), Duration::from_secs(4));
        for _ in 0..10 {
            backoff.failed(1.0);
        }
        assert_eq!(backoff.failed(1.0), LONGEST_WAIT);
        assert_eq!(backoff.failed(0.0), LONGEST_WAIT / 2);
        // A draw out of its range is held to it.
        assert_eq!(backoff.failed(7.0), LONGEST_WAIT);
        backoff.taken();
        assert_eq!(backoff.failed(-1.0), FIRST_WAIT / 2);
    }

    #[test]
    fn a_draw_is_between_nought_and_one() {
        for _ in 0..100 {
            let drawn = draw();
            assert!((0.0..=1.0).contains(&drawn), "{drawn}");
        }
    }
}
