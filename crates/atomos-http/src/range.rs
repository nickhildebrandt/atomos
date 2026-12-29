// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A request's range (RFC 9110 section 14), as a server takes it: the one
//! reading of a `Range` field's value, whether a request's is taken at all,
//! the span of a representation it asks for, and the `Content-Range` an
//! answer says it with.
//!
//! A server takes one range of bytes alone -- `first-last`, `first-`, or
//! the last bytes, `-length` (section 14.1.1) -- the unit `bytes` in any
//! case (section 14.1). Anything else it may pass over (section 14.2): a
//! unit it does not know, several ranges, a range whose last byte is before
//! its first, a value that does not read -- each answered with the whole
//! representation, `200`, never refused, since the field is a request a
//! server may decline. A server of no validators takes the field of a
//! `GET` alone, and none beside an `If-Range` ([`taken`]). A range read is
//! then held to the representation's length (section 14.1.2): a span of it
//! to answer `206` with, its last byte cut to the representation's last;
//! the whole, `200`, where the representation has no byte and the range
//! asks for some of its last ones -- satisfiable, and no span to say; or
//! none, where the range begins past the end, asks for none of the last
//! bytes, or names a first byte of no byte at all -- answered `416`
//! (section 15.5.17) with the length alone ([`unsatisfied`]).
//!
//! A position too long for 64 bits is read as the largest there is: a first
//! byte past any representation, a last one at its end -- what the number
//! says of every representation a server holds.

use crate::{Request, grammar};

/// One range of bytes a request asks for (RFC 9110 section 14.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteRange {
    /// From its first byte to its last, or to the end where it names none:
    /// `first-last`, `first-`.
    From {
        /// Its first byte, counted from nought.
        first: u64,
        /// Its last byte, where it names one.
        last: Option<u64>,
    },
    /// The last so many bytes: `-length`.
    Last(u64),
}

/// What a server answers a range with, held to its representation's
/// length (RFC 9110 section 14.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Held {
    /// The span asked for: `206`.
    Part(Span),
    /// The whole representation: `200`. A range of the last bytes of one
    /// of no byte, satisfiable with no span to say it.
    Whole,
    /// No byte of it: `416`, with [`unsatisfied`].
    Unsatisfied,
}

/// A span of a representation, its first and its last byte, both within
/// it: what an answer of `206` carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    first: u64,
    last: u64,
}

impl Span {
    /// Its first byte.
    #[must_use]
    pub const fn first(self) -> u64 {
        self.first
    }

    /// Its last byte.
    #[must_use]
    pub const fn last(self) -> u64 {
        self.last
    }

    /// How many bytes it holds: one at the least.
    #[must_use]
    pub const fn length(self) -> u64 {
        self.last - self.first + 1
    }

    /// The `Content-Range` of an answer of it, out of a representation of
    /// `complete` bytes: `bytes first-last/complete` (RFC 9110 section
    /// 14.4).
    #[must_use]
    pub fn content_range(self, complete: u64) -> String {
        format!("bytes {}-{}/{complete}", self.first, self.last)
    }
}

/// The `Content-Range` of an answer of `416` to a range of a
/// representation of `complete` bytes: `bytes */complete` (RFC 9110
/// sections 14.4 and 15.5.17).
#[must_use]
pub fn unsatisfied(complete: u64) -> String {
    format!("bytes */{complete}")
}

/// The one range of bytes `request` asks for that a server of no
/// validators takes: its `Range` field's, where the request is a `GET`
/// (RFC 9110 section 14.2: the one method range requests are defined for)
/// without an `If-Range`, whose validator such a server never matches
/// (section 13.1.5); none otherwise, the whole answered.
#[must_use]
pub fn taken(request: &Request) -> Option<ByteRange> {
    let fields = request.fields();
    if request.method() != "GET" || fields.get("If-Range").is_some() {
        return None;
    }
    fields.get("Range").and_then(asked)
}

/// The one range of bytes a `Range` field's `value` asks for; none where
/// it asks for anything else a server passes over, and answers with the
/// whole representation (RFC 9110 section 14.2). Every value means one or
/// the other: no reading that fails.
#[must_use]
pub fn asked(value: &[u8]) -> Option<ByteRange> {
    let equals = value.iter().position(|&byte| byte == b'=')?;
    let (unit, set) = (&value[..equals], &value[equals + 1..]);
    if !unit.eq_ignore_ascii_case(b"bytes") {
        return None;
    }
    // One element of the list, its empty ones passed over (section 5.6.1),
    // each with its optional white space.
    let mut specs = set
        .split(|&byte| byte == b',')
        .map(|spec| spec.trim_ascii_start().trim_ascii_end())
        .filter(|spec| !spec.is_empty());
    let spec = specs.next()?;
    if specs.next().is_some() || spec.iter().any(|&byte| grammar::white(byte)) {
        return None;
    }
    let dash = spec.iter().position(|&byte| byte == b'-')?;
    let (first, last) = (&spec[..dash], &spec[dash + 1..]);
    match (position(first), position(last)) {
        (None, Some(length)) if first.is_empty() => Some(ByteRange::Last(length)),
        (Some(first), None) if last.is_empty() => Some(ByteRange::From { first, last: None }),
        // A last byte before the first is no range (section 14.1.1).
        (Some(first), Some(last)) if last >= first => Some(ByteRange::From {
            first,
            last: Some(last),
        }),
        _ => None,
    }
}

impl ByteRange {
    /// What it asks of a representation of `complete` bytes (RFC 9110
    /// section 14.1.2): the span of it; the whole, where it asks for some
    /// of the last bytes of one of none; or nothing, where it begins past
    /// the end or asks for none of the last bytes.
    #[must_use]
    pub const fn of(self, complete: u64) -> Held {
        let Some(end) = complete.checked_sub(1) else {
            return match self {
                Self::Last(length) if length > 0 => Held::Whole,
                Self::From { .. } | Self::Last(_) => Held::Unsatisfied,
            };
        };
        match self {
            Self::From { first, last } if first <= end => Held::Part(Span {
                first,
                last: match last {
                    Some(last) if last < end => last,
                    _ => end,
                },
            }),
            Self::Last(length) if length > 0 => Held::Part(Span {
                first: complete.saturating_sub(length),
                last: end,
            }),
            Self::From { .. } | Self::Last(_) => Held::Unsatisfied,
        }
    }
}

/// The number `digits` writes, one digit at the least and nothing else
/// (`1*DIGIT`); one past 64 bits read as the largest there is.
fn position(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(digits.iter().fold(0_u64, |number, &digit| {
        number
            .saturating_mul(10)
            .saturating_add(u64::from(digit - b'0'))
    }))
}

#[cfg(test)]
mod tests {
    use super::{ByteRange, Held, Span, asked as read, taken, unsatisfied};

    mod reading {
        use super::{ByteRange, read};

        /// Technique: equivalence partitioning of a field's value -- each
        /// form of one range, the unit in another case, white space where
        /// a list allows it and empty elements. Oracle: RFC 9110 sections
        /// 14.1.1, 14.2 and 5.6.1.
        #[test]
        fn each_form_of_one_range_of_bytes_reads() {
            for (value, range) in [
                (
                    &b"bytes=10-19"[..],
                    ByteRange::From {
                        first: 10,
                        last: Some(19),
                    },
                ),
                (
                    b"bytes=90-",
                    ByteRange::From {
                        first: 90,
                        last: None,
                    },
                ),
                (b"bytes=-5", ByteRange::Last(5)),
                (
                    b"BYTES=0-0",
                    ByteRange::From {
                        first: 0,
                        last: Some(0),
                    },
                ),
                (
                    b"bytes= 7-8 ,",
                    ByteRange::From {
                        first: 7,
                        last: Some(8),
                    },
                ),
                (b"bytes=,\t-0", ByteRange::Last(0)),
            ] {
                assert_eq!(
                    read(value),
                    Some(range),
                    "{}",
                    String::from_utf8_lossy(value)
                );
            }
        }

        /// Technique: equivalence partitioning of what a server passes
        /// over. Oracle: RFC 9110 section 14.2 -- another unit, several
        /// ranges, a last byte before the first, no range, a value that
        /// does not read: none, the whole answered.
        #[test]
        fn what_is_no_one_range_of_bytes_is_passed_over() {
            for value in [
                &b"items=1-2"[..],
                b"bytes",
                b"bytes=",
                b"bytes=1-2,4-5",
                b"bytes=20-10",
                b"bytes=-",
                b"bytes=1",
                b"bytes=a-2",
                b"bytes=1-b",
                b"bytes=1 -2",
                b"bytes=+1-2",
                b"=1-2",
            ] {
                assert_eq!(read(value), None, "{}", String::from_utf8_lossy(value));
            }
        }

        /// Technique: boundary values of a position -- the largest of 64
        /// bits and one past it. Oracle: the module's rule, a position past
        /// 64 bits read as the largest there is.
        #[test]
        fn a_position_past_64_bits_is_the_largest_there_is() {
            assert_eq!(
                read(b"bytes=18446744073709551615-"),
                Some(ByteRange::From {
                    first: u64::MAX,
                    last: None
                })
            );
            assert_eq!(
                read(b"bytes=0-99999999999999999999"),
                Some(ByteRange::From {
                    first: 0,
                    last: Some(u64::MAX)
                })
            );
            assert_eq!(
                read(b"bytes=-99999999999999999999"),
                Some(ByteRange::Last(u64::MAX))
            );
        }
    }

    mod resolving {
        use super::{ByteRange, Held, Span, unsatisfied};

        /// The span from `first` to `last`, answered.
        const fn span(first: u64, last: u64) -> Held {
            Held::Part(Span { first, last })
        }

        /// Technique: boundary values of a range over a hundred bytes --
        /// inside, open-ended, ending past the end, beginning at the last
        /// byte and past it, the last bytes fewer, as many and more than
        /// there are, none of them; a representation of no byte, asked
        /// from its first byte, for its last one and for none of its last.
        /// Oracle: RFC 9110 sections 14.1.2, 14.4 and 15.5.17.
        #[test]
        fn a_range_is_held_to_the_representation_s_length() {
            let from = |first, last| ByteRange::From { first, last };
            for (range, complete, span_of) in [
                (from(10, Some(19)), 100, span(10, 19)),
                (from(90, None), 100, span(90, 99)),
                (from(95, Some(500)), 100, span(95, 99)),
                (from(99, None), 100, span(99, 99)),
                (from(100, None), 100, Held::Unsatisfied),
                (ByteRange::Last(5), 100, span(95, 99)),
                (ByteRange::Last(100), 100, span(0, 99)),
                (ByteRange::Last(500), 100, span(0, 99)),
                (ByteRange::Last(0), 100, Held::Unsatisfied),
                (from(0, None), 0, Held::Unsatisfied),
                (from(0, Some(0)), 0, Held::Unsatisfied),
                (ByteRange::Last(1), 0, Held::Whole),
                (ByteRange::Last(0), 0, Held::Unsatisfied),
            ] {
                assert_eq!(range.of(complete), span_of, "{range:?} of {complete}");
            }
            let inside = Span {
                first: 10,
                last: 19,
            };
            assert_eq!(
                (inside.first(), inside.last(), inside.length()),
                (10, 19, 10)
            );
            assert_eq!(inside.content_range(100), "bytes 10-19/100");
            assert_eq!(unsatisfied(100), "bytes */100");
        }
    }

    mod taking {
        use super::{ByteRange, taken};
        use crate::{Request, RequestLine};

        /// `method`'s request of `/file` with `fields`.
        fn request(method: &str, fields: &[(&str, &str)]) -> Request {
            fields.iter().fold(
                Request::new(RequestLine::new(method, "/file").expect("a line")),
                |request, (name, value)| request.with(name, value).expect("a field"),
            )
        }

        /// Technique: decision table of the method and the fields beside
        /// a range -- a `GET` with and without `If-Range`, a `HEAD`, a
        /// `POST`, a `GET` of none. Oracle: RFC 9110 sections 14.2 and
        /// 13.1.5: a server of no validators takes a `GET`'s range alone,
        /// and none beside an `If-Range`.
        #[test]
        fn a_get_s_range_alone_is_taken_and_none_beside_an_if_range() {
            let range = ("Range", "bytes=-5");
            assert_eq!(taken(&request("GET", &[range])), Some(ByteRange::Last(5)));
            for (method, fields) in [
                ("GET", &[range, ("If-Range", "\"v1\"")][..]),
                ("GET", &[("If-Range", "\"v1\"")][..]),
                ("HEAD", &[range][..]),
                ("POST", &[range][..]),
                ("GET", &[][..]),
            ] {
                assert_eq!(taken(&request(method, fields)), None, "{method} {fields:?}");
            }
        }
    }
}
