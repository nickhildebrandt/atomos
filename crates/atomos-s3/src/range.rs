// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s`: `crates/s3s/src/dto/range.rs`, `crates/s3s/src/http/de.rs`;
//! one reader where upstream has a strict and a lenient one.
//!
//! A request's `Range` header as S3 serves it, and the `Content-Range` an
//! answer to it carries, read as s3s's lenient reading that
//! `src/http/de.rs` uses for a GET reads it: the range unit read without
//! regard to case, a list's empty elements passed over, and a position too
//! large for 64 bits read as the largest.
//!
//! RFC 9110 section 14.2 lets a server ignore a `Range` it cannot or will
//! not serve, and S3 does: it serves one range of bytes, and answers any
//! other `Range` -- several ranges, another unit, a value that does not
//! read -- with the whole object. [`read`] says why it refuses a value
//! ([`Error`]), and the service answers the whole object for every one of
//! them; what reads is resolved against the object's length
//! ([`Range::resolve`]), either to the bytes served or to the `416` S3
//! answers with `InvalidRange` ([`Unsatisfiable`]).
//!
//! What changed against upstream: one reader where upstream has a strict
//! and a lenient one, the strict one used by nothing a request reaches; a
//! first position past 64 bits read as the largest, so that it is
//! unsatisfiable and answered `416` as S3 answers it, never refused; and an
//! object of no bytes satisfying no range, suffix ranges included, as S3
//! answers (upstream served an empty suffix range).

use std::fmt;

/// The longest value read, in bytes: a range of two twenty-digit
/// positions and some space around it needs fewer than a hundred; a value
/// longer than this is no range anyone asks for.
pub const LONGEST: usize = 256;

/// One range of bytes a request asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Range {
    /// From byte `first` to byte `last`, both counted from zero and both
    /// included; to the object's end where `last` is `None`.
    From {
        /// The first byte.
        first: u64,
        /// The last byte, if the request names one.
        last: Option<u64>,
    },
    /// The last `length` bytes.
    Suffix {
        /// How many bytes, counted from the end.
        length: u64,
    },
}

atomos_error::error! {
    /// Why a `Range` value is not one range S3 serves: the service answers
    /// the whole object for each.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// More bytes than [`LONGEST`].
        #[error("the range is longer than the {LONGEST} bytes a range may be")]
        Long,
        /// A unit other than `bytes`.
        #[error("the range is not counted in bytes")]
        Unit,
        /// More than one range: S3 serves one.
        #[error("the value asks for more than one range, and S3 serves one")]
        Several,
        /// No range at all, or one that does not read as RFC 9110 section 14.1.1
        /// writes it -- a first position after the last among them.
        #[error("the value is no range of bytes as RFC 9110 writes one")]
        Malformed,
    }
}

atomos_error::error! {
    /// A range the object's bytes cannot satisfy: answered `416` with
    /// `InvalidRange`, the `Content-Range` saying the object's length
    /// ([`Unsatisfiable::content_range`]).
    #[error("the range asks for no byte of an object of {length} bytes")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Unsatisfiable {
        /// The object's length.
        pub length: u64,
    }
}

impl Unsatisfiable {
    /// The `Content-Range` of the `416` answer: `bytes */<length>`.
    #[must_use]
    pub fn content_range(&self) -> String {
        format!("bytes */{}", self.length)
    }
}

/// The bytes of an object a range resolved to: what a `206` answer
/// carries, and its `Content-Range` ([`fmt::Display`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Satisfied {
    /// The first byte served.
    first: u64,
    /// The last byte served, at most the object's last.
    last: u64,
    /// The object's whole length.
    length: u64,
}

impl Satisfied {
    /// The first byte served.
    #[must_use]
    pub fn first(&self) -> u64 {
        self.first
    }

    /// The last byte served.
    #[must_use]
    pub fn last(&self) -> u64 {
        self.last
    }

    /// How many bytes are served: the answer's `Content-Length`.
    #[must_use]
    pub fn served(&self) -> u64 {
        self.last - self.first + 1
    }
}

impl fmt::Display for Satisfied {
    /// The `Content-Range`: `bytes <first>-<last>/<length>`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "bytes {}-{}/{}",
            self.first, self.last, self.length
        )
    }
}

impl Range {
    /// The bytes of an object of `length` bytes this range asks for (RFC
    /// 9110 section 14.1.1): a last position past the object's end is its
    /// end, a suffix longer than the object the whole object.
    ///
    /// # Errors
    ///
    /// [`Unsatisfiable`] where the range asks for no byte the object has:
    /// a first position at or past its end, a suffix of no bytes, any range
    /// of an object of no bytes, and a range whose last position is before
    /// its first, which [`read`] never reads.
    pub fn resolve(self, length: u64) -> Result<Satisfied, Unsatisfiable> {
        let unsatisfiable = Unsatisfiable { length };
        let end = length.checked_sub(1).ok_or(unsatisfiable)?;
        let first = match self {
            Self::From { first, .. } if first > end => return Err(unsatisfiable),
            Self::From { first, .. } => first,
            Self::Suffix { length: 0 } => return Err(unsatisfiable),
            Self::Suffix { length: suffix } => length.saturating_sub(suffix),
        };
        let last = match self {
            Self::From {
                last: Some(last), ..
            } => last.min(end),
            Self::From { last: None, .. } | Self::Suffix { .. } => end,
        };
        if last < first {
            return Err(unsatisfiable);
        }
        Ok(Satisfied {
            first,
            last,
            length,
        })
    }
}

impl fmt::Display for Range {
    /// The value of a `Range` header that [`read`] reads as this range.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::From {
                first,
                last: Some(last),
            } => write!(formatter, "bytes={first}-{last}"),
            Self::From { first, last: None } => write!(formatter, "bytes={first}-"),
            Self::Suffix { length } => write!(formatter, "bytes=-{length}"),
        }
    }
}

/// A `Range` header's value (RFC 9110 section 14.1): the unit `bytes`,
/// without regard to case, `=`, then a list of one range -- empty elements
/// of the list and the space around them passed over, as section 5.6.1
/// asks of a list's reader.
///
/// # Errors
///
/// [`Error`]: a value longer than [`LONGEST`], of another unit, of more
/// than one range, or that does not read; the service answers each with
/// the whole object (RFC 9110 section 14.2).
pub fn read(value: &str) -> Result<Range, Error> {
    if value.len() > LONGEST {
        return Err(Error::Long);
    }
    let (unit, set) = value.split_once('=').ok_or(Error::Malformed)?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return Err(Error::Unit);
    }
    let mut ranges = set
        .split(',')
        .map(|element| element.trim_matches(|character| character == ' ' || character == '\t'))
        .filter(|element| !element.is_empty());
    let only = ranges.next().ok_or(Error::Malformed)?;
    if ranges.next().is_some() {
        return Err(Error::Several);
    }
    spec(only)
}

/// One range-spec: `first-last`, `first-` or `-suffix`.
fn spec(text: &str) -> Result<Range, Error> {
    let (first, last) = text.split_once('-').ok_or(Error::Malformed)?;
    if first.is_empty() {
        return Ok(Range::Suffix {
            length: position(last)?,
        });
    }
    let first = position(first)?;
    if last.is_empty() {
        return Ok(Range::From { first, last: None });
    }
    let last = position(last)?;
    if first > last {
        return Err(Error::Malformed);
    }
    Ok(Range::From {
        first,
        last: Some(last),
    })
}

/// A position: one or more digits, read as the largest 64-bit number where
/// it is larger -- past every object's end, as a position of that size
/// means.
fn position(digits: &str) -> Result<u64, Error> {
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::Malformed);
    }
    Ok(digits.parse::<u64>().unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, LONGEST, Range, Satisfied, Unsatisfiable, read};

    // Partition: each form RFC 9110 section 14.1.1 writes, read as itself
    // (oracle: the RFC's grammar).
    #[test]
    fn each_form_of_a_byte_range_reads_as_the_range_it_names() {
        assert_eq!(
            read("bytes=0-499"),
            Ok(Range::From {
                first: 0,
                last: Some(499)
            })
        );
        assert_eq!(
            read("bytes=9500-"),
            Ok(Range::From {
                first: 9500,
                last: None
            })
        );
        assert_eq!(read("bytes=-500"), Ok(Range::Suffix { length: 500 }));
    }

    #[test]
    fn each_form_is_written_as_rfc_9110_writes_it_and_read_back() {
        // Partition: the three forms, each written once; oracle: RFC 9110
        // section 14.1.1's syntax of a byte range, and `read` as inverse.
        for (range, written) in [
            (
                Range::From {
                    first: 0,
                    last: Some(9),
                },
                "bytes=0-9",
            ),
            (
                Range::From {
                    first: 5,
                    last: None,
                },
                "bytes=5-",
            ),
            (Range::Suffix { length: 3 }, "bytes=-3"),
        ] {
            assert_eq!(range.to_string(), written);
            assert_eq!(read(written), Ok(range));
        }
    }

    // Partition: the unit without regard to case, and a list's empty
    // elements and space passed over (RFC 9110 sections 14.1 and 5.6.1).
    #[test]
    fn the_unit_is_read_in_any_case_and_a_list_s_empty_elements_are_passed_over() {
        let expected = Ok(Range::From {
            first: 1,
            last: Some(2),
        });
        assert_eq!(read("BYTES=1-2"), expected);
        assert_eq!(read("Bytes=, 1-2 ,\t,"), expected);
    }

    // Partition: every refusal names its reason (oracle: RFC 9110 and
    // S3's one range).
    #[test]
    fn values_that_are_no_one_range_of_bytes_are_refused_with_their_reason() {
        assert_eq!(read("items=0-1"), Err(Error::Unit));
        assert_eq!(read("bytes=0-1,4-5"), Err(Error::Several));
        for malformed in [
            "",
            "bytes",
            "bytes=",
            "bytes=,",
            "bytes=-",
            "bytes=a-1",
            "bytes=1-a",
            "bytes=5-4",
            "bytes=1",
            "bytes=+1-2",
            "bytes=1-2-3",
            "bytes=- 5",
        ] {
            assert_eq!(read(malformed), Err(Error::Malformed), "{malformed:?}");
        }
    }

    // Boundary: a value of exactly LONGEST bytes is read, one more refused.
    #[test]
    fn a_value_of_the_longest_length_is_read_and_one_byte_more_is_refused() {
        let spaced = format!("bytes=0-1{}", " ".repeat(LONGEST - "bytes=0-1".len()));
        assert_eq!(spaced.len(), LONGEST);
        assert!(read(&spaced).is_ok());
        assert_eq!(read(&format!("{spaced} ")), Err(Error::Long));
    }

    // Boundary: positions past 64 bits are the largest position, so that
    // they ask for bytes past every object's end (oracle: RFC 9110: a
    // position is a non-negative integer of any size).
    #[test]
    fn a_position_past_sixty_four_bits_is_read_as_the_largest() {
        let huge = "99999999999999999999999";
        assert_eq!(
            read(&format!("bytes={huge}-")),
            Ok(Range::From {
                first: u64::MAX,
                last: None
            })
        );
        assert_eq!(
            read(&format!("bytes=0-{huge}")),
            Ok(Range::From {
                first: 0,
                last: Some(u64::MAX)
            })
        );
        assert_eq!(
            read(&format!("bytes=-{huge}")),
            Ok(Range::Suffix { length: u64::MAX })
        );
    }

    fn satisfied(first: u64, last: u64, length: u64) -> Satisfied {
        Satisfied {
            first,
            last,
            length,
        }
    }

    // Boundary: resolution at the object's last byte and one past it, a
    // last position past the end, and suffixes shorter and longer than the
    // object (oracle: RFC 9110 section 14.1.1's examples, a 10000-byte
    // representation).
    #[test]
    fn a_range_resolves_to_the_bytes_rfc_9110_s_examples_name() {
        let from = |first, last| Range::From { first, last };
        assert_eq!(
            from(0, Some(499)).resolve(10000),
            Ok(satisfied(0, 499, 10000))
        );
        assert_eq!(
            from(9500, None).resolve(10000),
            Ok(satisfied(9500, 9999, 10000))
        );
        assert_eq!(
            Range::Suffix { length: 500 }.resolve(10000),
            Ok(satisfied(9500, 9999, 10000))
        );
        assert_eq!(
            from(9999, Some(20000)).resolve(10000),
            Ok(satisfied(9999, 9999, 10000))
        );
        assert_eq!(
            Range::Suffix { length: 20000 }.resolve(10000),
            Ok(satisfied(0, 9999, 10000))
        );
        let unsatisfiable = Err(Unsatisfiable { length: 10000 });
        assert_eq!(from(10000, None).resolve(10000), unsatisfiable);
        assert_eq!(from(u64::MAX, Some(u64::MAX)).resolve(10000), unsatisfiable);
        assert_eq!(Range::Suffix { length: 0 }.resolve(10000), unsatisfiable);
        assert_eq!(from(5, Some(4)).resolve(10000), unsatisfiable);
    }

    // Boundary: an object of no bytes satisfies no range, a suffix range
    // included, as S3 answers `InvalidRange`.
    #[test]
    fn an_object_of_no_bytes_satisfies_no_range() {
        for range in [
            Range::From {
                first: 0,
                last: None,
            },
            Range::Suffix { length: 1 },
        ] {
            assert_eq!(range.resolve(0), Err(Unsatisfiable { length: 0 }));
        }
    }

    // The headers written: `Content-Range` of a 206 and of a 416 (oracle:
    // RFC 9110 section 14.4's grammar).
    #[test]
    fn an_answer_s_content_range_is_written_as_rfc_9110_writes_it() {
        let served = Range::From {
            first: 2,
            last: Some(5),
        }
        .resolve(10)
        .expect("satisfiable");
        assert_eq!(served.to_string(), "bytes 2-5/10");
        assert_eq!((served.first(), served.last(), served.served()), (2, 5, 4));
        let refused = Range::Suffix { length: 0 }
            .resolve(10)
            .expect_err("unsatisfiable");
        assert_eq!(refused.content_range(), "bytes */10");
        assert_eq!(
            refused.to_string(),
            "the range asks for no byte of an object of 10 bytes"
        );
        assert_eq!(
            Error::Several.to_string(),
            "the value asks for more than one range, and S3 serves one"
        );
    }

    fn ranges() -> impl Strategy<Value = Range> {
        prop_oneof![
            (any::<u64>(), any::<u64>()).prop_map(|(one, other)| Range::From {
                first: one.min(other),
                last: Some(one.max(other)),
            }),
            any::<u64>().prop_map(|first| Range::From { first, last: None }),
            any::<u64>().prop_map(|length| Range::Suffix { length }),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        // Property: what a range writes reads as that range.
        #[test]
        fn a_range_written_reads_as_itself(range in ranges()) {
            prop_assert_eq!(read(&range.to_string()), Ok(range));
        }

        // Property: whatever resolves lies inside the object and serves at
        // least one byte; whatever does not, asked for no byte of it.
        #[test]
        fn a_resolved_range_lies_inside_its_object(range in ranges(), length in any::<u64>()) {
            match range.resolve(length) {
                Ok(served) => {
                    prop_assert!(served.first() <= served.last());
                    prop_assert!(served.last() < length);
                    prop_assert!(served.served() >= 1);
                }
                Err(refused) => prop_assert_eq!(refused.length, length),
            }
        }

        // Property: any text is read or refused, never a panic, and what
        // reads is written as a value that reads as the same range.
        #[test]
        fn any_text_read_writes_a_value_that_reads_as_the_same_range(text in "(?i:bytes)?[=0-9, -]{0,40}|.{0,300}") {
            if let Ok(range) = read(&text) {
                prop_assert_eq!(read(&range.to_string()), Ok(range));
            }
        }
    }
}
