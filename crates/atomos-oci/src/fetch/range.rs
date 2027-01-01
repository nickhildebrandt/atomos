// SPDX-License-Identifier: Apache-2.0

//! A file's byte ranges: how a large file is cut to be fetched over several
//! connections at once, what a server says it answered with
//! (`Content-Range`, RFC 9110 section 14.4), and whether an answer holds what
//! was asked ([`judged`]). A server's status and headers are untrusted input:
//! every number is checked, and an answer that does not say exactly the
//! range asked is never written as one.

/// From which size a file is fetched in ranges: sixteen mebibytes. Below
/// it, a file is a round trip and a short transfer, and a connection of
/// its own is what the other files want; above it, one connection is the
/// bound -- the kernel's 104 MiB package took 1.35-1.51 s over one and
/// 0.55 s in four ranges at once on the build VM, 4.3-4.6 s and 2.6-3.3 s
/// on the home line (the performance research of 2026-12-17, §2.5).
pub const RANGED: u64 = 16 << 20;

/// How many ranges a large file is cut into: the measured four.
pub const PARTS: u64 = 4;

/// The ranges a file of `size` bytes is fetched in: one for a file under
/// `ranged` bytes, else [`PARTS`] of equal length, the last taking what is
/// left. The same size always gives the same ranges, which is what lets a
/// later build go on with the ranges an earlier one left.
#[must_use]
pub fn split(size: u64, ranged: u64) -> Vec<Span> {
    if size < ranged.max(PARTS) {
        return vec![Span {
            start: 0,
            end: size,
        }];
    }
    let length = size / PARTS;
    (0..PARTS)
        .map(|part| Span {
            start: part * length,
            end: if part + 1 == PARTS {
                size
            } else {
                (part + 1) * length
            },
        })
        .collect()
}

/// The bytes from `start` up to `end`, not including it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Span {
    /// The first byte.
    pub start: u64,
    /// The byte after the last.
    pub end: u64,
}

impl Span {
    /// How many bytes it holds.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    /// Whether it holds none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// What a `206 Partial Content` answer says it holds: `bytes first-last/size`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentRange {
    /// The first byte it holds.
    pub first: u64,
    /// The last byte it holds.
    pub last: u64,
    /// The whole file's size, where the server says it.
    pub size: Option<u64>,
}

atomos_error::error! {
    /// Why a `Content-Range` does not read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// Not `bytes first-last/size`.
        #[error("not `bytes first-last/size`")]
        Malformed,
        /// A last byte before the first.
        #[error("a range that ends before it begins")]
        Backwards,
        /// A last byte at or past the size it names: RFC 9110 section 14.4
        /// calls such a range invalid.
        #[error("a range that ends past the size it names")]
        Outside,
    }
}

/// The `Content-Range` of an answer of part of a file, as RFC 9110 writes
/// it: `bytes 0-499/1234`, the size `*` where the server does not know it.
/// An unsatisfied range's `bytes */1234` is none: it holds no bytes.
///
/// # Errors
///
/// [`Error`]: anything else, a number with a sign or of more digits than
/// a 64-bit count holds among it, a range that ends before it begins, and
/// one that ends at or past the size it names.
pub fn read(value: &str) -> Result<ContentRange, Error> {
    let rest = value
        .trim()
        .strip_prefix("bytes ")
        .ok_or(Error::Malformed)?;
    let (range, size) = rest.split_once('/').ok_or(Error::Malformed)?;
    let (first, last) = range.split_once('-').ok_or(Error::Malformed)?;
    let number = |digits: &str| {
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Error::Malformed);
        }
        digits.parse::<u64>().map_err(|_| Error::Malformed)
    };
    let (first, last) = (number(first)?, number(last)?);
    if last < first {
        return Err(Error::Backwards);
    }
    let size = match size {
        "*" => None,
        digits => Some(number(digits)?),
    };
    if size.is_some_and(|size| last >= size) {
        return Err(Error::Outside);
    }
    Ok(ContentRange { first, last, size })
}

/// What a place was asked for: the bytes of the range `span` of a file of
/// `size` bytes from byte `from` on -- its partial file holds those before
/// -- by a `Range` request where `ranged` says so, the whole file otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asked {
    /// The range of the file the transfer is for.
    pub span: Span,
    /// Its first byte not yet in its partial file.
    pub from: u64,
    /// The whole file's size.
    pub size: u64,
    /// Whether the request named a range, `bytes=from-(end-1)`.
    pub ranged: bool,
}

/// What an answer holds of what was [`Asked`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// Exactly the range asked: `206` with a `Content-Range` from `from` to
    /// the span's last byte, of the file's size or of a size not said.
    Range,
    /// The whole file, from its first byte -- `200`, or `206` with a range
    /// of all of it where no range was asked: usable where the span starts
    /// at the file's first byte.
    Whole,
    /// A range the place was asked for answered with another range, a
    /// `Content-Range` that does not read, or the whole file where the span
    /// starts later: the place gives no ranges one can rely on, and the file
    /// is fetched whole from it.
    Unranged,
    /// The place has not got the file: `404 Not Found`, `410 Gone`.
    Missing,
    /// Asked again: `416`, its partial file not the file's start; `429` and
    /// every `5xx`; a part where the whole was asked.
    Again,
    /// Any other status.
    Refused,
}

/// What an answer of `status`, with the `Content-Range` `content_range`
/// where it has one, holds of `asked`. Pure, and total: whatever a server
/// sends, an answer is judged, never a range taken on its word.
#[must_use]
pub fn judged(status: u16, content_range: Option<&str>, asked: &Asked) -> Answer {
    let read = content_range.map(read);
    match status {
        206 if asked.ranged => match read {
            Some(Ok(range))
                if range.first == asked.from
                    && range.last.checked_add(1) == Some(asked.span.end)
                    && range.size.is_none_or(|size| size == asked.size) =>
            {
                Answer::Range
            }
            _ => Answer::Unranged,
        },
        // A part where the whole was asked: the whole file where it says all
        // of it, and nothing to write otherwise.
        206 => match read {
            Some(Ok(range))
                if asked.span.start == 0
                    && range.first == 0
                    && range.last.checked_add(1) == Some(asked.size)
                    && range.size.is_none_or(|size| size == asked.size) =>
            {
                Answer::Whole
            }
            _ => Answer::Again,
        },
        200 if asked.span.start == 0 => Answer::Whole,
        200 => Answer::Unranged,
        404 | 410 => Answer::Missing,
        416 | 429 | 500..=599 => Answer::Again,
        _ => Answer::Refused,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Answer, Asked, ContentRange, Error, PARTS, RANGED, Span, judged, read, split};

    #[test]
    fn a_small_file_is_one_range_and_a_large_one_four_that_cover_it() {
        assert_eq!(split(10, RANGED), vec![Span { start: 0, end: 10 }]);
        assert_eq!(split(0, RANGED), vec![Span { start: 0, end: 0 }]);
        assert_eq!(
            split(RANGED - 1, RANGED),
            vec![Span {
                start: 0,
                end: RANGED - 1
            }]
        );
        let kernel = 104 << 20;
        let spans = split(kernel, RANGED);
        assert_eq!(spans.len() as u64, PARTS);
        assert_eq!(
            spans[0],
            Span {
                start: 0,
                end: 26 << 20
            }
        );
        assert_eq!(spans[3].end, kernel);
        // Fewer bytes than parts are one range, however low the threshold.
        assert_eq!(split(3, 1).len(), 1);
        assert_eq!(split(5, 1).len() as u64, PARTS);
        assert!(Span { start: 4, end: 4 }.is_empty());
        assert_eq!(Span { start: 4, end: 2 }.len(), 0);
    }

    #[test]
    fn a_content_range_reads_as_rfc_9110_writes_it() {
        assert_eq!(
            read("bytes 0-499/1234"),
            Ok(ContentRange {
                first: 0,
                last: 499,
                size: Some(1234)
            })
        );
        assert_eq!(
            read(" bytes 5-5/* "),
            Ok(ContentRange {
                first: 5,
                last: 5,
                size: None
            })
        );
        for malformed in [
            "",
            "bytes",
            "bytes */1234",
            "bytes 0-1",
            "items 0-1/2",
            "bytes -1-2/3",
            "bytes +1-2/3",
            "bytes 1-/3",
            "bytes 0-1/x",
            "bytes 0-99999999999999999999/1",
        ] {
            assert_eq!(read(malformed), Err(Error::Malformed), "{malformed}");
        }
        assert_eq!(read("bytes 9-1/10"), Err(Error::Backwards));
        assert_eq!(
            Error::Backwards.to_string(),
            "a range that ends before it begins"
        );
        // A last byte at or past the size it names: invalid, not a range.
        for outside in [
            "bytes 0-9/5",
            "bytes 0-5/5",
            "bytes 0-18446744073709551615/18446744073709551615",
        ] {
            assert_eq!(read(outside), Err(Error::Outside), "{outside}");
        }
        assert_eq!(read("bytes 0-4/5").map(|range| range.last), Ok(4));
        assert_eq!(
            Error::Outside.to_string(),
            "a range that ends past the size it names"
        );
    }

    /// The range from byte 10 to the end of a 100-byte file's second half.
    fn second_half(ranged: bool) -> Asked {
        Asked {
            span: Span {
                start: 50,
                end: 100,
            },
            from: 60,
            size: 100,
            ranged,
        }
    }

    #[test]
    fn an_answer_holds_the_range_asked_only_where_it_says_exactly_that_range() {
        let asked = second_half(true);
        assert_eq!(judged(206, Some("bytes 60-99/100"), &asked), Answer::Range);
        assert_eq!(judged(206, Some("bytes 60-99/*"), &asked), Answer::Range);
        // Another first byte, another last, another size, none that reads,
        // none at all, and the last byte a server may make overflow: the
        // place gives no ranges one can rely on.
        for range in [
            Some("bytes 59-99/100"),
            Some("bytes 60-98/100"),
            Some("bytes 60-99/101"),
            Some("bytes 60-99"),
            Some("bytes 0-18446744073709551615/*"),
            None,
        ] {
            assert_eq!(judged(206, range, &asked), Answer::Unranged, "{range:?}");
        }
        // The whole file where a later range was asked: no ranges either.
        assert_eq!(judged(200, None, &asked), Answer::Unranged);
        // The whole file for a span from the first byte: the whole file.
        let first = Asked {
            span: Span { start: 0, end: 50 },
            from: 0,
            ..asked
        };
        assert_eq!(judged(200, None, &first), Answer::Whole);
    }

    #[test]
    fn a_part_where_the_whole_was_asked_is_the_whole_only_where_it_is_all_of_it() {
        let whole = Asked {
            span: Span { start: 0, end: 100 },
            from: 0,
            size: 100,
            ranged: false,
        };
        assert_eq!(judged(206, Some("bytes 0-99/100"), &whole), Answer::Whole);
        assert_eq!(judged(206, Some("bytes 0-99/*"), &whole), Answer::Whole);
        for range in [Some("bytes 0-49/100"), Some("bytes 1-99/100"), None] {
            assert_eq!(judged(206, range, &whole), Answer::Again, "{range:?}");
        }
        assert_eq!(
            judged(206, Some("bytes 50-99/100"), &second_half(false)),
            Answer::Again
        );
    }

    #[test]
    fn each_other_status_is_missing_asked_again_or_refused() {
        let asked = second_half(true);
        for (status, answer) in [
            (404, Answer::Missing),
            (410, Answer::Missing),
            (416, Answer::Again),
            (429, Answer::Again),
            (500, Answer::Again),
            (503, Answer::Again),
            (599, Answer::Again),
            (301, Answer::Refused),
            (403, Answer::Refused),
            (0, Answer::Refused),
        ] {
            assert_eq!(judged(status, None, &asked), answer, "{status}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// The ranges of any file cover it exactly: in order, each after
        /// the last, none empty but a file's of no bytes, the last ending
        /// where the file does.
        #[test]
        fn the_ranges_cover_the_file_exactly(size in 0u64..1 << 40, ranged in 1u64..1 << 30) {
            let spans = split(size, ranged);
            prop_assert_eq!(spans[0].start, 0);
            prop_assert_eq!(spans.last().map(|span| span.end), Some(size));
            for pair in spans.windows(2) {
                prop_assert_eq!(pair[0].end, pair[1].start);
                prop_assert!(!pair[0].is_empty());
            }
            prop_assert_eq!(spans.iter().map(Span::len).sum::<u64>(), size);
        }

        /// What is written as RFC 9110 writes it -- a size, where one is
        /// said, past the last byte -- reads back.
        #[test]
        fn a_written_range_reads_back(first in any::<u64>(), length in any::<u64>(), beyond in proptest::option::of(any::<u64>())) {
            let last = first.saturating_add(length);
            let size = beyond.and_then(|beyond| last.checked_add(1)?.checked_add(beyond % 1024));
            let written = format!(
                "bytes {first}-{last}/{}",
                size.map_or_else(|| "*".to_owned(), |size| size.to_string())
            );
            prop_assert_eq!(read(&written), Ok(ContentRange { first, last, size }));
        }

        #[test]
        fn anything_read_is_a_forward_range(value in ".{0,40}") {
            if let Ok(range) = read(&value) {
                prop_assert!(range.first <= range.last);
                prop_assert!(range.size.is_none_or(|size| range.last < size));
            }
        }

        /// Whatever a server answers to whatever was asked -- numbers at
        /// the ends of a 64-bit count among them -- the judgement is made,
        /// and a range is taken only where its header says exactly that one.
        #[test]
        fn an_answer_is_judged_whatever_it_says(
            status in prop_oneof![Just(200u16), Just(206u16), any::<u16>()],
            first in prop_oneof![Just(0u64), Just(u64::MAX), any::<u64>()],
            last in prop_oneof![Just(u64::MAX), any::<u64>()],
            start in any::<u64>(),
            end in any::<u64>(),
            from in any::<u64>(),
            size in any::<u64>(),
            ranged in any::<bool>(),
        ) {
            let header = format!("bytes {first}-{last}/{size}");
            let asked = Asked { span: Span { start, end }, from, size, ranged };
            let answer = judged(status, Some(&header), &asked);
            if answer == Answer::Range {
                prop_assert!(status == 206 && ranged && first == from);
                prop_assert_eq!(last.checked_add(1), Some(end));
            }
            if answer == Answer::Whole {
                prop_assert_eq!(start, 0);
            }
        }
    }
}
