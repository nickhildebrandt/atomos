// SPDX-License-Identifier: Apache-2.0

//! The readers' and writers' laws over any head and any input (decision
//! 0336; §7, property tests): what is written reads back as itself and
//! takes every byte written; any beginning of a head that reads is waited
//! for, never refused; what follows a head changes nothing of it; a line
//! that ends in a line feed alone, a field folded over lines and a line
//! past its limit are refused wherever they stand; and any input is read,
//! refused or waited for -- what is read writes a head that reads back the
//! same (an oracle of the specification's: RFC 9112's grammar, which the
//! strategies below write); and a range of bytes written reads back, its
//! span the bytes it names that the representation holds (RFC 9110
//! section 14.1).

mod common;

use atomos_http::{Error, Head, Limits, Request, RequestLine, Response, StatusLine, range};
use proptest::prelude::*;

use common::{token, value};

/// Fields: names and values.
fn fields() -> impl Strategy<Value = Vec<(String, Vec<u8>)>> {
    proptest::collection::vec((token(), value()), 0..8)
}

/// Any request head that reads.
fn requests() -> impl Strategy<Value = Request> {
    (token(), "[!$-;=?-\\[\\]_a-z~]{1,40}", fields()).prop_map(|(method, target, fields)| {
        let line = RequestLine::new(&method, &target).expect("a line of the grammar");
        fields
            .iter()
            .try_fold(Request::new(line), |request, (name, value)| {
                request.with(name, value)
            })
            .expect("fields of the grammar")
    })
}

/// Any response head that reads.
fn responses() -> impl Strategy<Value = Response> {
    (100_u16..=599, proptest::option::of(value()), fields()).prop_map(|(status, reason, fields)| {
        let line = StatusLine::new(status).expect("a status");
        let line = match reason {
            Some(reason) => line.with_reason(reason).expect("a phrase of the grammar"),
            None => line,
        };
        fields
            .iter()
            .try_fold(Response::new(line), |response, (name, value)| {
                response.with(name, value)
            })
            .expect("fields of the grammar")
    })
}

/// The laws every head of a kind keeps: written, it reads back as itself,
/// every byte taken; each beginning of it is waited for; what follows it
/// changes nothing.
fn lawful<H: Head + PartialEq + std::fmt::Debug>(
    head: &H,
    after: &[u8],
) -> Result<(), TestCaseError> {
    let written = head.written();
    let whole = held(H::read(&written, &Limits::STANDARD))?.expect("a written head is whole");
    prop_assert_eq!(&whole.head, head);
    prop_assert_eq!(whole.length, written.len());
    for end in 0..written.len() {
        prop_assert!(
            held(H::read(&written[..end], &Limits::STANDARD))?.is_none(),
            "{:?} of {:?} was not waited for",
            end,
            String::from_utf8_lossy(&written)
        );
    }
    let followed = [written.as_slice(), after].concat();
    let again =
        held(H::read(&followed, &Limits::STANDARD))?.expect("a head before a body is whole");
    prop_assert_eq!(&again.head, head);
    prop_assert_eq!(again.length, written.len());
    Ok(())
}

/// A head of `head`'s lines, one of its line ends made `end`.
fn ended_otherwise(written: &[u8], which: usize, end: &[u8]) -> Vec<u8> {
    let ends: Vec<usize> = written
        .windows(2)
        .enumerate()
        .filter(|(_, pair)| *pair == b"\r\n")
        .map(|(at, _)| at)
        .collect();
    let at = ends[which % ends.len()];
    [&written[..at], end, &written[at + 2..]].concat()
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-HTTP-2, REQ-HTTP-3. Technique: property. Oracle: relation (a round trip).
    #[test]
    fn a_written_request_reads_back_whole_and_each_beginning_is_waited_for(
        request in requests(),
        after in proptest::collection::vec(any::<u8>(), 0..32),
    ) {
        lawful(&request, &after)?;
    }

    /// Verifies: REQ-HTTP-2, REQ-HTTP-3. Technique: property. Oracle: relation (a round trip).
    #[test]
    fn a_written_response_reads_back_whole_and_each_beginning_is_waited_for(
        response in responses(),
        after in proptest::collection::vec(any::<u8>(), 0..32),
    ) {
        lawful(&response, &after)?;
    }

    /// Verifies: REQ-HTTP-1. Technique: syntax, property. Oracle: specification.
    #[test]
    fn a_line_feed_alone_is_refused_wherever_it_ends_a_line(
        request in requests(),
        which in any::<usize>(),
    ) {
        let bare = ended_otherwise(&request.written(), which, b"\n");
        let refused = Request::read(&bare, &Limits::STANDARD);
        prop_assert!(
            matches!(refused, Err(Error::BareLineFeed { .. })),
            "{:?}: {:?}",
            String::from_utf8_lossy(&bare),
            refused
        );
    }

    /// Verifies: REQ-HTTP-1. Technique: property, metamorphic. Oracle: specification.
    #[test]
    fn a_field_folded_over_lines_is_refused_wherever_it_stands(
        response in responses(),
        which in any::<usize>(),
        white in prop_oneof![Just(&b" "[..]), Just(&b"\t"[..])],
    ) {
        // Metamorphic: a line end inside the head made a line end and white
        // space -- the next line folded onto it.
        let written = response.written();
        let lines = written.windows(2).filter(|pair| *pair == b"\r\n").count();
        // The last line end ends the head; folding it would make no head.
        prop_assume!(lines > 1);
        let folded = ended_otherwise(&written, which % (lines - 1), &[b"\r\n", white].concat());
        let refused = Response::read(&folded, &Limits::STANDARD);
        prop_assert!(
            matches!(refused, Err(Error::Folded { .. })),
            "{:?}: {:?}",
            String::from_utf8_lossy(&folded),
            refused
        );
    }

    /// Verifies: REQ-HTTP-2. Technique: boundary, property. Oracle: specification.
    #[test]
    fn a_head_is_refused_once_it_outgrows_its_limit_and_read_within_it(
        request in requests(),
    ) {
        // Boundary: the head's own length, and one byte under it.
        let written = request.written();
        let fitting = Limits { head: written.len(), ..Limits::STANDARD };
        prop_assert!(held(Request::read(&written, &fitting))?.is_some());
        let short = Limits { head: written.len() - 1, ..Limits::STANDARD };
        prop_assert_eq!(Request::read(&written, &short), Err(Error::Large { most: written.len() - 1 }));
    }

    /// Verifies: REQ-HTTP-2, REQ-HTTP-3. Technique: property. Oracle: invariant.
    #[test]
    fn any_input_is_read_refused_or_waited_for_and_what_reads_writes_itself_again(
        input in proptest::collection::vec(
            prop_oneof![
                4 => 0x20_u8..=0x7e,
                2 => Just(b'\r'),
                2 => Just(b'\n'),
                1 => Just(b':'),
                1 => any::<u8>(),
            ],
            0..200,
        ),
        response in any::<bool>(),
    ) {
        let input = if response {
            [b"HTTP/1.1 200 OK\r\n".as_slice(), &input].concat()
        } else {
            [b"GET / HTTP/1.1\r\n".as_slice(), &input].concat()
        };
        if response {
            if let Ok(Some(whole)) = Response::read(&input, &Limits::STANDARD) {
                prop_assert!(whole.length <= input.len());
                prop_assert!(input[..whole.length].ends_with(b"\r\n\r\n"));
                lawful(&whole.head, &[])?;
            }
        } else if let Ok(Some(whole)) = Request::read(&input, &Limits::STANDARD) {
            prop_assert!(whole.length <= input.len());
            prop_assert!(input[..whole.length].ends_with(b"\r\n\r\n"));
            lawful(&whole.head, &[])?;
        }
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    #[test]
    fn a_range_written_reads_back_and_its_span_lies_within_the_representation(
        first in 0_u64..300,
        last in proptest::option::of(0_u64..300),
        suffix in any::<bool>(),
        complete in 0_u64..200,
    ) {
        // Round trip of a range as RFC 9110 section 14.1.1 writes it, and
        // its resolution against a model of section 14.1.2: the bytes it
        // names that the representation holds, as a set of positions.
        let written = match (suffix, last) {
            (true, _) => format!("bytes=-{first}"),
            (false, Some(last)) => format!("bytes={first}-{last}"),
            (false, None) => format!("bytes={first}-"),
        };
        let read = range::asked(written.as_bytes());
        let wanted: Vec<u64> = match (suffix, last) {
            (true, _) => (complete.saturating_sub(first)..complete).collect(),
            (false, Some(last)) if last < first => {
                prop_assert_eq!(read, None, "{}", written);
                return Ok(());
            }
            (false, Some(last)) => (first..=last).filter(|byte| *byte < complete).collect(),
            (false, None) => (first..complete).collect(),
        };
        let Some(asked) = read else {
            return Err(TestCaseError::fail(format!("{written} does not read")));
        };
        match asked.of(complete) {
            range::Held::Part(span) => {
                prop_assert_eq!((span.first()..=span.last()).collect::<Vec<u64>>(), wanted);
                let whole = format!("/{complete}");
                prop_assert!(span.content_range(complete).ends_with(&whole));
            }
            // Some of the last bytes of a representation of none
            // (section 14.1.2): satisfiable, and no span to say.
            range::Held::Whole => prop_assert!(
                suffix && first > 0 && complete == 0,
                "{} of {}", written, complete
            ),
            range::Held::Unsatisfied => {
                prop_assert!(wanted.is_empty(), "{} of {}", written, complete);
            }
        }
    }
}

/// A reading's refusal as a failed case, said.
fn held<T>(read: Result<T, Error>) -> Result<T, TestCaseError> {
    read.map_err(|error| TestCaseError::fail(atomos_error::said(&error)))
}
