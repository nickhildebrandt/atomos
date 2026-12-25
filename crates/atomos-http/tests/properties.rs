// SPDX-License-Identifier: Apache-2.0

//! The readers' and writers' laws over any head and any input (decision
//! 0336; §7, property tests): what is written reads back as itself and
//! takes every byte written; any beginning of a head that reads is waited
//! for, never refused; what follows a head changes nothing of it; a line
//! that ends in a line feed alone, a field folded over lines and a line
//! past its limit are refused wherever they stand; and any input is read,
//! refused or waited for -- what is read writes a head that reads back the
//! same (an oracle of the specification's: RFC 9112's grammar, which the
//! strategies below write).

use atomos_http::{Error, Head, Limits, Request, RequestLine, Response, StatusLine, Version};
use proptest::prelude::*;

/// A token (RFC 9110 section 5.6.2).
fn token() -> impl Strategy<Value = String> {
    "[!#$%&'*+.^_`|~0-9A-Za-z-]{1,12}"
}

/// A field's value: text, no white space around it.
fn value() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(
        prop_oneof![
            8 => 0x21_u8..=0x7e,
            1 => Just(b' '),
            1 => Just(b'\t'),
            1 => 0x80_u8..=0xff,
        ],
        0..24,
    )
    .prop_map(|value| value.trim_ascii().to_vec())
}

/// Fields: names and values.
fn fields() -> impl Strategy<Value = Vec<(String, Vec<u8>)>> {
    proptest::collection::vec((token(), value()), 0..8)
}

fn version() -> impl Strategy<Value = Version> {
    prop_oneof![Just(Version::Http10), Just(Version::Http11)]
}

/// Any request head that reads.
fn request() -> impl Strategy<Value = Request> {
    (token(), "[!-~]{1,40}", version(), fields()).prop_map(|(method, target, version, fields)| {
        let line = RequestLine::new(&method, &target, version).expect("a line of the grammar");
        fields
            .iter()
            .try_fold(Request::new(line), |request, (name, value)| {
                request.with(name, value)
            })
            .expect("fields of the grammar")
    })
}

/// Any response head that reads.
fn response() -> impl Strategy<Value = Response> {
    (
        100_u16..=599,
        version(),
        proptest::option::of(value()),
        fields(),
    )
        .prop_map(|(status, version, reason, fields)| {
            let line = StatusLine::new(status)
                .expect("a status")
                .in_version(version);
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

    #[test]
    fn a_written_request_reads_back_whole_and_each_beginning_is_waited_for(
        request in request(),
        after in proptest::collection::vec(any::<u8>(), 0..32),
    ) {
        lawful(&request, &after)?;
    }

    #[test]
    fn a_written_response_reads_back_whole_and_each_beginning_is_waited_for(
        response in response(),
        after in proptest::collection::vec(any::<u8>(), 0..32),
    ) {
        lawful(&response, &after)?;
    }

    #[test]
    fn a_line_feed_alone_is_refused_wherever_it_ends_a_line(
        request in request(),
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

    #[test]
    fn a_field_folded_over_lines_is_refused_wherever_it_stands(
        response in response(),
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

    #[test]
    fn a_head_is_refused_once_it_outgrows_its_limit_and_read_within_it(
        request in request(),
    ) {
        // Boundary: the head's own length, and one byte under it.
        let written = request.written();
        let fitting = Limits { head: written.len(), ..Limits::STANDARD };
        prop_assert!(held(Request::read(&written, &fitting))?.is_some());
        let short = Limits { head: written.len() - 1, ..Limits::STANDARD };
        prop_assert_eq!(Request::read(&written, &short), Err(Error::Large { most: written.len() - 1 }));
    }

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

/// A reading's refusal as a failed case, said.
fn held<T>(read: Result<T, Error>) -> Result<T, TestCaseError> {
    read.map_err(|error| TestCaseError::fail(atomos_error::said(&error)))
}
