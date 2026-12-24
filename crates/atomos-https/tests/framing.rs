// SPDX-License-Identifier: Apache-2.0

//! Where a response ends on a link that never closes (roadmap M22.95;
//! SC-6, SC-8): RFC 9112 section 6.3's rules, the bytes before a status
//! line and after a response's end passed over, every bound held.
//!
//! The oracle is the response as written: what the framing hands on is
//! exactly its bytes, however they are cut into the transfers that bring
//! them, and with whatever came before and after them.

use atomos_https::framing::{Framing, MOST_HEAD, MOST_STRAY, Unframed};
use proptest::prelude::*;

/// What the framing of a response to `head_request` hands on of `pieces`,
/// and whether it ended.
fn framed(head_request: bool, pieces: &[&[u8]]) -> (Result<(), Unframed>, Vec<u8>, bool) {
    let mut framing = Framing::new(head_request);
    let mut out = Vec::new();
    for piece in pieces {
        if let Err(error) = framing.take(piece, &mut out) {
            return (Err(error), out, framing.ended());
        }
    }
    (Ok(()), out, framing.ended())
}

const LENGTH: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
const CHUNKED: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n5;name=value\r\nhello\r\nA\r\n0123456789\r\n0\r\nExpires: never\r\n\r\n";

// Requirement: RFC 9112 6.3 -- a body ends after its Content-Length, or
// after its last chunk and trailer. Technique: specification.
#[test]
fn a_response_ends_after_its_length_or_its_last_chunk() {
    assert_eq!(framed(false, &[LENGTH]), (Ok(()), LENGTH.to_vec(), true));
    assert_eq!(framed(false, &[CHUNKED]), (Ok(()), CHUNKED.to_vec(), true));
    let empty = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(framed(false, &[empty]), (Ok(()), empty.to_vec(), true));
}

// Requirement: RFC 9112 9.8 -- at an incomplete close a response is
// complete where it brought as much as its Content-Length said, or its
// terminal chunk; short of either it is not. Technique: boundary values,
// each response cut one byte before and at its boundary.
#[test]
fn a_response_is_complete_at_a_close_from_its_length_or_its_terminal_chunk_on() {
    let complete = |head_request: bool, bytes: &[u8]| {
        let mut framing = Framing::new(head_request);
        framing.take(bytes, &mut Vec::new()).expect("framed");
        framing.complete_by_its_framing()
    };
    assert!(complete(false, LENGTH), "at its Content-Length");
    assert!(
        !complete(false, &LENGTH[..LENGTH.len() - 1]),
        "one byte short"
    );
    let terminal = CHUNKED.len() - b"Expires: never\r\n\r\n".len();
    assert!(
        complete(false, &CHUNKED[..terminal]),
        "at its terminal chunk"
    );
    assert!(complete(false, CHUNKED), "with its trailer");
    assert!(
        !complete(false, &CHUNKED[..terminal - 1]),
        "one byte short of its terminal chunk's line"
    );
    assert!(complete(true, &LENGTH[..LENGTH.len() - 5]), "a HEAD's head");
    assert!(!complete(false, b"HTTP/1.1 200 OK\r\n"), "a head cut");
}

// Requirement: RFC 9112 6.3 rules 1 and 2 -- no body after HEAD, 1xx, 204
// and 304, whatever the head says; a 1xx is followed by the final head.
// Technique: partition of the bodiless cases.
#[test]
fn a_response_that_has_no_body_ends_at_its_head() {
    assert_eq!(
        framed(true, &[LENGTH]),
        (Ok(()), LENGTH[..LENGTH.len() - 5].to_vec(), true)
    );
    for status in [b"204 No Content".as_slice(), b"304 Not Modified"] {
        let head = [
            b"HTTP/1.1 ".as_slice(),
            status,
            b"\r\nContent-Length: 9\r\n\r\n",
        ]
        .concat();
        assert_eq!(framed(false, &[&head]), (Ok(()), head.clone(), true));
    }
    let interim = [b"HTTP/1.1 100 Continue\r\n\r\n".as_slice(), LENGTH].concat();
    assert_eq!(framed(false, &[&interim]), (Ok(()), interim.clone(), true));
}

// Requirement: scan.md section 9 -- the LiDE 400's stray bytes after a
// response are no part of any. Technique: specification of the passing
// over; boundary at MOST_STRAY.
#[test]
fn what_comes_before_a_status_line_or_after_an_end_is_passed_over() {
    let stray = b"\x00\x00garbage\r\n";
    let (taken, out, ended) = framed(false, &[stray, LENGTH, b"more stray bytes"]);
    assert_eq!((taken, out, ended), (Ok(()), LENGTH.to_vec(), true));
    // A status line's beginning cut off between two transfers.
    let (taken, out, ended) = framed(
        false,
        &[
            b"xx\nHT",
            b"TP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
        ],
    );
    assert_eq!((taken, out, ended), (Ok(()), LENGTH.to_vec(), true));
    // A status line after stray bytes that end in no line's end, its head
    // held until whole.
    let (taken, out, ended) = framed(false, &[b"\x01\x02HTTP/1.1 200 OK\r\n"]);
    assert_eq!((taken, out, ended), (Ok(()), Vec::new(), false));
    let (taken, out, ended) = framed(false, &[b"\x01\x02", LENGTH]);
    assert_eq!((taken, out, ended), (Ok(()), LENGTH.to_vec(), true));
    let at_bound = vec![b'x'; MOST_STRAY - 1];
    let (taken, _, ended) = framed(false, &[&at_bound, b"\n", LENGTH]);
    assert_eq!((taken, ended), (Ok(()), true));
    let past = vec![b'x'; MOST_STRAY + 6];
    assert_eq!(framed(false, &[&past]).0, Err(Unframed::Stray));
}

// Requirement: a response whose end cannot be known is refused, never
// read until a close that never comes. Technique: partition of the
// failures, each alone.
#[test]
fn a_response_whose_end_cannot_be_known_is_refused() {
    let unbounded = b"HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\n\r\n";
    assert_eq!(framed(false, &[unbounded]).0, Err(Unframed::Unbounded));
    let not_a_number = b"HTTP/1.1 200 OK\r\nContent-Length: five\r\n\r\n";
    assert_eq!(framed(false, &[not_a_number]).0, Err(Unframed::Unbounded));
    let not_text = b"HTTP/1.1 200 OK\r\nContent-Length: \xff\r\n\r\n";
    assert_eq!(framed(false, &[not_text]).0, Err(Unframed::Unbounded));
    // Chunked as an earlier coding, not the last: no chunks to follow; and
    // a length beside a transfer coding not chunked last says nothing
    // (RFC 9112 6.3 rule 4).
    let earlier = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n";
    assert_eq!(framed(false, &[earlier]).0, Err(Unframed::Unbounded));
    let beside = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nContent-Length: 5\r\n\r\nhello";
    assert_eq!(framed(false, &[beside]).0, Err(Unframed::Unbounded));
    let no_head = b"HTTP/1.1 999999 Odd\r\n\r\n";
    assert_eq!(framed(false, &[no_head]).0, Err(Unframed::Head));
    let long = [b"HTTP/1.1 200 OK\r\nX: ".as_slice(), &vec![b'a'; MOST_HEAD]].concat();
    assert_eq!(framed(false, &[&long]).0, Err(Unframed::Head));
    // A head past the bound that comes whole in one transfer, as one cut.
    let whole = [long.as_slice(), b"\r\nContent-Length: 0\r\n\r\n"].concat();
    assert_eq!(framed(false, &[&whole]).0, Err(Unframed::Head));
    let (first, second) = whole.split_at(100);
    assert_eq!(framed(false, &[first, second]).0, Err(Unframed::Head));
    // At the bound, whole.
    let at_bound = |filler: usize| {
        [
            b"HTTP/1.1 200 OK\r\nX: ".as_slice(),
            &vec![b'a'; filler],
            b"\r\nContent-Length: 0\r\n\r\n",
        ]
        .concat()
    };
    let fixed = at_bound(0).len();
    assert_eq!(framed(false, &[&at_bound(MOST_HEAD - fixed)]).0, Ok(()));
    assert_eq!(
        framed(false, &[&at_bound(MOST_HEAD - fixed + 1)]).0,
        Err(Unframed::Head)
    );
    let chunks = |body: &[u8]| {
        let response = [
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(),
            body,
        ]
        .concat();
        framed(false, &[&response]).0
    };
    assert_eq!(chunks(b"zz\r\n"), Err(Unframed::Chunks));
    // One hexadecimal digit or more and nothing before them: no sign, no
    // space, no empty size.
    assert_eq!(chunks(b"+5\r\nhello\r\n0\r\n\r\n"), Err(Unframed::Chunks));
    assert_eq!(chunks(b" 5\r\nhello\r\n0\r\n\r\n"), Err(Unframed::Chunks));
    assert_eq!(chunks(b";x\r\n"), Err(Unframed::Chunks));
    assert_eq!(chunks(b"5 \t;x\r\nhello\r\n0\r\n\r\n"), Ok(()));
    assert_eq!(chunks(b"10000000000000000\r\n"), Err(Unframed::Chunks));
    assert_eq!(chunks(b"\xff\r\n"), Err(Unframed::Chunks));
    assert_eq!(chunks(b"5\nhello"), Err(Unframed::Chunks));
    assert_eq!(
        chunks(&[vec![b'0'; 21], b"5\r\n".to_vec()].concat()),
        Err(Unframed::Chunks)
    );
    assert_eq!(chunks(b"5\r\nhelloXY\r\n"), Err(Unframed::Chunks));
    assert_eq!(
        chunks(&[b"0\r\nX: ".as_slice(), &vec![b'a'; 9000]].concat()),
        Err(Unframed::Chunks)
    );
    assert_eq!(
        Unframed::Unbounded.to_string(),
        "the response does not say where it ends, which a link that never closes needs"
    );
}

// Requirement: the transport asks no more than is certain to come of a
// response (usbfs's `proc_bulk` throws away what a transfer received when
// its time runs out, and a device that ends a response in a full packet
// sends no short one). Technique: state transition, every state of the
// framing. Oracle: specification, the fewest bytes RFC 9112 lets follow
// in each.
#[test]
fn what_is_certain_to_come_is_the_fewest_bytes_the_response_may_still_have() {
    let mut framing = Framing::new(false);
    let mut out = Vec::new();
    assert_eq!(framing.certain(), 1, "before a status line");
    framing
        .take(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhe", &mut out)
        .expect("taken");
    assert_eq!(framing.certain(), 3, "the rest of its length");
    framing.take(b"llo", &mut out).expect("taken");
    assert_eq!(framing.certain(), 0, "after its end");
    assert!(framing.ended());
    let mut chunked = Framing::new(false);
    chunked
        .take(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhe",
            &mut out,
        )
        .expect("taken");
    assert_eq!(
        chunked.certain(),
        3 + 7,
        "the chunk's rest, its line's end and the last chunk"
    );
    chunked.take(b"llo\r", &mut out).expect("taken");
    assert_eq!(chunked.certain(), 1, "in a line");
    chunked.take(b"\n0\r\n\r\n", &mut out).expect("taken");
    assert_eq!(chunked.certain(), 0);
    let mut endless = Framing::new(false);
    endless
        .take(
            format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
                u64::MAX
            )
            .as_bytes(),
            &mut out,
        )
        .expect("taken");
    assert_eq!(endless.certain(), u64::MAX, "held at the largest");
}

/// A response written whole: a status, a body of `body` said by its
/// length or in chunks of `sizes`, and a trailer where it is chunked.
fn written(status: u16, body: &[u8], chunked: Option<Vec<usize>>, trailer: bool) -> Vec<u8> {
    let Some(sizes) = chunked else {
        return [
            format!(
                "HTTP/1.1 {status} Said\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .as_bytes(),
            body,
        ]
        .concat();
    };
    let mut out =
        format!("HTTP/1.1 {status} Said\r\nTransfer-Encoding: chunked\r\n\r\n").into_bytes();
    let mut rest = body;
    for size in sizes.into_iter().cycle() {
        if rest.is_empty() {
            break;
        }
        let size = size.min(rest.len());
        out.extend(format!("{size:x}\r\n").as_bytes());
        out.extend(&rest[..size]);
        out.extend(b"\r\n");
        rest = &rest[size..];
    }
    out.extend(b"0\r\n");
    if trailer {
        out.extend(b"X-Checksum: none\r\n");
    }
    out.extend(b"\r\n");
    out
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    // Requirement: the framing hands on exactly the response, wherever the
    // transfers cut it, whatever came before and after. Technique:
    // property, metamorphic over the cuts; oracle: the response as written.
    #[test]
    fn a_response_is_handed_on_whole_however_its_transfers_cut_it(
        status in prop::sample::select(vec![200_u16, 201, 404, 409, 503]),
        body in prop::collection::vec(any::<u8>(), 0..3000),
        chunked in prop::option::of(prop::collection::vec(1_usize..700, 1..5)),
        trailer in any::<bool>(),
        stray in prop::collection::vec(any::<u8>().prop_filter("no H", |byte| *byte != b'H'), 0..40),
        after in prop::collection::vec(any::<u8>(), 0..40),
        cuts in prop::collection::vec(1_usize..400, 1..20),
    ) {
        let response = written(status, &body, chunked, trailer);
        let wire = [stray.as_slice(), &response, &after].concat();
        let mut pieces = Vec::new();
        let mut rest = wire.as_slice();
        for cut in cuts.iter().cycle() {
            if rest.is_empty() {
                break;
            }
            let cut = (*cut).min(rest.len());
            pieces.push(&rest[..cut]);
            rest = &rest[cut..];
        }
        let (taken, out, ended) = framed(false, &pieces);
        prop_assert_eq!(taken, Ok(()));
        prop_assert!(ended);
        prop_assert_eq!(out, response);
    }

    // Requirement: SC-6, the framing is total. Technique: property over
    // arbitrary input; the afl target is fuzz/targets/frame_link_response.rs.
    #[test]
    fn any_bytes_are_framed_or_refused(
        head_request in any::<bool>(),
        bytes in prop::collection::vec(any::<u8>(), 0..1024),
    ) {
        let prefixed = [b"HTTP/1.1 200 OK\r\n".as_slice(), &bytes].concat();
        let _ = framed(head_request, &[&bytes]);
        let _ = framed(head_request, &[&prefixed]);
    }
}
