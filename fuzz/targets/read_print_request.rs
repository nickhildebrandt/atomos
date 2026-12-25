// SPDX-License-Identifier: Apache-2.0

//! What a caller sends the print service on its socket (§7: every parser
//! boundary; decision 0249): an HTTP/1.1 request's head and its body,
//! framed by a length or in chunks, each within its bound, and the IPP
//! request it carries, its attributes read alone from the stream as the
//! service reads them. The reading ends in a request or a refusal; a head
//! read names a path, a body is never read past its bound, and an IPP
//! request read, written again, reads back as itself.
//!
//! Checksums: none.

use std::io::Read as _;

use atomos_ipp::message;
use atomos_printd::http::{self, Body};

/// The bound a body is read to here: small, so that a run reaches it.
const LONGEST: u64 = 4096;

/// One run: the bytes as what a caller sent.
fn exercise(data: &[u8]) {
    let mut reader = data;
    let Ok(Some(head)) = http::read_head(&mut reader) else {
        return;
    };
    assert!(head.target.starts_with('/'), "a head read names a path");
    let mut body = Body::new(&mut reader, head.framing, LONGEST);
    let mut read = Vec::new();
    let whole = body.read_to_end(&mut read).is_ok();
    assert!(
        u64::try_from(read.len()).is_ok_and(|length| length <= LONGEST),
        "a body is never read past its bound"
    );
    if !whole {
        return;
    }
    // The attributes as the service reads them, from the stream: the
    // bytes the whole read takes for them, the document left after them.
    if let Ok(attributes) = message::attributes(&mut read.as_slice()) {
        assert!(
            read.starts_with(&attributes),
            "the attributes read from a stream are the body's first bytes"
        );
        if let Ok(request) = message::read(&read) {
            assert_eq!(
                attributes.len() + request.document.len(),
                read.len(),
                "the stream's attributes end where the whole read's do"
            );
        }
    }
    let Ok(request) = message::read(&read) else {
        return;
    };
    assert_eq!(
        request.bytes().and_then(|written| message::read(&written)),
        Ok(request),
        "a request read, written again, reads back as itself"
    );
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_print_request: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
