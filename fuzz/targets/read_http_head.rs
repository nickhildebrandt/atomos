// SPDX-License-Identifier: Apache-2.0

//! The one reader of HTTP/1.1's heads (§7: every parser boundary; decision
//! 0336): the bytes read as a request's head and as a response's, as the
//! HTTPS client reads a proxy's answer, the test daemon a server's under
//! test, and the harness's servers a client's request -- every one of them
//! may send anything. Each reading ends in a head, a refusal, or a wait for
//! more; a head read takes no more bytes than were given and ends with the
//! empty line, writes itself again as a head that reads back the same, and
//! no beginning of it is refused.

use atomos_http::{Error, Head, Limits, Request, Response, Whole};

/// The laws of one reading of `data` as a head of `H`'s kind.
fn lawful<H: Head + PartialEq + std::fmt::Debug>(
    data: &[u8],
    read: Result<Option<Whole<H>>, Error>,
) {
    let Ok(Some(whole)) = read else {
        return;
    };
    assert!(whole.length <= data.len(), "{whole:?}");
    assert!(data[..whole.length].ends_with(b"\r\n\r\n"), "{whole:?}");
    let written = whole.head.written();
    // Read again within limits that hold what was written: a field is
    // written with a space after its colon, so a head read at the edge of
    // a limit may be written a little past it.
    let holding = Limits {
        line: written.len(),
        head: written.len(),
        ..Limits::STANDARD
    };
    let again = H::read(&written, &holding);
    assert!(
        matches!(&again, Ok(Some(again)) if again.head == whole.head && again.length == written.len()),
        "{whole:?} written as {written:?} reads as {again:?}"
    );
    // A beginning of the head is waited for: its last byte held back, and
    // half of it.
    for end in [whole.length - 1, whole.length / 2] {
        let beginning = H::read(&data[..end], &Limits::STANDARD);
        assert!(
            matches!(beginning, Ok(None)),
            "{end} bytes of {whole:?} read as {beginning:?}"
        );
    }
}

/// One run: the bytes as a request's head and as a response's.
fn exercise(data: &[u8]) {
    lawful(data, Request::read(data, &Limits::STANDARD));
    lawful(data, Response::read(data, &Limits::STANDARD));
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
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_http_head: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
