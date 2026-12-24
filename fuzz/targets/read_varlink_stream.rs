// SPDX-License-Identifier: Apache-2.0

//! A Varlink stream as `atomos-varlink`'s framer cuts it (§7: every parser
//! boundary; decision 0136): the bytes any peer of a Varlink socket sends,
//! pushed in pieces as reads deliver them and popped as messages at their
//! NULs -- by a service's connection and by the Settings' client alike.
//!
//! The first three bytes choose the framer's limit, how long a piece is,
//! and after how many pushes the messages are popped; the rest is the
//! stream. It ends read or refused by a bound, never in a panic; what is
//! popped, each message framed again with its NUL, is what the stream began
//! with, each message no longer than the limit, holding no NUL and popped
//! at its place; a refusal is the limit's or the bound on what is held
//! ahead; a stream read to its end leaves exactly the bytes after its last
//! NUL held.

use atomos_varlink::framer::{AHEAD, Error, Framer};

/// Every message `framer` holds, popped, checked and framed again onto
/// `again`.
fn popped(framer: &mut Framer, again: &mut Vec<u8>, limit: usize) -> Result<(), Error> {
    while let Some(framed) = framer.pop()? {
        assert_eq!(framed.place, again.len() as u64, "a message at its place");
        assert!(framed.message.len() <= limit, "a message within the limit");
        assert!(!framed.message.contains(&0), "a message holds no NUL");
        // What a reader does next with it: read or refused, never a panic.
        let _ = atomos_varlink::message::read(&framed.message);
        again.extend_from_slice(&framed.message);
        again.push(0);
    }
    Ok(())
}

/// One run.
fn exercise(data: &[u8]) {
    let [limit, piece, patience, stream @ ..] = data else {
        return;
    };
    let limit = usize::from(*limit);
    let piece = usize::from(*piece % 16) + 1;
    let patience = usize::from(*patience % 4) + 1;
    let mut framer = Framer::new(limit);
    let mut again = Vec::new();
    let mut pushed = 0;
    let mut pushes = 0;
    let refused = loop {
        if pushed == stream.len() {
            break popped(&mut framer, &mut again, limit).err();
        }
        let end = (pushed + piece).min(stream.len());
        if let Err(error) = framer.push(&stream[pushed..end]) {
            break Some(error);
        }
        pushed = end;
        pushes += 1;
        if pushes % patience == 0
            && let Err(error) = popped(&mut framer, &mut again, limit)
        {
            break Some(error);
        }
    };
    assert_eq!(
        &stream[..again.len()],
        &again[..],
        "what was popped, framed again"
    );
    match refused {
        None => assert_eq!(
            framer.into_held(),
            &stream[again.len()..],
            "the bytes after the last NUL held"
        ),
        Some(Error::TooLong(said)) => assert_eq!(said, limit),
        Some(Error::Ahead(said)) => assert_eq!(said, AHEAD * (limit + 1)),
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_varlink_stream: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
