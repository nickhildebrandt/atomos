// SPDX-License-Identifier: Apache-2.0

//! Text read as hexadecimal by `atomos-hexadecimal`, the one codec PID 1,
//! the build and the desktop read digests, identities, escaped paths and
//! D-Bus's data with -- text another wrote: a kernel command line, a record
//! on disk, a peer on the bus. Whatever the bytes, a reading ends in bytes
//! or a refusal, never a panic, and both readings agree with what is
//! written: the strict one reads back exactly what `encode` writes and
//! nothing else, and the one of either case reads what both `encode` and
//! `encode_upper` write.

use atomos_hexadecimal::{Malformed, decode, decode_either_case, encode, encode_upper};

/// One run: the input read both ways, as a whole and as an array of four
/// bytes, and what was read written back.
fn exercise(data: &[u8]) {
    let strict = decode::<Vec<u8>>(data);
    let either = decode_either_case::<Vec<u8>>(data);
    match &strict {
        Ok(bytes) => {
            assert_eq!(encode(bytes).as_bytes(), data);
            assert_eq!(either.as_ref(), Ok(bytes));
        }
        Err(Malformed::Odd { digits }) => assert_eq!(*digits, data.len()),
        Err(Malformed::UpperCase { at }) => assert!(matches!(data[*at], b'A'..=b'F')),
        Err(Malformed::NotDigit { at }) => assert!(!data[*at].is_ascii_hexdigit()),
        Err(other) => panic!("a reading into a vector refused by {other}"),
    }
    match &either {
        Ok(bytes) => {
            let lower = encode(bytes);
            assert!(lower.eq_ignore_ascii_case(&String::from_utf8_lossy(data)));
            assert_eq!(decode::<Vec<u8>>(&lower).as_ref(), Ok(bytes));
            assert_eq!(
                decode_either_case::<Vec<u8>>(encode_upper(bytes)).as_ref(),
                Ok(bytes)
            );
        }
        Err(Malformed::NotDigit { at }) => assert!(!data[*at].is_ascii_hexdigit()),
        Err(error) => assert_eq!(strict.as_ref().err(), Some(error)),
    }
    let array = decode::<[u8; 4]>(data);
    match &strict {
        Ok(bytes) if bytes.len() == 4 => assert_eq!(array.map(Vec::from).as_ref(), Ok(bytes)),
        Ok(bytes) => assert_eq!(
            array,
            Err(Malformed::Length {
                found: bytes.len(),
                expected: 4
            })
        ),
        Err(_) => assert!(array.is_err()),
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
        eprintln!("decode_hexadecimal: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
