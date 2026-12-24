// SPDX-License-Identifier: Apache-2.0

//! An `aws-chunked` body as atomos-s3's decoder takes it (§7: every parser
//! boundary; roadmap M23.1): any bytes, in pieces as long as the input's
//! second byte says, in the form its first byte names -- signed along the
//! chain of AWS's streaming example, signed with a trailer, or unsigned
//! with one -- a trailer form declaring the CRC-32 its seeds carry, or,
//! every other choice, no trailer. Decoded or refused, never a panic; never more bytes delivered
//! than the declared length, its next two bytes; never more held for a
//! signed chunk than the limit (#895); a refusal final; a trailer of the
//! declared header alone.

use atomos_s3::chunked::{Decoder, Limits};
use atomos_s3::signature::{AmzDate, Scope, Seed, Signature, SigningKey, Streaming};
use atomos_secret::SecretString;

/// The most a signed chunk may hold here: small enough for an input to
/// declare more.
const MOST: usize = 4096;

/// The chain of AWS's streaming example.
fn chain() -> Seed {
    let scope = Scope::new("20130524", "us-east-1", "s3").expect("a scope");
    Seed {
        key: SigningKey::derive(
            &SecretString::new("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into()),
            &scope,
        )
        .expect("a key"),
        date: AmzDate::read(b"20130524T000000Z").expect("a date"),
        scope,
        signature: Signature::read(
            b"4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9",
        )
        .expect("a seed"),
    }
}

/// One run: the header bytes, then the body.
fn exercise(data: &[u8]) {
    let [form, piece, high, low, body @ ..] = data else {
        return;
    };
    let choice = usize::from(*form);
    let form = Streaming::ALL[choice % Streaming::ALL.len()];
    let chain = form.signed().then(chain);
    // A trailer form declares the CRC-32 its seeds carry, or, every other
    // choice, nothing: a body that ends at its completion chunk.
    let declared = if form.trailed() && (choice / Streaming::ALL.len()) % 2 == 0 {
        vec!["x-amz-checksum-crc32".to_owned()]
    } else {
        Vec::new()
    };
    let length = u64::from(u16::from_be_bytes([*high, *low]));
    let limits = Limits::DEFAULT.with_signed_chunk(MOST).expect("a limit");
    let mut decoder =
        Decoder::new(form, chain, length, declared, limits).expect("a decoder of its form");
    let mut delivered = 0_u64;
    let mut refused = false;
    for part in body.chunks(usize::from(*piece).max(1)) {
        let pushed = decoder.push(part, &mut |bytes| {
            delivered += u64::try_from(bytes.len()).expect("a length");
        });
        assert!(delivered <= length, "no more is delivered than declared");
        assert!(decoder.held() <= MOST, "no more is held than the limit");
        if refused {
            assert!(pushed.is_err(), "a refusal is final");
        }
        refused |= pushed.is_err();
    }
    if let Ok(trailer) = decoder.finish() {
        assert!(!refused, "a refused body does not end");
        assert_eq!(delivered, length, "a body that ends is its declared length");
        assert!(
            form.trailed() || trailer.is_empty(),
            "a trailer only where the form has one"
        );
    }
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
        eprintln!("decode_s3_chunked: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
