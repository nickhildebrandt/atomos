// SPDX-License-Identifier: Apache-2.0

//! SSH's wire encoding as its one reader reads it (§7: every parser
//! boundary; decision 0074, the key formats' one owner,
//! `atomos_cryptography::ssh::wire`): the bytes as a public key's blob
//! (RFC 4253, section 6.6; RFC 8709) -- an Ed25519 key read only as it is
//! written -- and then as a run of fields, each of the type its first byte
//! names: a `uint32`, a `uint64`, a `string`, an `mpint` or bytes as they
//! are (RFC 4251, section 5). Every field read is written again, and what is
//! written must be the very bytes it was read from; a field that does not
//! read leaves the reader where it was. Every structure of SSH's atomos
//! reads -- an administrator's key and signature, a host certificate, an
//! OpenSSH key file, an `authorized_keys` line -- is read by this reader.

use atomos_cryptography::ssh::wire::{
    Bounded, ED25519, KeyBlob, RSA, Reader, Writer, ed25519_blob,
};

/// One run: the bytes as a key's blob, then as fields.
fn exercise(data: &[u8]) {
    match KeyBlob::read(data) {
        Ok(KeyBlob::Ed25519(point)) => {
            assert_eq!(
                ed25519_blob(&point),
                data,
                "an Ed25519 key reads only as written"
            );
        }
        Ok(KeyBlob::Rsa { exponent, modulus }) => {
            for number in [exponent, modulus] {
                assert!(
                    number.first() != Some(&0),
                    "a magnitude without a zero in front"
                );
            }
        }
        Ok(KeyBlob::Other { kind }) => {
            assert!(kind != ED25519 && kind != RSA, "a kind read here is read");
        }
        Err(refusal) => {
            let _ = refusal.to_string();
        }
    }

    let mut reader = Reader::new(data);
    let mut written = Vec::new();
    while let Ok(&[kind]) = reader.bytes(1) {
        let before = reader.remaining();
        let mut writer = Writer::new(&mut written);
        writer.byte(kind);
        let read = match kind % 5 {
            0 => reader.uint32().map(|number| {
                writer.uint32(number);
            }),
            1 => reader.uint64().map(|number| {
                writer.uint64(number);
            }),
            2 => reader.string().map(|bytes| {
                writer.string(
                    Bounded::new("string", bytes).expect("a string read is one a uint32 counts"),
                );
            }),
            3 => reader.mpint().map(|magnitude| {
                let mut number = Vec::new();
                if magnitude.first().is_some_and(|first| first & 0x80 != 0) {
                    number.push(0);
                }
                number.extend_from_slice(magnitude);
                writer.string(
                    Bounded::new("mpint", &number).expect("an mpint read is one a uint32 counts"),
                );
            }),
            _ => reader.bytes(usize::from(kind / 5)).map(|bytes| {
                writer.bytes(bytes);
            }),
        };
        if read.is_err() {
            assert_eq!(
                reader.remaining(),
                before,
                "a field that does not read takes nothing"
            );
            break;
        }
    }
    let read = data.len() - reader.remaining();
    assert_eq!(
        written,
        data[..read],
        "every field written again is the bytes it was read from"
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
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_ssh_wire: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
