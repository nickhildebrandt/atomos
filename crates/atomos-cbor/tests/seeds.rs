// SPDX-License-Identifier: Apache-2.0

//! The seeds of the fuzz target `read_cbor`, each written by the crate's
//! own writer or by the specifications, its first byte what it admits, and
//! held to what is written now; `ATOMOS_BLESS=1 cargo test -p atomos-cbor
//! --test seeds` writes them again. Each is read as what it is, so that a
//! run starts deep in the reader: RFC 8949's examples in an array, a map
//! with keys of every kind in the deterministic form, CTAP 2.1's sample
//! request in its canonical form, a WebAuthn attestation object, a value
//! in a serialisation of longer arguments, wider floats and unordered
//! keys, and an indefinite array.

mod common;

use std::path::Path;

use atomos_cbor::{Admission, Form, Value, read, write};

use common::{array, bytes, float, integer, map, tag, text};

/// The first byte of a seed: bit 0 admits tags, bit 1 floats, bits 2 and
/// 3 require no form, the deterministic or CTAP2's canonical.
const TAGS_AND_FLOATS: u8 = 0b0011;

/// Tags and floats admitted, the deterministic form required.
const DETERMINISTIC: u8 = 0b0111;

/// Nothing admitted but CTAP2's canonical form.
const CTAP2: u8 = 0b1000;

/// `seeds` are the files of `target`'s corpus, or with `ATOMOS_BLESS=1`
/// become them.
fn kept(target: &str, seeds: &[(&str, Vec<u8>)]) {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join(target);
    let blessing = std::env::var_os("ATOMOS_BLESS").is_some_and(|value| value == "1");
    for (file, seed) in seeds {
        let path = directory.join(file);
        if blessing {
            std::fs::create_dir_all(&directory).expect("the corpus made");
            std::fs::write(&path, seed).expect("the seed written");
        }
        let kept = std::fs::read(&path).expect("the seed, which ATOMOS_BLESS=1 writes");
        assert!(
            &kept == seed,
            "{} is other than the writer writes; ATOMOS_BLESS=1 writes it again",
            path.display()
        );
    }
}

/// `choice` and then `input`: a seed.
fn seed(choice: u8, input: &[u8]) -> Vec<u8> {
    let mut seed = vec![choice];
    seed.extend_from_slice(input);
    seed
}

/// RFC 8949's examples of every kind, in an array.
fn example_array() -> Value {
    array(vec![
        integer(0),
        integer(24),
        integer(1000),
        integer(18_446_744_073_709_551_615),
        integer(-18_446_744_073_709_551_616),
        float(1.5),
        float(100_000.0),
        float(1.1),
        float(f64::NAN),
        Value::Bool(true),
        Value::Null,
        Value::Undefined,
        tag(0, text("2013-03-21T20:04:00Z")),
        tag(2, Value::from(bytes("010000000000000000"))),
        Value::from(bytes("01020304")),
        text("\u{6c34}"),
        map(vec![
            (text("a"), integer(1)),
            (text("b"), array(vec![integer(2)])),
        ]),
    ])
}

/// A map whose keys are of every kind.
fn keys() -> Value {
    map(vec![
        (integer(10), integer(0)),
        (integer(-1), integer(1)),
        (text("z"), integer(2)),
        (Value::from(bytes("00")), integer(3)),
        (array(vec![integer(100)]), integer(4)),
        (Value::Bool(false), integer(5)),
        (float(-0.0), integer(6)),
        (tag(32, text("x")), integer(7)),
    ])
}

/// A request as CTAP2 writes one: bytes, a map, an array and an option.
fn request() -> Value {
    map(vec![
        (integer(1), Value::from(vec![0x68; 32])),
        (integer(2), map(vec![(text("id"), text("example.com"))])),
        (
            integer(4),
            array(vec![map(vec![
                (text("type"), text("public-key")),
                (text("alg"), integer(-7)),
            ])]),
        ),
        (integer(7), map(vec![(text("rk"), Value::Bool(true))])),
    ])
}

/// The seeds of `read_cbor` are written as they are read: each reads under
/// what its first byte admits, but the indefinite array, which is refused.
///
/// Verifies: REQ-CBOR-1, REQ-CBOR-3, REQ-CBOR-8. Technique: partition. Oracle: approved.
#[test]
fn the_reader_s_seeds_are_written_as_they_are_read() {
    let (examples, keys, request) = (example_array(), keys(), request());
    let attestation = include_str!("fixtures/webauthn/attestation-objects.txt")
        .lines()
        .find_map(|line| line.strip_prefix("16.7\t"))
        .map(bytes)
        .expect("section 16.7's packed attestation object");
    let seeds = [
        (
            "rfc8949-examples.bin",
            seed(
                TAGS_AND_FLOATS,
                &write(&examples, Form::Deterministic).expect("written"),
            ),
        ),
        (
            "deterministic-keys.bin",
            seed(
                DETERMINISTIC,
                &write(&keys, Form::Deterministic).expect("written"),
            ),
        ),
        (
            "ctap2-request.bin",
            seed(
                CTAP2,
                &write(&request, Form::Ctap2Canonical).expect("written"),
            ),
        ),
        ("webauthn-packed.bin", seed(0, &attestation)),
        (
            "variant-serialisation.bin",
            seed(
                TAGS_AND_FLOATS,
                &bytes("a2 6162 1b0000000000000001 6161 fb3ff8000000000000"),
            ),
        ),
        ("indefinite-array.bin", seed(0, &bytes("9f0102ff"))),
    ];
    for (file, seed) in &seeds {
        let choice = seed[0];
        let admission = Admission {
            depth: 16,
            length: 1 << 16,
            tags: if choice & 1 == 0 { &[] } else { common::TAGS },
            floats: choice & 2 != 0,
            form: match choice >> 2 & 3 {
                1 => Some(Form::Deterministic),
                2 => Some(Form::Ctap2Canonical),
                _ => None,
            },
        };
        let read = read(&seed[1..], &admission);
        if *file == "indefinite-array.bin" {
            assert!(read.is_err(), "{file}");
        } else {
            assert!(read.is_ok(), "{file}: {read:?}");
        }
    }
    kept("read_cbor", &seeds);
}
