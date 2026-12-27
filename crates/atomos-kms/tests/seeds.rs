// SPDX-License-Identifier: Apache-2.0

//! The seeds of the fuzz target `read_kms_request`, each a method's byte
//! and a request an API server sends, so that a run starts deep in the
//! plugin: a `Status`, an `Encrypt` of a seed, a `Decrypt` of a seed the
//! target's own plugin sealed, and a `Decrypt` with annotations.
//! `ATOMOS_BLESS=1 cargo test -p atomos-kms --test seeds` writes them
//! again. The sealed seed is sealed under a fresh nonce each time, so it is
//! held by what it is -- it opens under the target's key -- and every
//! other seed by its bytes.

mod common;

use std::path::{Path, PathBuf};

use atomos_kms::message::{EncryptRequest, Method, SEED};
use atomos_kms::plugin::Plugin;
use atomos_secret::KEY;

/// The fuzz target's cluster and the byte of its key
/// (`fuzz/targets/read_kms_request.rs`).
const CLUSTER: &str = "fuzz";
const KEY_BYTE: u8 = 0x6b;

/// The target's plugin.
fn target() -> Plugin {
    common::plugin(CLUSTER, 1, [KEY_BYTE; KEY])
}

/// The target's corpus.
fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/read_kms_request")
}

/// `method`'s byte, then `request`.
fn seed(method: Method, request: &[u8]) -> Vec<u8> {
    let byte = Method::ALL
        .iter()
        .position(|each| *each == method)
        .and_then(|at| u8::try_from(at).ok())
        .expect("one of three");
    [&[byte][..], request].concat()
}

/// A field `number` of `bytes`, as protobuf writes a run.
fn run(number: u8, bytes: &[u8]) -> Vec<u8> {
    let length = u8::try_from(bytes.len()).expect("a seed's field is short");
    [&[number << 3 | 2, length][..], bytes].concat()
}

/// Verifies: REQ-KMS-6. Technique: partition. Oracle: approved.
/// The seeds as written here, by protobuf's encoding.
#[test]
fn the_written_seeds_are_kept() {
    let seeds = [
        ("status.bin", seed(Method::Status, &[])),
        (
            "encrypt.bin",
            seed(
                Method::Encrypt,
                &[run(1, &[0x33; SEED]), run(2, b"9f1c")].concat(),
            ),
        ),
        (
            "decrypt-annotated.bin",
            seed(
                Method::Decrypt,
                &[
                    run(1, &[0; 60]),
                    run(3, target().key_id().as_str().as_bytes()),
                    run(4, &[run(1, b"a.example.com/k"), run(2, &[1])].concat()),
                ]
                .concat(),
            ),
        ),
    ];
    for (file, seed) in seeds {
        atomos_testkit::golden::held(corpus().join(file), seed);
    }
}

/// Verifies: REQ-KMS-8. Technique: scenario. Oracle: relation.
/// A round trip, the kept sealing opening under the target's key.
#[test]
fn the_sealed_seed_opens_under_the_target_s_key() {
    let plugin = target();
    let sealed = plugin
        .encrypt(&EncryptRequest {
            plaintext: atomos_secret::bytes(&[0x5e; SEED]),
            uid: String::new(),
        })
        .expect("sealed");
    let request = [
        run(1, &sealed.ciphertext),
        run(2, b"4c1e"),
        run(3, sealed.key_id.as_bytes()),
    ]
    .concat();
    // A seed opens where it is a `Decrypt` the target answers with the
    // seed sealed, as protobuf writes the answer's one field.
    let opens = |kept: &[u8]| -> Result<(), String> {
        let (method, request) = kept.split_first().ok_or("no method's byte")?;
        if Method::ALL.get(usize::from(*method)) != Some(&Method::Decrypt) {
            return Err(format!("the method's byte {method} is no Decrypt"));
        }
        let answer = plugin
            .answer(Method::Decrypt, request)
            .map_err(|refused| format!("it does not open: {}", atomos_error::said(&refused)))?;
        if answer.expose_secret().as_slice() == [&[0x0a, 0x20][..], &[0x5e; SEED]].concat() {
            Ok(())
        } else {
            Err("it opens to another seed".to_owned())
        }
    };
    let made = seed(Method::Decrypt, &request);
    assert_eq!(opens(&made), Ok(()), "a seed sealed here");
    atomos_testkit::golden::held_by(corpus().join("decrypt-sealed.bin"), &made, |kept| {
        Some(match opens(kept) {
            Ok(()) => atomos_testkit::golden::Judged::Alike(
                "sealed under another nonce, and opens under the target's key to the same seed"
                    .to_owned(),
            ),
            Err(why) => atomos_testkit::golden::Judged::Differs(why),
        })
    });
}
