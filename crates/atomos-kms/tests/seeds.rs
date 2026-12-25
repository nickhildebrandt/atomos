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

fn blessing() -> bool {
    std::env::var_os("ATOMOS_BLESS").is_some_and(|value| value == "1")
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
    let directory = corpus();
    for (file, seed) in seeds {
        let path = directory.join(file);
        if blessing() {
            std::fs::create_dir_all(&directory).expect("the corpus made");
            std::fs::write(&path, &seed).expect("the seed written");
        }
        let kept = std::fs::read(&path).expect("the seed, which ATOMOS_BLESS=1 writes");
        assert!(
            kept == seed,
            "{} is other than written here; ATOMOS_BLESS=1 writes it again",
            path.display()
        );
    }
}

/// Verifies: REQ-KMS-8. Technique: scenario. Oracle: relation.
/// A round trip, the kept sealing opening under the target's key.
#[test]
fn the_sealed_seed_opens_under_the_target_s_key() {
    let plugin = target();
    let path = corpus().join("decrypt-sealed.bin");
    if blessing() {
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
        std::fs::write(&path, seed(Method::Decrypt, &request)).expect("the seed written");
    }
    let kept = std::fs::read(&path).expect("the seed, which ATOMOS_BLESS=1 writes");
    let (method, request) = kept.split_first().expect("a method's byte");
    assert_eq!(Method::ALL[usize::from(*method)], Method::Decrypt);
    let answer = plugin.answer(Method::Decrypt, request).expect("it opens");
    assert_eq!(
        answer.expose_secret().as_slice(),
        [&[0x0a, 0x20][..], &[0x5e; SEED]].concat()
    );
}
