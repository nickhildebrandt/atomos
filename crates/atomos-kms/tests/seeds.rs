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
use atomos_testkit::golden::Judged;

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

/// What the seed `kept` writes after its method's byte and its request's
/// first field, the sealing: the request's other fields, as written; none
/// where it has no first field of the sealing's.
fn beside_the_sealing(kept: &[u8]) -> Option<&[u8]> {
    let (_, request) = kept.split_first()?;
    let (&tag, rest) = request.split_first()?;
    let (&length, rest) = rest.split_first()?;
    (run(1, &[]).first() == Some(&tag))
        .then(|| rest.get(usize::from(length)..))
        .flatten()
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

/// Whether the seed `kept` opens under `plugin`'s key to the seed of
/// [`sealed`]: a `Decrypt` the target answers with that seed sealed, as
/// protobuf writes the answer's one field.
fn opens(plugin: &Plugin, kept: &[u8]) -> Result<(), String> {
    let (method, request) = kept.split_first().ok_or("no method's byte")?;
    if Method::ALL.get(usize::from(*method)) != Some(&Method::Decrypt) {
        return Err(format!("the method's byte {method} is no Decrypt"));
    }
    let answer = plugin
        .answer(Method::Decrypt, request)
        .map_err(|refused| format!("it does not open: {}", atomos_error::said(&refused)))?;
    if answer.expose_secret() == [&[0x0a, 0x20][..], &[SEALED; SEED]].concat() {
        Ok(())
    } else {
        Err("it opens to another seed".to_owned())
    }
}

/// The byte the sealed seed is made of.
const SEALED: u8 = 0x5e;

/// A `Decrypt` seed of `plaintext` sealed anew under `plugin`'s key -- its
/// nonce drawn anew --, its annotation `annotation` and the key's
/// identifier after it.
fn sealed(plugin: &Plugin, plaintext: &[u8], annotation: &[u8]) -> Vec<u8> {
    let sealing = plugin
        .encrypt(&EncryptRequest {
            plaintext: atomos_secret::bytes(plaintext),
            uid: String::new(),
        })
        .expect("sealed");
    let request = [
        run(1, &sealing.ciphertext),
        run(2, annotation),
        run(3, sealing.key_id.as_bytes()),
    ]
    .concat();
    seed(Method::Decrypt, &request)
}

/// How `kept`, the corpus's sealed seed, holds to `made`, this run's:
/// alike where it opens under `plugin`'s key to the same seed and its
/// other fields are `made`'s -- the sealing alone is made anew, under
/// another nonce; otherwise it differs, and blessing writes `made`.
fn sealed_alike(plugin: &Plugin, kept: &[u8], made: &[u8]) -> Judged {
    match opens(plugin, kept) {
        Ok(())
            if beside_the_sealing(kept).is_some()
                && beside_the_sealing(kept) == beside_the_sealing(made) =>
        {
            Judged::Alike(
                "sealed under another nonce, and opens under the target's key to the same seed, \
                 its other fields the same"
                    .to_owned(),
            )
        }
        Ok(()) => Judged::Differs(
            "it opens to the same seed, and its other fields are not this run's".to_owned(),
        ),
        Err(why) => Judged::Differs(why),
    }
}

/// Verifies: REQ-KMS-8. Technique: scenario. Oracle: relation.
/// A round trip, the kept sealing opening under the target's key.
#[test]
fn the_sealed_seed_opens_under_the_target_s_key() {
    let plugin = target();
    let made = sealed(&plugin, &[SEALED; SEED], b"4c1e");
    assert_eq!(opens(&plugin, &made), Ok(()), "a seed sealed here");
    atomos_testkit::golden::held_by(corpus().join("decrypt-sealed.bin"), &made, |kept| {
        Some(sealed_alike(&plugin, kept, &made))
    });
}

/// The breakers of [`sealed_alike`] (REQ-CI-796): a seed sealed anew is
/// alike; one of another annotation, of another method, or that opens to
/// another seed differs, so that blessing writes this run's and a
/// comparison is red.
///
/// Verifies: REQ-CI-796. Technique: partition. Oracle: specification.
#[test]
fn the_sealed_seed_is_alike_where_its_sealing_alone_is_drawn_anew() {
    let plugin = target();
    let made = sealed(&plugin, &[SEALED; SEED], b"4c1e");
    let anew = sealed(&plugin, &[SEALED; SEED], b"4c1e");
    assert_ne!(anew, made, "a nonce drawn anew");
    assert!(matches!(
        sealed_alike(&plugin, &anew, &made),
        Judged::Alike(_)
    ));
    let annotated = sealed(&plugin, &[SEALED; SEED], b"4c1f");
    assert_eq!(
        sealed_alike(&plugin, &annotated, &made),
        Judged::Differs(
            "it opens to the same seed, and its other fields are not this run's".to_owned()
        )
    );
    let mut status = made.clone();
    if let Some(method) = status.first_mut() {
        *method = 0;
    }
    assert!(
        matches!(
            sealed_alike(&plugin, &status, &made),
            Judged::Differs(why) if why.ends_with("is no Decrypt")
        ),
        "{status:?}"
    );
    let other = sealed(&plugin, &[0x33; SEED], b"4c1e");
    assert_eq!(
        sealed_alike(&plugin, &other, &made),
        Judged::Differs("it opens to another seed".to_owned())
    );
}
