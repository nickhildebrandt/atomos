// SPDX-License-Identifier: Apache-2.0

//! A KMS v2 plugin's request as atomos-kms reads and answers it (§7: every
//! parser boundary; roadmap M5.36, decision 0384): the bytes an API server
//! sends over gRPC, to one of the three methods. The first byte names the
//! method -- 0 `Status`, 1 `Decrypt`, 2 `Encrypt`, its remainder by three
//! -- and the rest is the request. Whatever is answered holds what the
//! plugin promises: `Status` answers what the plugin's status writes; a
//! seed `Encrypt` seals is 32 bytes, and the ciphertext and key ID it
//! answers open to that seed; what `Decrypt` opens is a seed of 32 bytes.
//! Whatever is refused says why.
//!
//! Verifies: REQ-KMS-6, REQ-KMS-8, REQ-KMS-9. Technique: fuzz. Oracle: invariant.

use atomos_kms::key::{Cluster, Generation, Kek};
use atomos_kms::message::{DecryptRequest, EncryptRequest, Method, SEED};
use atomos_kms::plugin::Plugin;
use atomos_protobuf::Fields;
use atomos_secret::{KEY, SecretBox};

/// The cluster the fuzzed plugin serves: the one the corpus's sealed seed
/// was sealed for (`crates/atomos-kms/tests/seeds.rs`).
const CLUSTER: &str = "fuzz";

/// The byte its key is made of, as the corpus's.
const KEY_BYTE: u8 = 0x6b;

/// One run.
fn exercise(plugin: &Plugin, data: &[u8]) {
    let [choice, request @ ..] = data else {
        return;
    };
    let method = Method::ALL[usize::from(*choice) % Method::ALL.len()];
    let answer = match plugin.answer(method, request) {
        Ok(answer) => answer,
        Err(refused) => {
            assert!(!refused.to_string().is_empty(), "a refusal says why");
            return;
        }
    };
    let answer = answer.expose_secret();
    match method {
        Method::Status => assert_eq!(answer, &plugin.status().written()),
        Method::Encrypt => {
            let asked = EncryptRequest::read(request).expect("answered, so read");
            assert_eq!(asked.plaintext.expose_secret().len(), SEED);
            // EncryptResponse { ciphertext = 1, key_id = 2 }, as answered.
            let mut fields = Fields::of(answer, "the answer");
            let ciphertext = fields.next_field().expect("written").expect("field 1");
            let key_id = fields.next_field().expect("written").expect("field 2");
            assert!(fields.next_field().expect("written").is_none());
            assert_eq!((ciphertext.number(), key_id.number()), (1, 2));
            let key_id = key_id.text("the key ID").expect("UTF-8");
            assert_eq!(key_id, plugin.key_id().as_str());
            let opened = plugin
                .decrypt(&DecryptRequest {
                    ciphertext: ciphertext.bytes().expect("a run"),
                    key_id,
                    ..DecryptRequest::default()
                })
                .expect("what is sealed opens");
            assert_eq!(
                opened.plaintext.expose_secret().as_slice(),
                asked.plaintext.expose_secret()
            );
        }
        // DecryptResponse { plaintext = 1: 32 bytes }.
        Method::Decrypt => assert_eq!(answer.len(), 2 + SEED),
    }
}

/// The plugin every run asks.
fn plugin() -> Plugin {
    let cluster = Cluster::new(CLUSTER).expect("the cluster's name");
    let kek = Kek::new(SecretBox::new(Box::new([KEY_BYTE; KEY])));
    Plugin::new(cluster, Generation::FIRST, &kek).expect("the plugin")
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    let plugin = plugin();
    afl::fuzz!(|data: &[u8]| {
        exercise(&plugin, data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_kms_request: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&plugin(), &data);
}
