// SPDX-License-Identifier: Apache-2.0

//! What a registry answers when it is asked for an image: an index or a
//! manifest, from a server somebody else runs (§7: every parser boundary).
//!
//! The first byte chooses the media type the answer claims to be — the
//! registry's own header, which is as much its word as the body is — and the
//! rest is the body. An index is then asked for this machine's entry, because
//! that is the next thing a pull does with one.
//!
//! The body is also read as what the token endpoint the registry names
//! answers (`atomos_oci::token`): a token, or a refusal that says why. A
//! token read is what an independent reading of the JSON finds in its
//! `token` field, or else in its `access_token` field; a refusal for no
//! token is a JSON object with neither -- wherever that reading takes the
//! body; and an object of distinct keys whose `token` and `access_token`
//! are each a string, null or absent is never refused as unread.
//!
//! Checksums: none.

use atomos_oci::manifest::{self, Document};
use atomos_oci::token::{self, Refusal};

/// What an answer can claim to be: the four a pull accepts, and one it does not.
const MEDIA_TYPES: &[&str] = &[
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
    "text/html",
];

/// One run: read the answer, and pick from an index as a pull would.
fn exercise(data: &[u8]) {
    let Some((&which, body)) = data.split_first() else {
        return;
    };
    let claimed = MEDIA_TYPES[usize::from(which) % MEDIA_TYPES.len()];
    if let Ok(Document::Index(index)) = manifest::read(claimed, body) {
        let _ = index.for_this_machine();
    }
    exercise_token(body);
}

/// The body as a token endpoint's answer, judged by `serde_json`'s own
/// reading of it as a value wherever that reading takes it: the field that
/// reading holds is the token. It refuses an escape of a lone surrogate,
/// which JSON's grammar allows (RFC 8259 section 7) and the token reader
/// passes over in a field it does not take.
fn exercise_token(body: &[u8]) {
    let read = token::read(body);
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return;
    };
    let named = |field: &str| {
        value
            .get(field)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let expected = named("token").or_else(|| named("access_token"));
    match read {
        Ok(token) => assert_eq!(
            Some(token.expose_secret()),
            expected.as_deref(),
            "the token the answer names"
        ),
        Err(Refusal::Tokenless) => {
            assert!(value.is_object(), "an answer without a token is an object");
            assert_eq!(expected, None, "an answer without a token names none");
        }
        Err(Refusal::Unread) => assert!(
            !token_shaped(body),
            "an object of distinct keys, its token fields strings, null or absent, is read"
        ),
    }
}

/// Whether `body` is a JSON object of distinct keys whose `token` and
/// `access_token` are each a string, null or absent: the shape of a token
/// answer, whatever else it holds. Its keys are counted by a map visitor of
/// their own, as `serde_json::Value` keeps only the last of two equal keys.
fn token_shaped(body: &[u8]) -> bool {
    use serde::de::{Deserializer as _, MapAccess, Visitor};

    /// An object's entries, in order, each key with its value.
    struct Entries;

    impl<'de> Visitor<'de> for Entries {
        type Value = Vec<(String, serde_json::Value)>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a JSON object")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut entries = Vec::new();
            while let Some(entry) = map.next_entry()? {
                entries.push(entry);
            }
            Ok(entries)
        }
    }

    let mut reading = serde_json::Deserializer::from_slice(body);
    let Ok(entries) = reading.deserialize_map(Entries) else {
        return false;
    };
    if reading.end().is_err() {
        return false;
    }
    let keys: std::collections::BTreeSet<&str> =
        entries.iter().map(|(key, _)| key.as_str()).collect();
    keys.len() == entries.len()
        && entries.iter().all(|(key, value)| {
            !matches!(key.as_str(), "token" | "access_token")
                || value.is_string()
                || value.is_null()
        })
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
        eprintln!("read_registry_answer: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
