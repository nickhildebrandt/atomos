// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BACKUP-184, REQ-BACKUP-185. Technique: syntax. Oracle:
//! relation.
//!
//! OpenZFS's resume token, as a copy at another site hands it to the
//! holder's endpoint in `resume <token>` (decision 0127; section 7: every
//! parser boundary): read or refused, never a panic -- its hexadecimal, its
//! checksum, its zlib record and the name-value list packed in it are the
//! client's -- a token read written again as the very text, and what it
//! asks judged against a holder's scope without a panic.
//!
//! An input whose first byte is `P` is a packed list instead: the run
//! writes the rest as OpenZFS writes a token of it -- compressed with zlib,
//! the first word of its Fletcher-4 and its length -- and reads that, so
//! that the fuzzer reaches the list's walk itself, which a mutated token's
//! checksums seldom let through.

use atomos_config::schema::backup::resume::ResumeToken;
use atomos_replication::interval::Scope;
use atomos_replication::resumption::{self, Served};

/// What the holder serves of the volume, as the run judges a token by.
const SERVED: Served<'static> = Served {
    dataset: "data/forgejo",
    snapshots: &[
        ("atomos-20261222T183000Z", 41),
        ("atomos-20261222T183500Z", 42),
    ],
    bookmarks: &[40],
};

/// One run: the input read as a token, or, after a `P`, packed into one.
fn exercise(data: &[u8]) {
    match data.split_first() {
        Some((b'P', packed)) => judge(&token_of(packed)),
        _ => judge(&String::from_utf8_lossy(data)),
    }
}

/// `packed` as OpenZFS writes a token of it (`get_receive_resume_token_impl`):
/// `1-<checksum>-<length>-<record>`, the record compressed with zlib, the
/// checksum the sum of its little-endian 32-bit words, the bytes after the
/// last whole word not counted.
fn token_of(packed: &[u8]) -> String {
    use std::io::Write as _;
    let mut compressing = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::new(6));
    compressing.write_all(packed).expect("compressed in memory");
    let compressed = compressing.finish().expect("compressed in memory");
    let (words, _) = compressed.as_chunks::<4>();
    let checksum = words.iter().fold(0_u64, |sum, word| {
        sum.wrapping_add(u64::from(u32::from_le_bytes(*word)))
    });
    format!(
        "1-{checksum:x}-{:x}-{}",
        packed.len(),
        hex::encode(&compressed)
    )
}

/// The text read as a token: written again as itself, and judged.
fn judge(text: &str) {
    match ResumeToken::read(text) {
        Ok(token) => {
            assert_eq!(token.to_string(), text, "a token is written as it was read");
            let asked = token.resumption();
            assert!(!asked.dataset.is_empty() && !asked.snapshot.is_empty());
            let judged = resumption::resumable(Scope::OtherSite, &asked, &SERVED);
            assert!(judged.is_err() || asked.raw);
            assert!(resumption::resumable(Scope::Site, &asked, &SERVED).is_err());
        }
        Err(refusal) => assert!(!refusal.to_string().is_empty()),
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
        eprintln!("read_resume_token: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
