// SPDX-License-Identifier: Apache-2.0

//! An image of the computer that builds (Q-709): its name as a workload's
//! `local_image` writes it, and the archive its container tool saves it as,
//! which `atomos build` reads from Podman's or Docker's standard output
//! (§7: every parser boundary). One target for both, the first byte saying
//! which: even, the rest is a name; odd, the rest is an archive.
//!
//! A name taken can never be read by the tool as an option, and names a
//! tag and no digest. An archive read hands over only blobs that are what
//! their digests name, and an image taken is made of what it handed over:
//! its manifest and its configuration among them, its size theirs together.
//!
//! Checksums: none.

use std::collections::BTreeMap;

use atomos_oci::digest::Digest;
use atomos_oci::local::{self, Name};

/// One run: the rest read as what the first byte says it is.
fn exercise(data: &[u8]) {
    let Some((&which, rest)) = data.split_first() else {
        return;
    };
    if which % 2 == 0 {
        let Ok(text) = std::str::from_utf8(rest) else {
            return;
        };
        if let Ok(name) = Name::read(text) {
            let written = name.as_str();
            assert!(written.as_bytes()[0].is_ascii_alphanumeric(), "{written:?}");
            assert!(!written.contains('@'), "{written:?}");
            let after_slash = written.rfind('/').map_or(0, |at| at + 1);
            assert!(written[after_slash..].contains(':'), "{written:?}");
        }
        return;
    }
    let mut kept: BTreeMap<String, u64> = BTreeMap::new();
    let read = local::read(rest, &mut |digest: &Digest, bytes: &[u8]| {
        assert!(
            digest.names(bytes),
            "a blob handed over is what {digest} names"
        );
        assert!(
            kept.insert(digest.to_string(), bytes.len() as u64)
                .is_none(),
            "{digest} handed over twice"
        );
    });
    if let Ok(saved) = read {
        assert!(
            kept.contains_key(&saved.manifest.to_string()),
            "the manifest"
        );
        assert!(
            kept.contains_key(&saved.configuration.to_string()),
            "the configuration"
        );
        assert_eq!(
            saved.size,
            kept.values().sum::<u64>(),
            "the size of what was handed"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
