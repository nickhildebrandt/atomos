// SPDX-License-Identifier: Apache-2.0

//! A crate's origin as its manifest declares it, read by
//! `atomos-cargo-workspace`'s one reader of the declaration (CONTRIBUTING
//! §5d rule 47): the reader the repository's rule of origins, the register
//! of adopted code and the upstream watch read the workspace's own
//! manifests with, which every change may touch: the input is whoever
//! edits a member's manifest. What is checked, and nothing more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read or refused
//!   without a panic, and the same each time;
//! - an origin read is whole: `own` code has no upstream, every other kind
//!   one or more, each named once;
//! - only adopted and ported code follows a point, and only adopted code
//!   names a `.crate`'s checksum -- of a crates.io upstream always, of a
//!   Git upstream exactly where it names the crates.io release it is
//!   judged by -- 64 lower-case hexadecimal digits, as `sha256sum` writes
//!   one;
//! - a crates.io upstream's versions are releases of three numbers, and
//!   the one it follows is none before the one it was taken from.
//!
//! Checksums: none.

use atomos_cargo_workspace::origin::{self, Kind, Source};

/// A release's three numbers, where `text` is one.
fn release(text: &str) -> Option<[u64; 3]> {
    let numbers: Vec<u64> = text
        .split('.')
        .map(|part| {
            (!part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
                .then(|| part.parse().ok())
                .flatten()
        })
        .collect::<Option<_>>()?;
    numbers.try_into().ok()
}

/// One run.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let read = origin::read(&text);
    assert_eq!(origin::read(&text), read, "read twice, the same");
    let Ok(read) = read else {
        return;
    };
    assert_eq!(
        read.kind() == Kind::Own,
        read.upstreams().is_empty(),
        "own code alone has no upstream"
    );
    for (index, upstream) in read.upstreams().iter().enumerate() {
        assert!(
            read.upstreams()[..index]
                .iter()
                .all(|other| other.name() != upstream.name()),
            "{} named once",
            upstream.name()
        );
        assert_eq!(
            upstream.follows().is_some(),
            read.kind().follows_upstream(),
            "only adopted and ported code follows a point"
        );
        assert!(
            upstream.published().is_none()
                || (read.kind() == Kind::Adopted && matches!(upstream.source(), Source::Git(_))),
            "only an adopted Git upstream names the release it is judged by"
        );
        assert_eq!(
            upstream.checksum().is_some(),
            read.kind() == Kind::Adopted
                && (*upstream.source() == Source::CratesIo || upstream.published().is_some()),
            "only an adopted upstream with a crates.io release names its .crate's checksum"
        );
        assert!(
            upstream.checksum().is_none_or(origin::is_sha256),
            "a checksum is a SHA-256"
        );
        if *upstream.source() == Source::CratesIo {
            let taken = release(upstream.version()).expect("a release taken");
            if let Some(follows) = upstream.follows() {
                assert!(
                    release(follows).expect("a release followed") >= taken,
                    "{} follows no release before the one taken",
                    upstream.name()
                );
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
