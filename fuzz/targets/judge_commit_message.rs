// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-CI-23. Technique: property. Oracle: invariant.
//! A commit message as the commit stage judges it
//! (`atomos_conformance::commits`, CONTRIBUTING §9 and §2, the desktop's
//! rulebook R9.5): its subject, its invisible characters, its trailers
//! against the vocabulary, its mentions of AI, its `Languages-Dropped` trailers
//! against an app's lists of languages before and after, and a change of
//! the pinned release with the paths it names. Anyone who pushes writes a
//! message. Whatever it is, every verdict says something and what to do,
//! and a change that drops nothing is judged only by what its trailers
//! name.
//!
//! Checksums: none.

use atomos_conformance::commits::{
    Changed, ListChange, MANIFEST_FORCED, PinChange, Pinned, changed_keys, dropped, judged,
    languages, raised,
};

/// One run: the input is the message, Git's reading of its trailers and
/// an app's two lists, split at the first three NUL bytes; the lines of the
/// trailers are the paths of a raise, too, to the release the first list
/// names, the second list's languages the packages it repins, and the
/// message and the trailers two manifests whose keys it changes.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let mut parts = text.splitn(4, '\0');
    let message = parts.next().unwrap_or_default();
    let trailers = parts.next().unwrap_or_default();
    let first = parts.next().unwrap_or_default();
    let before = languages(first);
    let after = languages(parts.next().unwrap_or_default());
    for verdict in judged(message, trailers) {
        assert!(!verdict.finding.is_empty(), "{verdict:?}");
        assert!(!verdict.action.is_empty(), "{verdict:?}");
    }
    let changed: Vec<Changed> = trailers
        .split('\n')
        .enumerate()
        .map(|(number, path)| Changed {
            path: path.to_owned(),
            in_place: number % 2 == 0,
        })
        .collect();
    // The keys of the two manifests, each in turn.
    let manifests: Vec<(String, String)> = changed_keys(message, trailers)
        .into_iter()
        .enumerate()
        .map(|(number, key)| (MANIFEST_FORCED[number % 2].0.to_owned(), key))
        .collect();
    let (from, to) = (
        Pinned::Release("1.100.1".to_owned()),
        Pinned::Release(first.to_owned()),
    );
    let change = PinChange {
        from: &from,
        to: &to,
        changed: &changed,
        manifests: &manifests,
        repinned: &after,
    };
    for verdict in raised(&change, Some(message)) {
        assert!(!verdict.finding.is_empty(), "{verdict:?}");
        assert!(!verdict.action.is_empty(), "{verdict:?}");
    }
    for list in [&before, &after] {
        assert!(list.windows(2).all(|pair| pair[0] < pair[1]), "{list:?}");
    }
    let change = ListChange {
        path: "crates/atomos-alpha/po/LINGUAS".to_owned(),
        app: "atomos-alpha".to_owned(),
        app_remains: true,
        before: before.clone(),
        after: after.clone(),
    };
    for verdict in dropped(&[change], trailers) {
        assert!(!verdict.finding.is_empty(), "{verdict:?}");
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
        eprintln!("judge_commit_message: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
