// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-SEC-256. Technique: property, differential. Oracle:
//! invariant, and the secrets scan.
//! Whether a text holds a private key (`atomos_secret_patterns::private_key`):
//! the one judgement of it, which the image's audit refuses a file by and
//! the test daemon reports one by -- any file an image or a machine holds,
//! a package's, a person's or an attacker's. Whatever the bytes, it answers,
//! in time linear in them; a kind it finds stands in them by its form's
//! first bytes; a file is judged as the text it holds, or by its beginning,
//! where the words a key's armour line ends with are one wherever they stand;
//! and where the bytes are text the secrets scan reads as itself, the
//! judgement and the scan agree on the kinds both know: an age identity is
//! one to both or to neither, and an armour with its body the scan finds is
//! a key to the judgement.
//!
//! Checksums: none.

use atomos_secret_patterns::{BEGINNING, Kind, private_key, private_key_in_file, scan};

/// The first bytes of each kind's form.
fn first_bytes(kind: Kind) -> &'static [u8] {
    match kind {
        Kind::Age => b"AGE-SECRET-KEY-1",
        Kind::Putty => b"PuTTY-User-Key-File-",
        Kind::Pkcs8
        | Kind::EncryptedPkcs8
        | Kind::Rsa
        | Kind::Ec
        | Kind::Dsa
        | Kind::OpenSsh
        | Kind::OtherPem
        | Kind::OpenPgp => b"-----BEGIN ",
    }
}

/// One run: the input is the text judged, the file judged and the file the
/// scan reads.
fn exercise(data: &[u8]) {
    let judged = private_key(data);
    if let Some(kind) = judged {
        let needle = first_bytes(kind);
        assert!(
            data.windows(needle.len()).any(|window| window == needle),
            "{kind:?}"
        );
    }
    let beginning = &data[..data.len().min(BEGINNING)];
    let in_file = private_key_in_file(data);
    if beginning.contains(&0) {
        // A binary: a key its beginning holds as a text, else the words a
        // key's armour line ends with, wherever they stand there.
        let named = |words: &[u8]| beginning.windows(words.len()).any(|at| at == words);
        let words = named(b"PRIVATE KEY-----") || named(b"PGP PRIVATE KEY BLOCK-----");
        let text = private_key(beginning);
        assert!(text.is_none_or(|kind| in_file == Some(kind)));
        assert_eq!(in_file.is_some(), text.is_some() || words);
    } else {
        assert_eq!(in_file, judged);
    }
    // The scan reads UTF-8 as itself, and a byte order mark as UTF-16.
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if data.starts_with(b"\xFF\xFE") || data.starts_with(b"\xFE\xFF") {
        return;
    }
    let found = scan("t.txt", data);
    let age = found
        .iter()
        .any(|suspect| suspect.what == "an age identity");
    // The judgement names the first key; an age identity is one where the
    // text from its prefix on holds it first.
    let judged_age = text
        .match_indices("AGE-SECRET-KEY-1")
        .any(|(at, _)| private_key(&data[at..]) == Some(Kind::Age));
    assert_eq!(age, judged_age, "{text:?}");
    // An armour the scan finds with its body -- its text ASCII, one
    // opening in it and no escape, where the scan's expression may end a
    // header at another of several escapes -- is a key to the judgement.
    let armour = found.iter().any(|suspect| {
        suspect.what == "a private key"
            && suspect.found.starts_with("-----BEGIN ")
            && suspect.found.is_ascii()
            && suspect.found.matches("-----BEGIN ").count() == 1
            && !suspect.found.contains('\\')
    });
    assert!(!armour || judged.is_some(), "{text:?}");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
