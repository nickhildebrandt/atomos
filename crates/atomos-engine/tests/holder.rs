// SPDX-License-Identifier: Apache-2.0

//! A release whose project keeps no repository, held to its second holder
//! (`atomos_engine::holder`): a release and a distribution's copy of it --
//! a file removed, one patched, one no longer executable, one of its own --
//! described by a clear-signed `.dsc`, signed by gpg
//! (`tests/fixtures/holder/make-fixtures.sh`), and the breakers: a
//! description signed by another key, one that names another archive, an
//! archive of other bytes, a file of differences that leaves a line out or
//! says another digest.

mod common;

use std::time::{Duration, SystemTime};

use atomos_engine::holder::{Change, Unheld, described, differences, held};
use atomos_engine::openpgp::Keyring;
use atomos_recipe::tag_tree::TagTree;
use atomos_recipe::value::Sha256;

/// The moment the fixtures' keys and signatures were made at:
/// `make-fixtures.sh` fakes gpg's clock to 2026-12-31T02:00:00Z.
const SIGNED_SECONDS: u64 = 1_798_682_400;

/// A fixture of `tests/fixtures/holder`, made by its `make-fixtures.sh`.
fn holder_file(name: &str) -> Vec<u8> {
    common::fixture("holder", name)
}

/// The pin of the key in the fixture `name`.
fn key_pin(name: &str) -> String {
    let mut keyring = Keyring::default();
    keyring.read(&holder_file(name)).expect("a key");
    keyring.pins().remove(0)
}

/// How long after their signing the fixtures are read: an hour.
const READ_AFTER_SECONDS: u64 = 60 * 60;

/// A moment after the fixtures were signed.
fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(SIGNED_SECONDS + READ_AFTER_SECONDS)
}

/// The fixtures' tag's tree: no repository, held to the holder's copy as
/// `description` describes it.
fn holder(description: &str) -> TagTree {
    atomos_yaml::read(&format!(
        "no_repository:\n  page: https://example.org/download.html\n  read: 2026-12-31\n\
         holder:\n  description: https://example.org/{description}\n  key: {{file: holder.asc, \
         sha256: {}}}\n  archive: https://example.org/x_1.0+dfsg.orig.tar.xz\n  sha256: {}\n  \
         differences: x.tsv\n",
        key_pin("holder.asc"),
        Sha256::of(&holder_file("x_1.0+dfsg.orig.tar.xz"))
    ))
    .expect("a tag's tree")
}

/// One side of a line of differences: the kind and the SHA-256 of `bytes`.
fn side(kind: &str, bytes: &[u8]) -> String {
    format!("{kind}:{}", Sha256::of(bytes))
}

/// The file of differences the fixtures' release and holder's copy make,
/// written out from what `make-fixtures.sh` lays in each: the oracle.
fn expected() -> String {
    format!(
        "# Every file the release and its second holder's archive differ in, written from the \
         two by the engine's measurement of the nearest holders, never by hand \
         (atomos_engine::holder).\nrelease\t{}\tx-1.0.tar.gz\nholder\t{}\t\
         x_1.0+dfsg.orig.tar.xz\nnew\tREADME.source\t-\t{}\nremoved\tnonfree.bin\t{}\t-\n\
         changed\trun.sh\t{}\t{}\nchanged\tsrc/a.c\t{}\t{}\n",
        Sha256::of(&holder_file("x-1.0.tar.gz")),
        Sha256::of(&holder_file("x_1.0+dfsg.orig.tar.xz")),
        side("file", b"repacked\n"),
        side("file", b"not free\n"),
        side("executable", b"#!/bin/sh\n"),
        side("file", b"#!/bin/sh\n"),
        side("file", b"int a;\n"),
        side("file", b"int a; /* patched */\n"),
    )
}

/// Verifies: M24.86. Technique: partition -- a file alike in both, one
/// the holder removed, one it patched, one it no longer runs, one of its
/// own. Oracle: specification (the files `make-fixtures.sh` lays in each
/// archive, and their SHA-256s).
/// A release and its holder's copy differ in exactly the files that are
/// not alike in both, each named with what each side holds, in the order
/// of their paths' bytes; a file alike in both is not named.
#[test]
fn a_release_and_its_holder_s_copy_differ_in_exactly_the_files_named() {
    let made = differences(
        ("x-1.0.tar.gz", &holder_file("x-1.0.tar.gz")),
        (
            "x_1.0+dfsg.orig.tar.xz",
            &holder_file("x_1.0+dfsg.orig.tar.xz"),
        ),
    )
    .expect("both read");
    let changes: Vec<(Change, &str)> = made
        .each
        .iter()
        .map(|difference| (difference.change, difference.path.as_str()))
        .collect();
    assert_eq!(
        changes,
        [
            (Change::New, "README.source"),
            (Change::Removed, "nonfree.bin"),
            (Change::Changed, "run.sh"),
            (Change::Changed, "src/a.c"),
        ]
    );
    assert_eq!(made.to_string(), expected());
    atomos_testkit::golden::held(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/holder/x.tsv"),
        made.to_string(),
    );
    let unread = differences(
        ("x-1.0.tar.gz", b"no archive"),
        ("y", &holder_file("x-1.0.tar.gz")),
    )
    .expect_err("no archive");
    assert!(
        matches!(&unread, Unheld::Unread { name, .. } if name == "x-1.0.tar.gz"),
        "{unread:?}"
    );
}

/// Verifies: M24.86. Technique: one positive, then a breaker for each
/// link -- the description signed by another key, one that names another
/// archive, an archive of other bytes, a file of differences without one of
/// its lines and one that says another digest. Oracle: the fixtures signed
/// by gpg (`make-fixtures.sh`) and [`expected`].
/// A release is held to its holder's copy only where the holder's key
/// signed a description that names the archive, the archive is the one
/// named, and the line's file of differences is what the two make, line
/// for line; each break is refused, saying which.
#[test]
fn a_release_is_held_to_its_holder_s_signed_copy_and_refused_otherwise() {
    let release = holder_file("x-1.0.tar.gz");
    let archive = holder_file("x_1.0+dfsg.orig.tar.xz");
    let key = holder_file("holder.asc");
    let tree = holder("x_1.0+dfsg-1.dsc");
    let holder_of = |tree: &TagTree| tree.holder().cloned().expect("a holder");
    let of = holder_of(&tree);
    let listed = expected();
    described(
        &of,
        (&holder_file("x_1.0+dfsg-1.dsc"), &key),
        &archive,
        now(),
    )
    .expect("described");
    let record = held(&of, ("x-1.0.tar.gz", &release), &archive, &listed).expect("held");
    assert_eq!(record.counted, (1, 2, 1));
    let line = record.to_string();
    assert!(
        line.starts_with(
            "no repository (https://example.org/download.html, read 2026-12-31): held to \
             https://example.org/x_1.0+dfsg.orig.tar.xz, as https://example.org/x_1.0+dfsg-1.dsc \
             signed by the key of holder.asc describes it: "
        ) && line.ends_with("1 file(s) removed, 2 changed, 1 new, each named in the line's file\n"),
        "{line}"
    );
    let refused = |description: &[u8], archive: &[u8], listed: &str| {
        described(&of, (description, &key), archive, now())
            .and_then(|()| held(&of, ("x-1.0.tar.gz", &release), archive, listed))
            .expect_err("refused")
    };
    let other = refused(&holder_file("x_1.0+dfsg-1.other.dsc"), &archive, &listed);
    assert!(matches!(other, Unheld::Described(_)), "{other:?}");
    let elsewhere = refused(&holder_file("x_1.0+dfsg-2.dsc"), &archive, &listed);
    assert!(
        atomos_error::said(&elsewhere).contains("Checksums-Sha256 do not name"),
        "{}",
        atomos_error::said(&elsewhere)
    );
    let swapped = refused(&holder_file("x_1.0+dfsg-1.dsc"), &release, &listed);
    assert!(matches!(swapped, Unheld::Archive { .. }), "{swapped:?}");
    let short: String = listed
        .lines()
        .filter(|line| !line.starts_with("removed\t"))
        .flat_map(|line| [line, "\n"])
        .collect();
    let left_out = refused(&holder_file("x_1.0+dfsg-1.dsc"), &archive, &short);
    assert!(
        matches!(&left_out, Unheld::Departs { file, .. } if file == "x.tsv"),
        "{left_out:?}"
    );
    assert!(
        atomos_error::said(&left_out).contains("nonfree.bin"),
        "{}",
        atomos_error::said(&left_out)
    );
    let digest = listed.replace(
        &Sha256::of(b"int a; /* patched */\n").to_string(),
        &"0".repeat(64),
    );
    let said_otherwise = refused(&holder_file("x_1.0+dfsg-1.dsc"), &archive, &digest);
    assert!(
        matches!(said_otherwise, Unheld::Departs { .. }),
        "{said_otherwise:?}"
    );
}
