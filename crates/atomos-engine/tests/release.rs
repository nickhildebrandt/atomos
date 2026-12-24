// SPDX-License-Identifier: Apache-2.0

//! The one verification of a release (`atomos_engine::release`), held to
//! releases signed in each of the ways a project signs one -- a detached
//! signature over the file or over it decompressed, a clear-signed list of
//! checksums, a signed git tag -- by gpg (`tests/fixtures/release/
//! make-fixtures.sh`), and to their breakers: the wrong key, the wrong hash,
//! a missing signature, evidence that says otherwise than the recipe, a
//! stream appended after the signed one.

mod common;

use std::time::SystemTime;

use atomos_engine::openpgp::Keyring;
use atomos_engine::release::{Evidence, Unverified, Verified, verify};
use atomos_recipe::source::{Authentication, Source};
use atomos_recipe::value::Sha256;

/// The evidence `object` with the key `key`.
fn presented<'a>(object: &'a [u8], key: &'a [u8]) -> Evidence<'a> {
    Evidence {
        evidence: Some(object),
        certificate: Some(key),
    }
}

/// A fixture of `tests/fixtures/release`, made by its `make-fixtures.sh`.
fn fixture(name: &str) -> Vec<u8> {
    common::fixture("release", name)
}

/// The pin of the key in the fixture `name`.
fn pin(name: &str) -> String {
    let mut keyring = Keyring::default();
    keyring.read(&fixture(name)).expect("a key");
    keyring.pins().remove(0)
}

/// A source of the fixture release `file`, authenticated as `how` -- the
/// YAML of one kind -- by the signer's key.
fn fixture_source(file: &str, how: &str) -> Source {
    source_of(file, &fixture(file), how)
}

/// A source of `bytes`, named `file`, authenticated as `how`.
fn source_of(file: &str, bytes: &[u8], how: &str) -> Source {
    let text = format!(
        "url: https://example.org/{file}\nsha256: {}\nsize: {}\n{how}",
        Sha256::of(bytes),
        bytes.len()
    )
    .replace("PIN", &pin("signer.asc"));
    atomos_yaml::read(&text).expect("a source")
}

/// The fixture release in each of the four ways a project signs one: the
/// file, the recipe's YAML of the kind, and the evidence.
fn the_four_kinds() -> Vec<(&'static str, String, Vec<u8>)> {
    let key = |file: &str| format!("  key:\n    file: {file}\n    sha256: PIN\n");
    let names = String::from_utf8(fixture("release-1.0.tag.names")).expect("text");
    let names: Vec<&str> = names.lines().collect();
    let tag_object = fixture("release-1.0.tag");
    let tag = format!(
        "tag:\n  file: release-1.0.tag\n  sha256: {}\n  object: {}\n  commit: {}\n  tree: {}\n{}",
        Sha256::of(&tag_object),
        names[0],
        names[1],
        names[2],
        key("signer.asc")
    );
    vec![
        (
            "release-1.0.tar.gz",
            format!(
                "signature:\n  url: https://example.org/a.asc\n  over: file\n{}",
                key("signer.asc")
            ),
            fixture("release-1.0.tar.gz.asc"),
        ),
        (
            "release-1.0.tar.xz",
            format!(
                "signature:\n  url: https://example.org/a.tar.sign\n  over: decompressed\n{}",
                key("signer.asc")
            ),
            fixture("release-1.0.tar.sign"),
        ),
        (
            "release-1.0.tar.gz",
            format!(
                "checksums:\n  url: https://example.org/sha256sums.asc\n{}",
                key("signer.asc")
            ),
            fixture("sha256sums.asc"),
        ),
        ("release-1.0.tar.gz", tag, tag_object),
    ]
}

/// Requirement: a release is taken only when it is the one pinned and its
/// project's signature over it holds, by the pinned key, in each of the
/// four ways a project authenticates one; the wrong key, the wrong hash and
/// a missing signature are each refused (brief: "a breaker per signature
/// kind"). Technique: one positive and three breakers per kind. Oracle:
/// OpenPGP signatures made by gpg (`make-fixtures.sh`), RFC 9580.
#[test]
fn each_way_a_project_signs_takes_its_release_and_refuses_its_breakers() {
    let now = SystemTime::now();
    let signer = fixture("signer.asc");
    let other = fixture("other.asc");
    let kinds = the_four_kinds();
    for (file, how, evidence) in &kinds {
        let source = fixture_source(file, how);
        let bytes = fixture(file);
        let given = Evidence {
            evidence: Some(evidence),
            certificate: Some(&signer),
        };
        let verified = verify(&source, "v1.0", &bytes, given, now).expect(how);
        assert_eq!(verified.signers.len(), 1, "{how}");
        assert_eq!(verified.kind, source.authentication.kind());
        // The wrong key: the other's, under the signer's pin.
        let wrong_key = Evidence {
            certificate: Some(&other),
            ..given
        };
        assert!(
            matches!(
                verify(&source, "v1.0", &bytes, wrong_key, now),
                Err(Unverified::Key { .. })
            ),
            "{how}"
        );
        // The wrong hash: a byte of the release changed.
        let mut changed = bytes.clone();
        changed[0] ^= 1;
        assert!(
            matches!(
                verify(&source, "v1.0", &changed, given, now),
                Err(Unverified::NotPinned { .. })
            ),
            "{how}"
        );
        // A signature it publishes, missing.
        let missing = Evidence {
            evidence: None,
            ..given
        };
        assert!(
            matches!(
                verify(&source, "v1.0", &bytes, missing, now),
                Err(Unverified::Missing { .. })
            ),
            "{how}"
        );
        let keyless = Evidence {
            certificate: None,
            ..given
        };
        assert!(matches!(
            verify(&source, "v1.0", &bytes, keyless, now),
            Err(Unverified::Missing { kind: "key", .. })
        ));
    }
    // The other key's signature over the very file, presented as the
    // project's: not the pinned key's.
    let (file, how, _) = &kinds[0];
    let signed_by_other = fixture("release-1.0.tar.gz.other.asc");
    let given = Evidence {
        evidence: Some(&signed_by_other),
        certificate: Some(&signer),
    };
    assert!(matches!(
        verify(
            &fixture_source(file, how),
            "v1.0",
            &fixture(file),
            given,
            now
        ),
        Err(Unverified::Signature { .. })
    ));
}

/// Requirement: a key file atomos carries holds the pinned certificate
/// alone; one that holds a second beside it is refused, naming the pins it
/// holds, so that the second never signs a release the recipe pins to the
/// first -- and the pinned one alone is taken, its primary the signer.
/// Technique: breaker -- the two certificates concatenated, a release
/// signed by the second. Oracle: OpenPGP signatures made by gpg
/// (`make-fixtures.sh`), the fixture keys' pins.
#[test]
fn a_key_file_with_a_second_certificate_beside_the_pinned_one_is_refused() {
    let now = SystemTime::now();
    let (file, how, _) = &the_four_kinds()[0];
    let source = fixture_source(file, how);
    let bytes = fixture(file);
    let both = fixture("signer-and-other.pgp");
    let (signer, other) = (pin("signer.asc"), pin("other.asc"));
    let holds = format!(
        "the key file is to hold the pin {signer} alone, and holds the pin {signer}, the pin {other}"
    );
    for signature in ["release-1.0.tar.gz.other.asc", "release-1.0.tar.gz.asc"] {
        let evidence = fixture(signature);
        let refused = verify(&source, "v1.0", &bytes, presented(&evidence, &both), now)
            .expect_err("a second certificate");
        match &refused {
            Unverified::Key { pin, why, .. } => {
                assert_eq!((pin, why), (&signer, &holds), "{signature}");
            }
            refused => panic!("{signature}: {}", atomos_error::said(refused)),
        }
    }
    let alone = fixture("signer.asc");
    let mut keyring = Keyring::default();
    keyring.read(&alone).expect("a key");
    let evidence = fixture("release-1.0.tar.gz.asc");
    let verified =
        verify(&source, "v1.0", &bytes, presented(&evidence, &alone), now).expect("alone");
    assert_eq!(verified.signers, keyring.fingerprints());
}

/// Requirement: every key the line carries is its recipe's pinned
/// certificate alone, so that a recipe added with a key file that holds
/// another is refused here, before any release is verified against it.
/// Technique: exhaustive over the line, each recipe judged by its kind of
/// authentication with no arm left to a wildcard, so that a new kind must
/// be judged here before it compiles. Oracle: each recipe's own pin.
#[test]
fn every_key_the_line_carries_is_its_recipe_s_pinned_certificate_alone() {
    for recipe in atomos_recipe::line::recipes().expect("the line's recipes") {
        let key = match &recipe.source.authentication {
            Authentication::Signature { key, .. } | Authentication::Checksums { key, .. } => key,
            // A signed tag's key; the tag object's own proof is
            // a_tag_object_changed_after_its_signature_or_no_text_is_refused.
            Authentication::Tag(tag) => &tag.key,
            // No key: the project signs nothing. Its reason is never empty,
            // which the reader holds
            // (source::tests::a_source_is_authenticated_in_exactly_one_way).
            Authentication::Unsigned { .. } => continue,
        };
        let file = atomos_recipe::line::key(key.file.as_str()).expect("carried");
        let pin = key.sha256.to_string();
        let keyring = Keyring::pinned(file, &[&pin])
            .unwrap_or_else(|error| panic!("{}: {}", key.file, atomos_error::said(&error)));
        assert_eq!(keyring.pins(), [pin], "{}", key.file);
    }
}

/// Requirement: the evidence must say what the recipe says -- a list that
/// names the file, within the bound of evidence -- and an unsigned source
/// is taken on atomos's own pin alone, said so. Technique: breakers per
/// field. Oracle: the recipe's pins.
#[test]
fn the_evidence_says_what_the_recipe_pins_or_is_refused() {
    let now = SystemTime::now();
    let signer = fixture("signer.asc");
    let bytes = fixture("release-1.0.tar.gz");
    let unsigned = fixture_source(
        "release-1.0.tar.gz",
        "unsigned:\n  reason: none published\n",
    );
    let verified = verify(&unsigned, "v1.0", &bytes, Evidence::default(), now).expect("unsigned");
    assert_eq!((verified.kind, verified.signers.len()), ("unsigned", 0));
    // A list that does not name this file: the xz's line names another.
    let listed = fixture_source(
        "release-1.0.tar.gz",
        "checksums:\n  url: https://example.org/s.asc\n  key:\n    file: signer.asc\n    sha256: PIN\n",
    );
    let mut renamed = listed.clone();
    renamed.url =
        atomos_recipe::value::Https::try_from("https://example.org/other.tar.gz".to_owned())
            .expect("an address");
    let list = fixture("sha256sums.asc");
    let given = Evidence {
        evidence: Some(&list),
        certificate: Some(&signer),
    };
    assert!(matches!(
        verify(&renamed, "v1.0", &bytes, given, now),
        Err(Unverified::Disagrees { .. })
    ));
    assert!(matches!(
        verify(
            &listed,
            "v1.0",
            &bytes,
            Evidence {
                evidence: Some(&vec![b'x'; 70_000]),
                ..given
            },
            now
        ),
        Err(Unverified::Disagrees { .. })
    ));
}

/// That `result` is refused as evidence that says otherwise, with `says`.
fn disagrees(result: Result<Verified, Unverified>, says: &str) {
    match result {
        Err(Unverified::Disagrees { why, .. }) => assert!(why.contains(says), "{why}"),
        other => panic!("{says}: {other:?}"),
    }
}

/// The fixture tag's names: the tag object's, the commit's, the tree's.
fn tag_names() -> Vec<String> {
    String::from_utf8(fixture("release-1.0.tag.names"))
        .expect("text")
        .lines()
        .map(str::to_owned)
        .collect()
}

/// The fixture release authenticated by the tag object `object`, pinned
/// by its SHA-256, naming `commit`.
fn tag_source(object: &[u8], commit: &str) -> Source {
    let names = tag_names();
    fixture_source(
        "release-1.0.tar.gz",
        &format!(
            "tag:\n  file: t.tag\n  sha256: {}\n  object: {}\n  commit: {commit}\n  tree: {}\n  key:\n    file: signer.asc\n    sha256: PIN\n",
            Sha256::of(object),
            names[0],
            names[2]
        ),
    )
}

/// Requirement: a tag object is taken only as signed: one whose payload
/// changed after its signature is refused by the signature, one that is no
/// text before it is read (debianexit's addendum, item 4). Technique: a
/// breaker of each. Oracle: the signer's own signature over the payload.
#[test]
fn a_tag_object_changed_after_its_signature_or_no_text_is_refused() {
    let now = SystemTime::now();
    let signer = fixture("signer.asc");
    let bytes = fixture("release-1.0.tar.gz");
    let object = fixture("release-1.0.tag");
    let names = tag_names();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let tagged = tag_source;
    // A tag object that is the one pinned and names what the recipe pins,
    // its payload changed after it was signed.
    let message = object
        .windows(2)
        .position(|window| window == b"\n\n")
        .expect("a message")
        + 2;
    let mut forged = object.clone();
    forged[message] ^= 0x20;
    assert!(
        matches!(
            verify(
                &tagged(&forged, names[1]),
                "v1.0",
                &bytes,
                presented(&forged, &signer),
                now,
            ),
            Err(Unverified::Signature { .. })
        ),
        "a payload changed after its signature"
    );
    // And one that is no text.
    let mut binary = object.clone();
    binary[message] = 0xff;
    disagrees(
        verify(
            &tagged(&binary, names[1]),
            "v1.0",
            &bytes,
            presented(&binary, &signer),
            now,
        ),
        "not UTF-8",
    );
}

/// Requirement: a tag object must name the recipe's tag and commit and
/// carry a signature, and be the one pinned; a release signed decompressed
/// must decompress (debianexit's addendum, item 4). Technique: breakers per
/// field. Oracle: the recipe's pins.
#[test]
fn a_tag_or_a_decompressed_release_says_what_the_recipe_pins_or_is_refused() {
    let now = SystemTime::now();
    let signer = fixture("signer.asc");
    let bytes = fixture("release-1.0.tar.gz");
    // A tag of another name, another commit, no signature, other bytes.
    let object = fixture("release-1.0.tag");
    let names = tag_names();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let tagged = tag_source;
    disagrees(
        verify(
            &tagged(&object, names[1]),
            "v2.0",
            &bytes,
            presented(&object, &signer),
            now,
        ),
        "is not v2.0",
    );
    disagrees(
        verify(
            &tagged(&object, names[0]),
            "v1.0",
            &bytes,
            presented(&object, &signer),
            now,
        ),
        "does not name the commit",
    );
    let at = object
        .windows(5)
        .position(|window| window == b"-----")
        .expect("a signature");
    let bare = &object[..at];
    disagrees(
        verify(
            &tagged(bare, names[1]),
            "v1.0",
            &bytes,
            presented(bare, &signer),
            now,
        ),
        "no signature",
    );
    disagrees(
        verify(
            &tagged(&object, names[1]),
            "v1.0",
            &bytes,
            presented(bare, &signer),
            now,
        ),
        "not the one pinned",
    );
    // Signed decompressed, and not compressed at all.
    let plain = fixture_source(
        "release-1.0.tag.names",
        "signature:\n  url: https://example.org/a.sign\n  over: decompressed\n  key:\n    file: signer.asc\n    sha256: PIN\n",
    );
    let signature = fixture("release-1.0.tar.sign");
    disagrees(
        verify(
            &plain,
            "v1.0",
            &fixture("release-1.0.tag.names"),
            presented(&signature, &signer),
            now,
        ),
        "neither xz nor gzip",
    );
}

/// Requirement: a release signed decompressed is read whole, every stream
/// of it, as tar's own decompression reads it: a stream appended after the
/// signed one is refused, never built unsigned (the review of M24.2).
/// Technique: breaker per format, xz and gzip. Oracle: the xz and gzip
/// formats' concatenated streams (members), RFC 1952 section 2.2.
#[test]
fn a_stream_appended_to_a_release_signed_decompressed_is_refused() {
    let now = SystemTime::now();
    let signer = fixture("signer.asc");
    let signature = fixture("release-1.0.tar.sign");
    let decompressed = "signature:\n  url: https://example.org/a.sign\n  over: decompressed\n  key:\n    file: signer.asc\n    sha256: PIN\n";
    let mut xz = liblzma::write::XzEncoder::new(Vec::new(), 6);
    std::io::Write::write_all(&mut xz, b"unsigned").expect("compressed");
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut gz, b"unsigned").expect("compressed");
    for (file, stream) in [
        ("release-1.0.tar.xz", xz.finish().expect("an xz stream")),
        ("release-1.0.tar.gz", gz.finish().expect("a gzip member")),
    ] {
        let alone = fixture_source(file, decompressed);
        assert!(
            verify(
                &alone,
                "v1.0",
                &fixture(file),
                presented(&signature, &signer),
                now
            )
            .is_ok(),
            "{file} alone"
        );
        let mut appended = fixture(file);
        appended.extend_from_slice(&stream);
        let longer = source_of(file, &appended, decompressed);
        assert!(
            matches!(
                verify(
                    &longer,
                    "v1.0",
                    &appended,
                    presented(&signature, &signer),
                    now
                ),
                Err(Unverified::Signature { .. })
            ),
            "{file} with a stream appended"
        );
    }
}
