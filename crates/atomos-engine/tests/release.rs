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
use atomos_recipe::value::{Moment, Sha256};

/// The moment every key and signature of the fixtures was made at:
/// `make-fixtures.sh` fakes gpg's clock to it (`faked-system-time`), the
/// tag's signature through git too, so that a run of it again signs at the
/// same second.
const SIGNED_AT: &str = "2026-12-23T03:43:51Z";

/// [`SIGNED_AT`] in seconds since 1970, as a refusal names it.
const SIGNED_SECONDS: &str = "1797997431";

/// What the fixtures' recipe says it was released at: [`SIGNED_AT`].
fn released() -> Moment {
    moment(SIGNED_AT)
}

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
        let verified = verify(&source, ("v1.0", &released()), &bytes, given, now).expect(how);
        assert_eq!(verified.signers.len(), 1, "{how}");
        assert_eq!(verified.kind, source.authentication.kind());
        // The wrong key: the other's, under the signer's pin.
        let wrong_key = Evidence {
            certificate: Some(&other),
            ..given
        };
        assert!(
            matches!(
                verify(&source, ("v1.0", &released()), &bytes, wrong_key, now),
                Err(Unverified::Key { .. })
            ),
            "{how}"
        );
        // The wrong hash: a byte of the release changed.
        let mut changed = bytes.clone();
        changed[0] ^= 1;
        assert!(
            matches!(
                verify(&source, ("v1.0", &released()), &changed, given, now),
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
                verify(&source, ("v1.0", &released()), &bytes, missing, now),
                Err(Unverified::Missing { .. })
            ),
            "{how}"
        );
        let keyless = Evidence {
            certificate: None,
            ..given
        };
        assert!(matches!(
            verify(&source, ("v1.0", &released()), &bytes, keyless, now),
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
            ("v1.0", &released()),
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
        let refused = verify(
            &source,
            ("v1.0", &released()),
            &bytes,
            presented(&evidence, &both),
            now,
        )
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
    let verified = verify(
        &source,
        ("v1.0", &released()),
        &bytes,
        presented(&evidence, &alone),
        now,
    )
    .expect("alone");
    assert_eq!(verified.signers, keyring.fingerprints());
}

/// Requirement: every key the line carries is its recipe's pinned
/// certificate alone, so that a recipe added with a key file that holds
/// another is refused here, before any release is verified against it; a
/// recipe whose project signs nothing (k3s) carries none.
/// Technique: exhaustive over the line, each recipe judged by its kind of
/// authentication with no arm left to a wildcard, so that a new kind must
/// be judged here before it compiles. Oracle: each recipe's own pin.
#[test]
fn every_key_the_line_carries_is_its_recipe_s_pinned_certificate_alone() {
    let mut recipes = atomos_recipe::line::recipes().expect("the line's recipes");
    recipes.extend(atomos_recipe::line::toolchain_recipes().expect("the toolchain's recipes"));
    // Every source a recipe builds from: its own, and each release unpacked
    // beside it (GCC's GMP, MPFR and MPC).
    let sources = recipes.iter().flat_map(|recipe| {
        std::iter::once(&recipe.source)
            .chain(recipe.build.beside().iter().map(|beside| &beside.source))
    });
    for source in sources {
        let key = match &source.authentication {
            Authentication::Signature { key, .. } | Authentication::Checksums { key, .. } => key,
            // A signed tag's key; the tag object's own proof is
            // a_tag_object_changed_after_its_signature_or_no_text_is_refused.
            Authentication::Tag(tag) => &tag.key,
            // No key: the project signs nothing, or the source is a branch's
            // commit, signed by nobody, whose tree is proven when pinned.
            // Either reason is never empty, which the reader holds
            // (source::tests::a_source_is_authenticated_in_exactly_one_way).
            Authentication::Unsigned { .. } | Authentication::Commit(_) => continue,
        };
        let file = atomos_recipe::line::key(key.file.as_str()).expect("carried");
        let pin = key.sha256.to_string();
        let keyring = Keyring::pinned(file, &[&pin])
            .unwrap_or_else(|error| panic!("{}: {}", key.file, atomos_error::said(&error)));
        assert_eq!(keyring.pins(), [pin], "{}", key.file);
    }
}

/// The fixture release's content, as `git write-tree` names its files and
/// as the canonical form computed apart says (2026-12-24).
const RELEASE_TREE: &str = "09f0c5449f85bcb8986bc8dbe0f924cd7f9064dc";
const RELEASE_CONTENT: &str = "79b8bb56ae9e8a95f61376858af01383ec516b8e435edb1c169b68735f68f948";

/// A branch's commit pinned by `tree` and `content`.
fn commit_source(tree: &str, content: &str) -> Source {
    let text = format!(
        "url: https://example.org/release-1.0.tar.gz\ncommit:\n  branch: release/1.0/master\n  \
         commit: {}\n  tree: {tree}\n  content: {content}\n  reason: the branch's commits are \
         signed by nobody\n",
        "1".repeat(40)
    );
    atomos_yaml::read(&text).expect("a source")
}

/// Requirement: a branch's commit is taken on the content its archive
/// holds -- git's tree and atomos's canonical SHA-256 -- whatever the
/// archive's own bytes, and refused where either differs or the archive
/// does not read (the coordinator's ruling on block gnupart: no archive of
/// atomos's own, the content pinned). Technique: one example in two
/// archives of the same content, and a breaker per pin. Oracle: `git
/// write-tree` over the fixture's files, and the canonical form computed
/// apart.
#[test]
fn a_branch_s_commit_is_taken_on_its_content_whatever_its_archive() {
    let commit = commit_source(RELEASE_TREE, RELEASE_CONTENT);
    let check = |file: &[u8], source: &Source| {
        verify(
            source,
            ("v1.0", &released()),
            file,
            Evidence::default(),
            SystemTime::now(),
        )
    };
    for name in ["release-1.0.tar.gz", "release-1.0.tar.xz"] {
        let verified = check(&fixture(name), &commit).expect("the commit's content");
        assert_eq!(
            (verified.kind, verified.signers.len()),
            ("commit", 0),
            "{name}"
        );
    }
    let bytes = fixture("release-1.0.tar.gz");
    for wrong in [
        commit_source(&"2".repeat(40), RELEASE_CONTENT),
        commit_source(RELEASE_TREE, &"3".repeat(64)),
    ] {
        let refused = check(&bytes, &wrong).expect_err("another content");
        assert!(
            matches!(&refused, Unverified::ContentNotPinned { tree, sha256, .. }
                if tree == RELEASE_TREE && sha256 == RELEASE_CONTENT),
            "{refused:?}"
        );
    }
    let mut changed = bytes;
    changed[0] ^= 1;
    let refused = check(&changed, &commit).expect_err("no archive");
    assert_eq!(
        atomos_error::said(&refused),
        "https://example.org/release-1.0.tar.gz: its content does not read: it is neither gzip \
         nor xz, the forms a forge's archive takes"
    );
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
        "unsigned:\n  reason: none published\n  announced: https://example.org/news\n",
    );
    let verified = verify(
        &unsigned,
        ("v1.0", &released()),
        &bytes,
        Evidence::default(),
        now,
    )
    .expect("unsigned");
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
        verify(&renamed, ("v1.0", &released()), &bytes, given, now),
        Err(Unverified::Disagrees { .. })
    ));
    assert!(matches!(
        verify(
            &listed,
            ("v1.0", &released()),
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
                ("v1.0", &released()),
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
            ("v1.0", &released()),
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
            ("v2.0", &released()),
            &bytes,
            presented(&object, &signer),
            now,
        ),
        "is not v2.0",
    );
    disagrees(
        verify(
            &tagged(&object, names[0]),
            ("v1.0", &released()),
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
            ("v1.0", &released()),
            &bytes,
            presented(bare, &signer),
            now,
        ),
        "no signature",
    );
    disagrees(
        verify(
            &tagged(&object, names[1]),
            ("v1.0", &released()),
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
            ("v1.0", &released()),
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
                ("v1.0", &released()),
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
                    ("v1.0", &released()),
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

/// The moment `text` writes.
fn moment(text: &str) -> Moment {
    Moment::try_from(text.to_owned()).expect("a moment")
}

/// Requirement: a recipe's release moment, every program of its build's
/// `SOURCE_DATE_EPOCH`, is the moment its project signed the release
/// (M24.7; Q-277 as amended by decision 0300): a recipe older than its
/// upstream release is refused, and so is one younger, in every signed
/// kind alike -- a list of checksums too (the coordinator's ruling of
/// 2026-12-24, 10:40: equality for every signed kind) -- and an unsigned
/// one stands on its citation. Technique: boundary value analysis, one
/// second either side of the signed moment, for each signed kind. Oracle:
/// the signature's creation time (RFC 9580 section 5.2.3.11), the instant
/// `make-fixtures.sh` fakes: [`SIGNED_AT`].
#[test]
fn a_recipe_dated_otherwise_than_its_project_s_signature_is_refused() {
    let now = SystemTime::now();
    let signer = fixture("signer.asc");
    for (file, how, evidence) in the_four_kinds() {
        let source = fixture_source(file, &how);
        let bytes = fixture(file);
        let given = Evidence {
            evidence: Some(&evidence),
            certificate: Some(&signer),
        };
        let at = |text| verify(&source, ("v1.0", &moment(text)), &bytes, given, now);
        assert!(at(SIGNED_AT).is_ok(), "{how}");
        let says = format!("and its signatures say {SIGNED_SECONDS}");
        disagrees(at("2026-12-23T03:43:50Z"), &says);
        disagrees(at("2026-12-23T03:43:52Z"), &says);
    }
    // An unsigned source has no signed moment: its recipe's stands on the
    // announcement it cites.
    let bytes = fixture("release-1.0.tar.gz");
    let unsigned = source_of(
        "release-1.0.tar.gz",
        &bytes,
        "unsigned:\n  reason: the project signs nothing\n  announced: https://example.org/news\n",
    );
    assert!(
        verify(
            &unsigned,
            ("v1.0", &moment("1970-01-01T00:00:00Z")),
            &bytes,
            Evidence::default(),
            now
        )
        .is_ok()
    );
}

/// Requirement: a list of checksums whose signature does not hold is
/// refused as the project's signature, before anything it names is taken.
/// Technique: error guessing -- one byte of the signed text changed.
/// Oracle: RFC 9580's clear-signed message: the signature covers the text.
#[test]
fn a_list_of_checksums_changed_after_its_signature_is_refused() {
    let signer = fixture("signer.asc");
    let (file, how, evidence) = the_four_kinds()
        .into_iter()
        .find(|(_, how, _)| how.starts_with("checksums:"))
        .expect("the checksums kind");
    let mut changed = evidence.clone();
    let at = changed
        .windows(b"release-1.0.tar.gz".len())
        .position(|window| window == b"release-1.0.tar.gz")
        .expect("the file named");
    changed[at] = b'R';
    let refused = verify(
        &fixture_source(file, &how),
        ("v1.0", &released()),
        &fixture(file),
        presented(&changed, &signer),
        SystemTime::now(),
    );
    assert!(
        matches!(&refused, Err(Unverified::Signature { url, .. }) if url.ends_with("the signed list of checksums")),
        "{refused:?}"
    );
}

/// A tar header block of the member `name`, of the type `flag`, `size`
/// bytes long, of the time `mtime` -- ustar, its checksum summed as POSIX
/// says.
fn header(name: &str, flag: u8, size: usize, mtime: i64) -> Vec<u8> {
    let mut block = vec![0_u8; 512];
    let mut put =
        |at: usize, text: &str| block[at..at + text.len()].copy_from_slice(text.as_bytes());
    put(0, name);
    put(100, "0000644");
    put(108, "0000000");
    put(116, "0000000");
    put(124, &format!("{size:011o}"));
    put(136, &format!("{mtime:011o}"));
    put(148, "        ");
    put(257, "ustar");
    put(263, "00");
    block[156] = flag;
    let sum: u32 = block.iter().map(|byte| u32::from(*byte)).sum();
    block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    block
}

/// `data` and the zeros that fill its last block.
fn padded(data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    out.resize(data.len().div_ceil(512) * 512, 0);
    out
}

/// A pax global header naming `commit`, of the time `mtime`.
fn global(commit: &str, mtime: i64) -> Vec<u8> {
    let record = format!("52 comment={commit}\n");
    let mut out = header("pax_global_header", b'g', record.len(), mtime);
    out.extend(padded(record.as_bytes()));
    out
}

/// A forge's archive of a tag as `git archive` makes it, gzip'd: a pax
/// global header naming `commit` (none where it is `None`), then a
/// directory and a file of the time `mtime`, and of `later` the file --
/// and between them, where `between` names one, a second global header,
/// which `git get-tar-commit-id` does not read.
fn forge_archive(
    commit: Option<&str>,
    (mtime, later): (i64, i64),
    between: Option<&str>,
) -> Vec<u8> {
    let mut tar = Vec::new();
    if let Some(commit) = commit {
        tar.extend(global(commit, mtime));
    }
    tar.extend(header("k3s/", b'5', 0, mtime));
    if let Some(other) = between {
        tar.extend(global(other, mtime));
    }
    tar.extend(header("k3s/go.mod", b'0', 2, later));
    tar.extend(padded(b"m\n"));
    tar.extend([0_u8; 1024]);
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    std::io::Write::write_all(&mut encoder, &tar).expect("written");
    encoder.finish().expect("compressed")
}

/// Requirement: a forge's archive of a tag whose source names the tag's
/// commit and its date is taken only where the archive says both -- its
/// pax global header the commit, every member the date -- so that a bump of
/// the pin that leaves either behind is refused (k3srecipe's review,
/// finding 2: the strings the link sets are taken from them). Technique:
/// equivalence partitioning with breakers of each. Oracle: `git archive`'s
/// output, as `git get-tar-commit-id` and `tar --full-time -tv` read
/// k3s v1.37.4+k3s1's archive (`comment=7543011…`, every member of
/// 2026-12-10T20:42:59Z).
#[test]
fn a_forge_s_archive_is_held_to_the_commit_and_date_its_source_names() {
    let commit = "7543011913203918f19d4049d8cc58ab42d67605";
    let date = 1_796_935_379;
    let named = format!(
        "revision: {commit}\ndate: 2026-12-10T20:42:59Z\nunsigned:\n  reason: none\n  announced: https://example.org/news\n"
    );
    let checked = |file: &[u8], how: &str| {
        verify(
            &source_of("k3s.tar.gz", file, how),
            ("v1", &moment("2026-12-10T20:42:59Z")),
            file,
            Evidence::default(),
            SystemTime::now(),
        )
    };
    let archive = forge_archive(Some(commit), (date, date), None);
    assert_eq!(
        checked(&archive, &named).map(|verified| verified.kind),
        Ok("unsigned")
    );
    // The commit is the first global header's, as `git get-tar-commit-id`
    // reads it.
    let other = "0123456789abcdef0123456789abcdef01234567";
    assert!(
        checked(
            &forge_archive(Some(commit), (date, date), Some(other)),
            &named
        )
        .is_ok()
    );
    // The date alone, or the commit alone, is held alone.
    assert!(
        checked(
            &forge_archive(Some(other), (date, date), None),
            "date: 2026-12-10T20:42:59Z\nunsigned:\n  reason: none\n  announced: https://example.org/news\n"
        )
        .is_ok()
    );
    assert!(
        checked(
            &forge_archive(Some(commit), (0, 1), None),
            &format!("revision: {commit}\nunsigned:\n  reason: none\n  announced: https://example.org/news\n")
        )
        .is_ok()
    );
    disagrees(
        checked(&forge_archive(Some(other), (date, date), None), &named),
        &format!("its archive names the commit {other}, and the recipe {commit}"),
    );
    disagrees(
        checked(&forge_archive(None, (date, date), None), &named),
        &format!("its archive names no commit, and the recipe {commit}"),
    );
    // A global header after the first member names no commit of the
    // archive's: `git get-tar-commit-id` reads the first header alone.
    disagrees(
        checked(&forge_archive(None, (date, date), Some(commit)), &named),
        &format!("its archive names no commit, and the recipe {commit}"),
    );
    disagrees(
        checked(&forge_archive(Some(commit), (date, date + 1), None), &named),
        "its member k3s/go.mod is of 1796935380 seconds since the epoch, and the recipe's date, \
         2026-12-10T20:42:59Z, of 1796935379",
    );
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    std::io::Write::write_all(&mut encoder, &[1_u8; 512]).expect("written");
    let no_tar = encoder.finish().expect("compressed");
    disagrees(checked(&no_tar, &named), "it is no tar archive: ");
    disagrees(checked(b"not compressed", &named), "neither xz nor gzip");
}
