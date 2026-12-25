// SPDX-License-Identifier: Apache-2.0

//! The one verification of a release (`atomos_engine::release`), held to
//! releases signed in each of the ways a project signs one -- a detached
//! signature over the file or over it decompressed, a clear-signed list of
//! checksums, a signed git tag -- by gpg (`tests/fixtures/release/
//! make-fixtures.sh`), and to their breakers: the wrong key, the wrong hash,
//! a missing signature, evidence that says otherwise than the recipe, a
//! stream appended after the signed one.

mod common;

use std::path::Path;
use std::time::SystemTime;

use atomos_engine::openpgp::Keyring;
use atomos_engine::release::{Evidence, Unverified, Verified, verify};
use atomos_recipe::source::{Authentication, Source};
use atomos_recipe::value::{Moment, Sha256};
use atomos_testkit::timeout::Timeout;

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

/// A release is taken only when it is the one pinned and its
/// project's signature over it holds, by the pinned key, in each of the
/// four ways a project authenticates one; the wrong key, the wrong hash and
/// a missing signature are each refused (brief: "a breaker per signature
/// kind"). The cases: one positive and three breakers per kind; decided by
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

/// A key file atomos carries holds the pinned certificate
/// alone; one that holds a second beside it is refused, naming the pins it
/// holds, so that the second never signs a release the recipe pins to the
/// first -- and the pinned one alone is taken, its primary the signer.
/// The case: the two certificates concatenated, a release signed by the
/// second; decided by OpenPGP signatures made by gpg (`make-fixtures.sh`)
/// and the fixture keys' pins.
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

/// Every key the line carries is its recipe's pinned
/// certificate alone, so that a recipe added with a key file that holds
/// another is refused here, before any release is verified against it.
/// The cases: every recipe of the line, each judged by its kind of
/// authentication with no arm left to a wildcard, so that a new kind must
/// be judged here before it compiles; decided by each recipe's own pin.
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

/// The evidence must say what the recipe says -- a list that
/// names the file, within the bound of evidence -- and an unsigned source
/// is taken on atomos's own pin alone, said so. The cases: a breaker per
/// field; decided by the recipe's pins.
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

/// A tag object is taken only as signed: one whose payload
/// changed after its signature is refused by the signature, one that is no
/// text before it is read (debianexit's addendum, item 4). The cases: a
/// breaker of each; decided by the signer's own signature over the payload.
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

/// A tag object must name the recipe's tag and commit and
/// carry a signature, and be the one pinned; a release signed decompressed
/// must decompress (debianexit's addendum, item 4). The cases: a breaker
/// per field; decided by the recipe's pins.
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

/// A release signed decompressed is read whole, every stream
/// of it, as tar's own decompression reads it: a stream appended after the
/// signed one is refused, never built unsigned (the review of M24.2).
/// The cases: a breaker per format, xz and gzip; decided by the xz and
/// gzip formats' concatenated streams (members), RFC 1952 section 2.2.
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

/// When a signature [`common::signer`] makes was made: a second after
/// its key ([`common::signer::KEY_MADE`]), the moment a recipe of a
/// release signed here says it was released at.
fn signed_here() -> Moment {
    moment("2020-09-13T12:26:41Z")
}

/// The byte a large release is made of, over and over: what it holds says
/// nothing to how much of it a check holds.
const UNIFORM: u8 = b'x';

/// How long the large release is, decompressed or not: 64 MiB, so that a
/// second copy of it stands far above the test binary's own resident
/// memory, and every gate hashes it in a moment.
const LARGE: usize = 64 << 20;

/// What makes this test binary the child that verifies the large release
/// and says how far its resident memory rose: the directory the parent
/// handed it the release's key, signature and form in.
const MEASURED: &str = "ATOMOS_ENGINE_RELEASE_MEASURED";

/// The test the child runs.
const MEASURING: &str = "a_large_release_is_verified_holding_no_second_copy_of_it";

/// A key made here, as a lone key packet, and its binary detached
/// signature over `length` bytes of [`UNIFORM`] ([`common::signer`]).
fn uniformly_signed(length: usize) -> (Vec<u8>, Vec<u8>) {
    common::signer::signed(&[], |digest| {
        let block = vec![UNIFORM; 1 << 20];
        for at in (0..length).step_by(block.len()) {
            digest
                .update(&block[..block.len().min(length - at)])
                .expect("fed");
        }
    })
}

/// [`LARGE`] bytes of [`UNIFORM`] as a project publishes them in `form`:
/// the file itself, or compressed, `gzip` or `xz` (the `xz` preset 1: a
/// dictionary of 1 MiB, its decoder's window), which it signs
/// decompressed.
fn uniform_file(form: &str) -> Vec<u8> {
    let mut uniform = std::io::Read::take(std::io::repeat(UNIFORM), LARGE as u64);
    match form {
        "gzip" => {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            std::io::copy(&mut uniform, &mut encoder).expect("compressed");
            encoder.finish().expect("compressed")
        }
        "xz" => {
            let mut encoder = liblzma::write::XzEncoder::new(Vec::new(), 1);
            std::io::copy(&mut uniform, &mut encoder).expect("compressed");
            encoder.finish().expect("compressed")
        }
        _ => vec![UNIFORM; LARGE],
    }
}

/// What a release in `form` ([`uniform_file`]) is signed over.
fn over(form: &str) -> &'static str {
    if form == "file" {
        "file"
    } else {
        "decompressed"
    }
}

/// A source of the release `file` made here, signed `over` the file or
/// decompressed by the key in `key`.
fn uniform_source(file: &[u8], over: &str, key: &[u8]) -> Source {
    let mut keyring = Keyring::default();
    keyring.read(key).expect("a key");
    let text = format!(
        "url: https://example.org/large.tar.gz\nsha256: {}\nsize: {}\nsignature:\n  url: \
         https://example.org/large.sig\n  over: {over}\n  key:\n    file: large.pgp\n    \
         sha256: {}\n",
        Sha256::of(file),
        file.len(),
        keyring.pins().remove(0)
    );
    atomos_yaml::read(&text).expect("a source")
}

/// What `/proc/self/status` says of this process's resident memory under
/// `field` -- `VmRSS` now, `VmHWM` at its peak -- in bytes.
fn resident(field: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("its status");
    let kib: u64 = status
        .lines()
        .find_map(|line| line.strip_prefix(field))
        .and_then(|value| value.trim().strip_suffix(" kB"))
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(|| panic!("{field} in kB:\n{status}"));
    kib << 10
}

/// The child's half: the large release in the form the parent wrote,
/// verified, and how far the resident memory rose over what it was before
/// the check -- its peak less its resident memory then -- written back.
fn measured(directory: &Path) {
    let read = |name: &str| std::fs::read(directory.join(name)).expect("handed");
    let (key, signature, form) = (read("key"), read("signature"), read("form"));
    let form = std::str::from_utf8(&form).expect("text");
    let file = uniform_file(form);
    let source = uniform_source(&file, over(form), &key);
    let before = resident("VmRSS:");
    let verified = verify(
        &source,
        ("v1.0", &signed_here()),
        &file,
        presented(&signature, &key),
        SystemTime::now(),
    );
    let peak = resident("VmHWM:");
    assert_eq!(verified.expect("verified").signers.len(), 1);
    std::fs::write(
        directory.join("grown"),
        peak.saturating_sub(before).to_string(),
    )
    .expect("written");
}

/// How far the resident memory of a child of this test rose verifying the
/// large release published in `form` ([`uniform_file`]), signed by the key
/// in `key` with `signature`.
fn risen(key: &[u8], signature: &[u8], form: &str) -> u64 {
    let directory = tempfile::Builder::new()
        .prefix("atomos-engine-release-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    for (name, bytes) in [
        ("key", key),
        ("signature", signature),
        ("form", form.as_bytes()),
    ] {
        std::fs::write(directory.path().join(name), bytes).expect("written");
    }
    let output = atomos_testkit::run::Run::new(std::env::current_exe().expect("this test"))
        .args(["--exact", MEASURING, "--test-threads=1"])
        .env(MEASURED, directory.path())
        .timeout(Timeout::Start)
        .stderr_to_stdout()
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    std::fs::read_to_string(directory.path().join("grown"))
        .expect("its rise")
        .parse()
        .expect("a number")
}

/// Requirement: a release's file, and a release signed decompressed --
/// gzip or xz -- is verified holding no second copy of what is signed: a
/// source of hundreds of megabytes, up to the 4 GiB a release decompresses
/// to, costs the check no more memory than its parts and the decoder's
/// window (roadmap M4.158).
/// Technique: measurement in a child of its own, whose resident memory no
/// other test shares; the shape held at 64 MiB, the bound an eighth of it
/// (measured at 1 GiB in measurement 0375). Oracle: the kernel's count of
/// the child's resident memory (`VmRSS`, `VmHWM`, proc(5)), the signature
/// made here as RFC 9580 says a signer makes one.
#[test]
fn a_large_release_is_verified_holding_no_second_copy_of_it() {
    if let Some(directory) = std::env::var_os(MEASURED) {
        measured(Path::new(&directory));
        return;
    }
    let (key, signature) = uniformly_signed(LARGE);
    let rises: Vec<(&str, u64)> = ["file", "gzip", "xz"]
        .into_iter()
        .map(|form| (form, risen(&key, &signature, form)))
        .collect();
    for (form, rise) in &rises {
        eprintln!(
            "{LARGE} bytes published as {form}, signed over the {}: resident memory rose {rise} \
             bytes",
            over(form)
        );
    }
    assert!(
        rises.iter().all(|(_, rise)| *rise < (LARGE / 8) as u64),
        "verifying {LARGE} bytes raised the resident memory past an eighth of them: {rises:?} \
         (the form published, the bytes risen)"
    );
}

/// A compression of bytes into one stream of a format.
type Compressing = fn(&[u8]) -> Vec<u8>;

/// `bytes` gzip-compressed, one member.
fn gzipped(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    std::io::Write::write_all(&mut encoder, bytes).expect("compressed");
    encoder.finish().expect("compressed")
}

/// `bytes` xz-compressed, one stream.
fn xzed(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = liblzma::write::XzEncoder::new(Vec::new(), 1);
    std::io::Write::write_all(&mut encoder, bytes).expect("compressed");
    encoder.finish().expect("compressed")
}

/// Requirement: what a release signed decompressed decompresses to is
/// trusted on the verdict over all of it and nothing sooner: its bytes go
/// to the check alone as they come, so one whose last decompressed byte
/// differs is refused as not signed, and one whose stream breaks off is
/// refused as not decompressing -- in either format, and neither verdict
/// hands a byte of it out (the coordinator's ruling on M4.158, 2026-12-25,
/// condition 2). Technique: a breaker in the last part, and a stream cut
/// in half. Oracle: the signature made here over the bytes as they were.
#[test]
fn a_release_signed_decompressed_whose_last_part_differs_or_whose_stream_breaks_off_is_refused() {
    let length = 1 << 20;
    let (key, signature) = uniformly_signed(length);
    let release = vec![UNIFORM; length];
    let mut last_changed = release.clone();
    last_changed[length - 1] ^= 1;
    let verified = |file: &[u8]| {
        verify(
            &uniform_source(file, "decompressed", &key),
            ("v1.0", &signed_here()),
            file,
            presented(&signature, &key),
            SystemTime::now(),
        )
    };
    let formats: [Compressing; 2] = [gzipped, xzed];
    for compressed in formats {
        let file = compressed(&release);
        assert_eq!(verified(&file).expect("signed").signers.len(), 1);
        assert!(matches!(
            verified(&compressed(&last_changed)),
            Err(Unverified::Signature { .. })
        ));
        disagrees(
            verified(&file[..file.len() / 2]),
            "it does not decompress: ",
        );
    }
}
