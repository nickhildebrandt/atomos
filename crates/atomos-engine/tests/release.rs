// SPDX-License-Identifier: Apache-2.0

//! The one verification of a release (`atomos_engine::release`), held to
//! releases signed in each of the ways a project signs one -- a detached
//! signature over the file or over it decompressed, a clear-signed list of
//! checksums, a signed git tag -- by gpg (`tests/fixtures/release/
//! make-fixtures.sh`), and to their breakers: the wrong key, the wrong hash,
//! a missing signature, evidence that says otherwise than the recipe, a
//! stream appended after the signed one.

mod common;

use std::time::{Duration, SystemTime};

use atomos_engine::openpgp::Keyring;
use atomos_engine::release::{Evidence, NOTICE, Unverified, Verified, admit, verify};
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
        // The signer's key does not end: nothing for the watch to name.
        assert_eq!(verified.ends, [None], "{how}");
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

/// Requirement: every key the line carries for a recipe or a finished
/// release is that source's pinned certificate alone, so that a recipe or a
/// finished release added with a key file that holds another is refused
/// here, before any release is verified against it. Technique: exhaustive
/// over the line, each source judged by its kind of authentication with no
/// arm left to a wildcard, so that a new kind must be judged here before it
/// compiles. Oracle: each source's own pin.
#[test]
fn every_key_the_line_carries_is_its_recipe_s_pinned_certificate_alone() {
    let mut recipes = atomos_recipe::line::recipes().expect("the line's recipes");
    recipes.extend(atomos_recipe::line::toolchain_recipes().expect("the toolchain's recipes"));
    let finished = atomos_recipe::line::finished().expect("the line's finished releases");
    // Every source a recipe builds from: its own, and each release unpacked
    // beside it (GCC's GMP, MPFR and MPC); and each finished release's.
    let sources = recipes
        .iter()
        .flat_map(|recipe| {
            std::iter::once(&recipe.source)
                .chain(recipe.build.beside().iter().map(|beside| &beside.source))
        })
        .chain(finished.iter().map(|release| &release.source));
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

/// Verifies: REQ-SIGN-193. Requirement: the watch is told when the key that
/// signed a release stops signing, from sixty days before its end (the corelibs
/// ruling of 2026-12-24, item 10): the last end of the keys that signed it, as
/// any of them makes a release taken; never for a key that does not end, nor
/// for an unsigned source. Technique: boundary values around the notice and the
/// end, and equivalence classes of the signers' ends. Oracle: the ruling's
/// sixty days.
#[test]
fn a_release_s_signing_key_is_named_from_sixty_days_before_it_ends() {
    let day: u64 = 86_400;
    let ends = 1_800_000_000;
    let at = |seconds: u64| SystemTime::UNIX_EPOCH + Duration::from_secs(seconds);
    let verified = |ends: Vec<Option<u64>>| Verified {
        kind: "signature",
        signers: ends.iter().map(|_| "A".repeat(40)).collect(),
        ends,
    };
    let one = verified(vec![Some(ends)]);
    let notice = ends - 60 * day;
    assert_eq!(NOTICE.as_secs(), 60 * day);
    assert_eq!(one.ending(at(notice - 1)), None);
    assert_eq!(one.ending(at(notice)), Some(at(ends)));
    assert_eq!(one.ending(at(ends + day)), Some(at(ends)), "and once ended");
    // The last of several, and none where one does not end.
    let two = verified(vec![Some(ends - 100 * day), Some(ends)]);
    assert_eq!(two.ending(at(notice - day)), None);
    assert_eq!(two.ending(at(notice)), Some(at(ends)));
    assert_eq!(verified(vec![Some(ends), None]).ending(at(ends)), None);
    assert_eq!(verified(Vec::new()).ending(at(ends)), None, "unsigned");
}

/// Verifies: REQ-SIGN-192, REQ-SIGN-194. Requirement: a release atomos has pinned stays
/// checkable once the key that signed it has ended -- its key judged at the
/// moment it signed -- while a release being pinned is admitted only by a
/// key that counts at the moment of the check (the corelibs ruling of
/// 2026-12-24, item 10). Technique: decision table of the two ways against
/// a check before and a check after the end of expat's key (2026-12-28
/// 19:31:59 UTC), with its real key and its real signature of 2.11.0 over
/// bytes that are not the release: the key trusted shows as a forgery, the
/// key refused as no signature that holds. Oracle: `gpgv`, which takes a
/// signature by a key expired since as good, and the ruling.
#[test]
fn a_pinned_release_outlives_its_key_and_a_new_one_is_admitted_by_a_key_that_counts() {
    let bytes = b"not the release";
    let key = common::fixture("openpgp", "expat-release-key.asc");
    let signature = common::fixture("openpgp", "expat-2.11.0.tar.xz.asc");
    let source: Source = atomos_yaml::read(&format!(
        "url: https://example.org/expat-2.11.0.tar.xz
sha256: {}
size: {}
signature:
  url: https://example.org/expat-2.11.0.tar.xz.asc
  over: file
  key:
    file: expat.asc
    sha256: 0c7c540cd80c8d7e79beb6a9e6090f818aa1d3cacbc94ff2cbff0540efd94d7b
",
        Sha256::of(bytes),
        bytes.len()
    ))
    .expect("a source");
    let given = Evidence {
        evidence: Some(&signature),
        certificate: Some(&key),
    };
    let released = moment("2026-11-23T17:57:48Z");
    let ends = 1_798_486_319;
    let at = |seconds: u64| SystemTime::UNIX_EPOCH + Duration::from_secs(seconds);
    let said = |result: Result<Verified, Unverified>| match result {
        Err(Unverified::Signature { why, .. }) => why,
        other => panic!("{other:?}"),
    };
    let trusted = "a signature that names the trusted key CB8DE70A90CFBF6C3BF5CC5696262ACFFBD3AEC6 \
                   and was not made by it";
    for now in [at(ends - 86_400), at(ends + 86_400)] {
        assert_eq!(
            said(verify(&source, ("R_2_11_0", &released), bytes, given, now)),
            trusted
        );
    }
    assert_eq!(
        said(admit(
            &source,
            ("R_2_11_0", &released),
            bytes,
            given,
            at(ends - 86_400)
        )),
        trusted
    );
    assert_eq!(
        said(admit(
            &source,
            ("R_2_11_0", &released),
            bytes,
            given,
            at(ends + 86_400)
        )),
        "no signature on it holds: CB8DE70A90CFBF6C3BF5CC5696262ACFFBD3AEC6: not a key the image \
         trusts to sign now"
    );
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
        // The refusal names where the moment is written, a recipe or a
        // finished release alike (kernelfirmware2's review, finding 4).
        disagrees(
            at("2026-12-23T03:43:52Z"),
            "its recipe or finished release says its project signed it at 2026-12-23T03:43:52Z (",
        );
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

/// Requirement: every finished release of the base line holds to its
/// pin and to its project's word at the moment it says it was released --
/// linux-firmware's signature over its tar made at its `released`, to the
/// second -- and an unsigned one to atomos's own pin (brief
/// kernelfirmware2, item 2). Technique: measurement over the pinned
/// releases and their evidence as their projects publish them, on a build
/// VM. Oracle: the one verifier; what it prints is read and recorded.
#[test]
#[ignore = "a measurement: run it with --ignored when a finished release is taken, ATOMOS_FIRMWARE_RELEASES naming the directory of its files and evidence"]
fn the_line_s_finished_releases_hold_to_their_projects_word_at_their_moments() {
    let directory = std::path::PathBuf::from(
        std::env::var_os("ATOMOS_FIRMWARE_RELEASES").expect("ATOMOS_FIRMWARE_RELEASES is set"),
    );
    let read = |url: &atomos_recipe::value::Https| {
        let file = url.file().expect("an address that names a file");
        std::fs::read(directory.join(file))
            .unwrap_or_else(|error| panic!("{file}: {}", atomos_error::said(&error)))
    };
    for release in atomos_recipe::line::finished().expect("the line's finished releases") {
        let source = &release.source;
        let evidence = match &source.authentication {
            Authentication::Signature { url, .. } | Authentication::Checksums { url, .. } => {
                Some(read(url))
            }
            Authentication::Tag(tag) => Some(
                atomos_recipe::line::tag(tag.file.as_str())
                    .expect("carried")
                    .to_vec(),
            ),
            Authentication::Commit(_) | Authentication::Unsigned { .. } => None,
        };
        let certificate = source
            .authentication
            .key()
            .map(|key| atomos_recipe::line::key(key.file.as_str()).expect("carried"));
        let verified = verify(
            source,
            (release.tag.as_str(), &release.released),
            &read(&source.url),
            Evidence {
                evidence: evidence.as_deref(),
                certificate,
            },
            SystemTime::now(),
        )
        .unwrap_or_else(|error| panic!("{}: {}", release.name, atomos_error::said(&error)));
        println!(
            "{} {}: {}, signed by [{}], released {} ({})",
            release.name,
            release.version,
            verified.kind,
            verified.signers.join(", "),
            release.released,
            release.released.seconds()
        );
    }
}
