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
use std::time::{Duration, SystemTime};

use atomos_engine::openpgp::Keyring;
use atomos_engine::release::{Evidence, NOTICE, Unverified, Verified, admit, verify};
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
        let verified = verify(&source, ("v1.0", Some(&released())), &bytes, given, now).expect(how);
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
                verify(&source, ("v1.0", Some(&released())), &bytes, wrong_key, now),
                Err(Unverified::Key { .. })
            ),
            "{how}"
        );
        // The wrong hash: a byte of the release changed.
        let mut changed = bytes.clone();
        changed[0] ^= 1;
        assert!(
            matches!(
                verify(&source, ("v1.0", Some(&released())), &changed, given, now),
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
                verify(&source, ("v1.0", Some(&released())), &bytes, missing, now),
                Err(Unverified::Missing { .. })
            ),
            "{how}"
        );
        let keyless = Evidence {
            certificate: None,
            ..given
        };
        assert!(matches!(
            verify(&source, ("v1.0", Some(&released())), &bytes, keyless, now),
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
            ("v1.0", Some(&released())),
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
            ("v1.0", Some(&released())),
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
        ("v1.0", Some(&released())),
        &bytes,
        presented(&evidence, &alone),
        now,
    )
    .expect("alone");
    assert_eq!(verified.signers, keyring.fingerprints());
}

/// Every key the line carries for a recipe or a finished release is that
/// source's pinned certificate alone, so that a recipe or a finished release
/// added with a key file that holds another is refused here, before any
/// release is verified against it. The cases: every source of the line, each
/// judged by its kind of authentication with no arm left to a wildcard, so
/// that a new kind must be judged here before it compiles; decided by each
/// source's own pin.
#[test]
fn every_key_the_line_carries_is_its_recipe_s_pinned_certificate_alone() {
    let mut recipes = atomos_base_line::recipes().expect("the line's recipes");
    recipes.extend(atomos_base_line::toolchain_recipes().expect("the toolchain's recipes"));
    let finished = atomos_base_line::finished().expect("the line's finished releases");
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
        let file = atomos_base_line::key(key.file.as_str()).expect("carried");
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
            ("v1.0", Some(&released())),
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
        ("v1.0", Some(&released())),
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
    let other =
        atomos_recipe::value::Https::try_from("https://example.org/other.tar.gz".to_owned())
            .expect("an address");
    renamed.url = atomos_recipe::value::HttpsFile::try_from(other).expect("names a file");
    let list = fixture("sha256sums.asc");
    let given = Evidence {
        evidence: Some(&list),
        certificate: Some(&signer),
    };
    assert!(matches!(
        verify(&renamed, ("v1.0", Some(&released())), &bytes, given, now),
        Err(Unverified::Disagrees { .. })
    ));
    assert!(matches!(
        verify(
            &listed,
            ("v1.0", Some(&released())),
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
            said(verify(
                &source,
                ("R_2_11_0", Some(&released)),
                bytes,
                given,
                now
            )),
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
                ("v1.0", Some(&released())),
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
            ("v1.0", Some(&released())),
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
            ("v2.0", Some(&released())),
            &bytes,
            presented(&object, &signer),
            now,
        ),
        "is not v2.0",
    );
    disagrees(
        verify(
            &tagged(&object, names[0]),
            ("v1.0", Some(&released())),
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
            ("v1.0", Some(&released())),
            &bytes,
            presented(bare, &signer),
            now,
        ),
        "no signature",
    );
    disagrees(
        verify(
            &tagged(&object, names[1]),
            ("v1.0", Some(&released())),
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
            ("v1.0", Some(&released())),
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
                ("v1.0", Some(&released())),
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
                    ("v1.0", Some(&released())),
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
/// 2026-12-24, 10:40: equality for every signed kind) -- an unsigned one
/// stands on its citation, and a release beside a recipe's own, which has
/// no moment of its own, is held to no date (M24.4). Technique: boundary
/// value analysis, one second either side of the signed moment, for each
/// signed kind. Oracle:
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
        let at = |text| verify(&source, ("v1.0", Some(&moment(text))), &bytes, given, now);
        assert!(at(SIGNED_AT).is_ok(), "{how}");
        let says = format!("and its signatures say {SIGNED_SECONDS}");
        disagrees(at("2026-12-23T03:43:50Z"), &says);
        disagrees(at("2026-12-23T03:43:52Z"), &says);
        // A release beside a recipe's own (GMP beside GCC) has no moment of
        // its own: held to its pin and its signature, and to no date.
        assert!(
            verify(&source, ("v1.0", None), &bytes, given, now).is_ok(),
            "{how}: beside"
        );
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
            ("v1.0", Some(&moment("1970-01-01T00:00:00Z"))),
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
        ("v1.0", Some(&released())),
        &fixture(file),
        presented(&changed, &signer),
        SystemTime::now(),
    );
    assert!(
        matches!(&refused, Err(Unverified::Signature { url, .. }) if url.ends_with("the signed list of checksums")),
        "{refused:?}"
    );
}

/// The key the fixtures are signed by, as the line carries a key.
const SIGNER: &[u8] = include_bytes!("fixtures/release/signer.asc");

/// The fixtures' signed tag object, as the line carries one.
const TAG_OBJECT: &[u8] = include_bytes!("fixtures/release/release-1.0.tag");

/// The fixture crate a cargo build compiles.
const CRATE: &[u8] = b"the fixture crate's bytes";

/// The line's keys and tags, as a build that carries the fixtures' has them.
fn fixtures_carried(name: &str) -> Option<&'static [u8]> {
    match name {
        "signer.asc" => Some(SIGNER),
        "release-1.0.tag" => Some(TAG_OBJECT),
        _ => None,
    }
}

/// A line that carries no key and no tag.
fn nothing_carried(_: &str) -> Option<&'static [u8]> {
    None
}

/// A recipe of the line (GMP's, with its outputs and check) given the
/// fixture's tag and moment, `source` as its release and `build` -- the
/// YAML of one build system -- as its build.
fn fixture_recipe(source: Source, build: &str) -> atomos_recipe::Recipe {
    let mut recipe = (atomos_base_line::recipes().expect("the line's recipes"))
        .into_iter()
        .find(|recipe| recipe.name.as_str() == "gmp")
        .expect("gmp");
    recipe.tag = atomos_yaml::read("v1.0").expect("a tag");
    recipe.released = released();
    recipe.source = source;
    recipe.build = atomos_yaml::read(build).expect("a build");
    recipe
}

/// What answers a fetch at each address of `answers`, and refuses any other
/// as its server would.
fn answering(
    answers: &std::collections::BTreeMap<String, Vec<u8>>,
    url: &str,
) -> Result<Vec<u8>, atomos_engine::upstream::Unfetched> {
    answers.get(url).cloned().ok_or_else(|| {
        atomos_engine::upstream::Unfetched::from(atomos_oci::fetch::Error::Refused {
            url: url.to_owned(),
            status: 404,
        })
    })
}

/// The fixtures' keys and tag carried, as the line carries its own.
const FIXTURES_CARRIED: atomos_engine::facility::Carried = atomos_engine::facility::Carried {
    keys: fixtures_carried,
    tags: fixtures_carried,
};

/// A build system that unpacks no release beside the recipe's own.
const ALONE: &str = "autotools:\n  switches: []\n";

/// Each fixture release and each kind's evidence, at its address.
fn kinds_answered() -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut answers = std::collections::BTreeMap::new();
    for (file, how, evidence) in the_four_kinds() {
        answers.insert(format!("https://example.org/{file}"), fixture(file));
        let at = how
            .lines()
            .find_map(|line| line.strip_prefix("  url: "))
            .map(str::to_owned);
        if let Some(at) = at {
            answers.insert(at, evidence);
        }
    }
    answers
}

/// A store of its own, in a directory removed with it.
fn fresh_store() -> (tempfile::TempDir, atomos_engine::store::Cache) {
    let directory = tempfile::tempdir().expect("a directory");
    let cache = atomos_engine::store::Cache::at(directory.path()).expect("a store");
    (directory, cache)
}

/// `recipe`'s releases, from `cache` or fetched from `answers`, verified
/// with what `carried` has.
fn releases_from(
    cache: &atomos_engine::store::Cache,
    recipe: &atomos_recipe::Recipe,
    carried: atomos_engine::facility::Carried,
    answers: &std::collections::BTreeMap<String, Vec<u8>>,
) -> Result<Vec<(String, Vec<u8>)>, atomos_modulekit::sandbox::Refusal> {
    let fetch = |url: &str, _: u64| answering(answers, url);
    atomos_engine::facility::releases(cache, (&fetch, &fetch), recipe, carried, SystemTime::now())
}

/// `recipe`'s releases, from a store of their own, refused with words that
/// say `says`.
fn refused_saying(
    recipe: &atomos_recipe::Recipe,
    carried: atomos_engine::facility::Carried,
    answers: &std::collections::BTreeMap<String, Vec<u8>>,
    says: &str,
) {
    let (_kept, cache) = fresh_store();
    let refused = releases_from(&cache, recipe, carried, answers).expect_err(says);
    assert!(refused.0.contains(says), "{says}: {}", refused.0);
}

/// Requirement: a recipe's build is handed its releases -- its own first,
/// then each release beside it -- each held to its pin and to its project's
/// word in each of the ways a project signs one, a release beside its
/// recipe's own to no date (M24.4; the facility's `releases`). Technique:
/// one positive per kind, with a release beside it signed over its
/// decompressed bytes. Oracle: the fixtures signed by gpg
/// (`make-fixtures.sh`).
#[test]
fn a_recipe_s_releases_come_its_own_first_then_those_beside_it() {
    let answers = kinds_answered();
    let beside = format!(
        "autotools:\n  beside:\n    - directory: other\n      licence:\n        expression: \
         MIT\n        verified_in: [\"COPYING:1\"]\n      source:\n        url: \
         https://example.org/release-1.0.tar.xz\n        sha256: {}\n        size: {}\n        \
         signature:\n          url: https://example.org/a.tar.sign\n          over: \
         decompressed\n          key:\n            file: signer.asc\n            sha256: {}\n      \
         verified_in: [\"README:1\"]\n",
        Sha256::of(&fixture("release-1.0.tar.xz")),
        fixture("release-1.0.tar.xz").len(),
        pin("signer.asc")
    );
    for (file, how, _) in the_four_kinds() {
        let recipe = fixture_recipe(fixture_source(file, &how), &beside);
        let (_kept, cache) = fresh_store();
        let had = releases_from(&cache, &recipe, FIXTURES_CARRIED, &answers)
            .unwrap_or_else(|refusal| panic!("{how}: {}", refusal.0));
        let names: Vec<&str> = had.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, [file, "release-1.0.tar.xz"], "{how}");
        assert_eq!(had[0].1, fixture(file), "{how}");
        assert_eq!(had[1].1, fixture("release-1.0.tar.xz"), "{how}");
    }
}

/// Requirement: a branch's commit is taken on its content and refused on
/// another; a release whose key or tag the line does not carry, or whose
/// evidence cannot be had, is refused before it is taken (M24.4; the
/// facility's `releases`). Technique: one positive and the breakers a line
/// can meet. Oracle: the fixtures, and the refusal's words.
#[test]
fn a_release_is_refused_where_its_word_cannot_be_had() {
    let answers = kinds_answered();
    let commit = fixture_recipe(commit_source(RELEASE_TREE, RELEASE_CONTENT), ALONE);
    let (_kept, cache) = fresh_store();
    let had =
        releases_from(&cache, &commit, FIXTURES_CARRIED, &answers).expect("the commit's content");
    assert_eq!(
        had,
        [(
            "release-1.0.tar.gz".to_owned(),
            fixture("release-1.0.tar.gz")
        )]
    );
    let unpinned = fixture_recipe(commit_source(RELEASE_TREE, &"0".repeat(64)), ALONE);
    refused_saying(
        &unpinned,
        FIXTURES_CARRIED,
        &answers,
        "and the recipe pins the tree",
    );

    let kinds = the_four_kinds();
    let (signed, tagged) = (&kinds[0], &kinds[3]);
    let signed = fixture_recipe(fixture_source(signed.0, &signed.1), ALONE);
    let tagged = fixture_recipe(fixture_source(tagged.0, &tagged.1), ALONE);
    let carrying_nothing = atomos_engine::facility::Carried {
        keys: nothing_carried,
        tags: nothing_carried,
    };
    refused_saying(
        &signed,
        carrying_nothing,
        &answers,
        "the line carries no key signer.asc",
    );
    let carrying_keys = atomos_engine::facility::Carried {
        keys: fixtures_carried,
        tags: nothing_carried,
    };
    refused_saying(
        &tagged,
        carrying_keys,
        &answers,
        "the line carries no tag release-1.0.tag",
    );
    let mut unsigned_answers = answers.clone();
    unsigned_answers.remove("https://example.org/a.asc");
    refused_saying(&signed, FIXTURES_CARRIED, &unsigned_answers, "404");
}

/// Requirement: each crate a cargo build compiles is handed after the
/// recipe's own release, held to the SHA-256 its release's `Cargo.lock`
/// records: fetched once, then from the store; one that is not the crate
/// locked, or cannot be had, is refused (M24.4; the facility's
/// `releases`). Technique: state transition (fetched, kept) and fault
/// injection. Oracle: the crate's bytes and the refusal's words.
#[test]
fn a_crate_is_held_to_its_lock_fetched_once() {
    let answers = kinds_answered();
    let unsigned = source_of(
        "release-1.0.tar.gz",
        &fixture("release-1.0.tar.gz"),
        "unsigned:\n  reason: the project signs nothing\n  announced: https://example.org/news\n",
    );
    let cargo = format!(
        "cargo:\n  directory: one\n  crates:\n    - name: one\n      version: 1.0.0\n      \
         sha256: {}\n",
        Sha256::of(CRATE)
    );
    let crated = fixture_recipe(unsigned, &cargo);
    let at = "https://static.crates.io/crates/one/one-1.0.0.crate";
    let mut crate_answers = answers.clone();
    crate_answers.insert(at.to_owned(), CRATE.to_vec());
    let (_kept, cache) = fresh_store();
    let had = releases_from(&cache, &crated, FIXTURES_CARRIED, &crate_answers).expect("the crate");
    assert_eq!(
        had.last(),
        Some(&("one-1.0.0.crate".to_owned(), CRATE.to_vec())),
        "after the recipe's own"
    );
    let had = releases_from(&cache, &crated, FIXTURES_CARRIED, &answers)
        .expect("kept, not fetched again");
    assert_eq!(had.last().map(|(_, bytes)| bytes.as_slice()), Some(CRATE));
    let mut other_answers = answers.clone();
    other_answers.insert(at.to_owned(), b"another crate".to_vec());
    refused_saying(
        &crated,
        FIXTURES_CARRIED,
        &other_answers,
        "its release's Cargo.lock records",
    );
    refused_saying(&crated, FIXTURES_CARRIED, &answers, "404");
}

/// A ustar header block for `name`, of the type `flag`, `size` bytes and
/// `mode`, owned by root as `git archive` writes it.
fn ustar_block(name: &[u8], flag: u8, size: u64, mode: u32) -> Vec<u8> {
    let mut block = vec![0u8; 512];
    block[..name.len()].copy_from_slice(name);
    block[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
    block[108..116].copy_from_slice(b"0000000\0");
    block[116..124].copy_from_slice(b"0000000\0");
    block[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    block[136..148].copy_from_slice(b"15030000000\0");
    block[156] = flag;
    block[257..265].copy_from_slice(b"ustar\x0000");
    block[148..156].fill(b' ');
    let sum: u32 = block.iter().map(|byte| u32::from(*byte)).sum();
    block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    block
}

/// A release as `git archive` writes it below `top/` -- a global header of
/// `global`'s records, a file, an executable of the mode `executable` and
/// a link -- as an uncompressed tar.
fn git_archive(global: &[&str], executable: u32) -> Vec<u8> {
    git_archive_with(global, executable, &[])
}

/// [`git_archive`], with `after_top` stored as the top directory's data:
/// blocks POSIX stores none of after a directory.
fn git_archive_with(global: &[&str], executable: u32, after_top: &[u8]) -> Vec<u8> {
    let mut records = Vec::new();
    for record in global {
        let length = record.len() + 4;
        assert!((10..100).contains(&length), "{record}");
        records.extend_from_slice(format!("{length} {record}\n").as_bytes());
    }
    let padded = |data: &[u8]| {
        let mut out = data.to_vec();
        out.resize(data.len().next_multiple_of(512), 0);
        out
    };
    let mut link = ustar_block(b"top/link", b'2', 0, 0o777);
    link[157..163].copy_from_slice(b"README");
    link[148..156].fill(b' ');
    let sum: u32 = link.iter().map(|byte| u32::from(*byte)).sum();
    link[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    [
        ustar_block(b"pax_global_header", b'g', records.len() as u64, 0o666),
        padded(&records),
        ustar_block(b"top/", b'5', after_top.len() as u64, 0o775),
        after_top.to_vec(),
        ustar_block(b"top/README", b'0', 6, 0o664),
        padded(b"hello\n"),
        ustar_block(b"top/configure", b'0', 10, executable),
        padded(b"#!/bin/sh\n"),
        link,
        vec![0; 1024],
    ]
    .concat()
}

/// `bytes` compressed by gzip, as a forge serves its archive.
fn gzipped(bytes: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(bytes).expect("written");
    encoder.finish().expect("compressed")
}

/// One file or link GNU tar laid: its path below the folder, whether it is
/// a link, its mode, and its bytes or its link's target. Directories are
/// left out, as a git tree keeps none of its own.
type Laid = (String, bool, u32, Vec<u8>);

/// What GNU tar, Debian's as an image installs it, lays of `tar` when it
/// extracts it as root -- of a user namespace of the test's own, with the
/// pinned environment laid over the machine's (decision 0077) -- as a
/// build that unpacked a release with it would.
fn laid_by_gnu_tar(tar: &[u8]) -> Vec<Laid> {
    use std::os::unix::fs::PermissionsExt as _;
    let place = common::directory("release-oracle");
    std::fs::write(place.path().join("release.tar"), tar).expect("written");
    let out = place.path().join("out");
    std::fs::create_dir(&out).expect("made");
    let environment = std::env::var_os(atomos_testkit::oracle::ENVIRONMENT)
        .map_or_default(std::path::PathBuf::from);
    assert!(
        environment.join("usr/bin/tar").is_file(),
        "/usr/bin/tar is not in the pinned environment {}",
        environment.display()
    );
    let script = format!(
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin; {}; exec \"$@\"",
        atomos_testkit::oracle::laid_over()
    );
    let bound = atomos_testkit::timeout::Timeout::Start
        .duration()
        .as_secs()
        .to_string();
    let output = atomos_testkit::run::command("unshare")
        .env_remove("TAR_OPTIONS")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--net",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "timeout",
            &bound,
            "sh",
            "-c",
            &script,
            "oracle",
            "tar",
            "-xf",
            "../release.tar",
        ])
        .current_dir(&out)
        .env("LC_ALL", "C.UTF-8")
        // The bound `timeout` is handed, past the testkit's strictest.
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .expect("unshare runs");
    assert!(
        output.status.success(),
        "GNU tar ended with {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let mut laid = Vec::new();
    let mut walked = vec![out.clone()];
    while let Some(at) = walked.pop() {
        for entry in std::fs::read_dir(&at).expect("listed") {
            let path = entry.expect("an entry").path();
            let metadata = std::fs::symlink_metadata(&path).expect("its metadata");
            let name = path
                .strip_prefix(&out)
                .expect("below")
                .to_string_lossy()
                .into_owned();
            let mode = metadata.permissions().mode() & 0o7777;
            if metadata.is_dir() {
                walked.push(path);
            } else if metadata.is_symlink() {
                let target = std::fs::read_link(&path).expect("a link");
                laid.push((
                    name,
                    true,
                    mode,
                    target.as_os_str().as_encoded_bytes().to_vec(),
                ));
            } else {
                laid.push((name, false, mode, std::fs::read(&path).expect("read")));
            }
        }
    }
    laid.sort();
    laid
}

/// The content atomos names of what GNU tar laid: its files written again
/// as `git archive` would write them, with git's comment.
fn content_of_laid(laid: &[Laid]) -> atomos_engine::content::Content {
    use atomos_archive::tar::{Format, Header, Writer};
    let mut writer = Writer::new(Vec::new(), Format::Pax);
    for (name, link, mode, held) in laid {
        let header = if *link {
            Header::symlink(name.as_bytes(), held)
        } else {
            Header {
                mode: *mode,
                ..Header::file(name.as_bytes(), held.len() as u64)
            }
        };
        writer.put(&header, &mut held.as_slice()).expect("written");
    }
    atomos_engine::content::content(&gzipped(&writer.finish().expect("finished")))
        .expect("what GNU tar laid reads as a release")
}

/// Verifies: REQ-SIGN-201. Technique: decision-table, differential. Oracle: reference.
///
/// What a release's content names is what an extractor lays, or the
/// archive is refused (block contentstrict): `git archive`'s own form is
/// laid by GNU tar as its content says, and of what is refused -- a global
/// header's `path` or `size`, a set-user-ID mode, a file only others may
/// run, data after a directory -- GNU tar lays other files than the content would name. Each form
/// goes through the real reader and through GNU tar, Debian's, extracting
/// as root.
#[test]
#[ignore = "an oracle: needs the pinned GNU tar, and unshare, and the mechanism stage runs it"]
fn gnu_tar_lays_a_release_as_its_content_names_it_or_it_is_refused() {
    use atomos_engine::content::{Error, content};
    let comment = "comment=21db70be62061aceded28ef1aa62606fde934463";
    // git's own: laid as named.
    let git = git_archive(&[comment], 0o775);
    let laid = laid_by_gnu_tar(&git);
    assert_eq!(
        content_of_laid(&laid),
        content(&gzipped(&git)).expect("git's own form")
    );
    // A global path: every member laid at it, one after another, the last
    // left -- the link where a file was named.
    let path = git_archive(&[comment, "path=top/elsewhere"], 0o775);
    assert_eq!(
        laid_by_gnu_tar(&path),
        [("top/elsewhere".to_owned(), true, 0o777, b"README".to_vec())]
    );
    assert!(
        matches!(
        content(&gzipped(&path)),
        Err(Error::Global(name, keyword)) if name == "pax_global_header" && keyword == "path"
        ),
        "{:?}",
        content(&gzipped(&path))
    );
    // A global size: each member's data taken as that many bytes.
    let size = git_archive(&[comment, "size=1"], 0o775);
    let laid = laid_by_gnu_tar(&size);
    let bytes = |name: &str| {
        laid.iter()
            .find(|(laid, ..)| laid == name)
            .map(|(.., held)| held.clone())
    };
    assert_eq!(
        (bytes("top/README"), bytes("top/configure")),
        (Some(b"h".to_vec()), Some(b"#".to_vec()))
    );
    assert!(
        matches!(
        content(&gzipped(&size)),
        Err(Error::Global(name, keyword)) if name == "pax_global_header" && keyword == "size"
        ),
        "{:?}",
        content(&gzipped(&size))
    );
    // A set-user-ID executable: laid set-user-ID.
    let setuid = git_archive(&[comment], 0o4775);
    let laid = laid_by_gnu_tar(&setuid);
    assert_eq!(
        laid.iter()
            .find(|(name, ..)| name == "top/configure")
            .map(|(_, _, mode, _)| *mode),
        Some(0o4775)
    );
    assert!(
        matches!(
            content(&gzipped(&setuid)),
            Err(Error::Mode(name, 0o4775)) if name == "top/configure"
        ),
        "{:?}",
        content(&gzipped(&setuid))
    );
    // A file only the group and others may run, a plain file to git: laid
    // executable by them.
    let others = git_archive(&[comment], 0o611);
    let laid = laid_by_gnu_tar(&others);
    assert_eq!(
        laid.iter()
            .find(|(name, ..)| name == "top/configure")
            .map(|(_, _, mode, _)| *mode),
        Some(0o611)
    );
    assert!(
        matches!(
            content(&gzipped(&others)),
            Err(Error::Mode(name, 0o611)) if name == "top/configure"
        ),
        "{:?}",
        content(&gzipped(&others))
    );
    // Data after the top directory, here a header of a file of its own:
    // laid by GNU tar, a block this reader skips.
    let evil = ustar_block(b"top/evil", b'0', 0, 0o664);
    let sized = git_archive_with(&[comment], 0o775, &evil);
    assert!(
        laid_by_gnu_tar(&sized).contains(&("top/evil".to_owned(), false, 0o664, Vec::new())),
        "{:?}",
        laid_by_gnu_tar(&sized)
    );
    assert!(
        matches!(
            content(&gzipped(&sized)),
            Err(Error::Sized(name, 512)) if name == "top/"
        ),
        "{:?}",
        content(&gzipped(&sized))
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
    let read = |file: &str| {
        std::fs::read(directory.join(file))
            .unwrap_or_else(|error| panic!("{file}: {}", atomos_error::said(&error)))
    };
    for release in atomos_base_line::finished().expect("the line's finished releases") {
        let source = &release.source;
        let evidence = match &source.authentication {
            Authentication::Signature { url, .. } | Authentication::Checksums { url, .. } => {
                Some(read(url.file().expect("an address that names a file")))
            }
            Authentication::Tag(tag) => Some(
                atomos_base_line::tag(tag.file.as_str())
                    .expect("carried")
                    .to_vec(),
            ),
            Authentication::Commit(_) | Authentication::Unsigned { .. } => None,
        };
        let certificate = source
            .authentication
            .key()
            .map(|key| atomos_base_line::key(key.file.as_str()).expect("carried"));
        let verified = verify(
            source,
            (release.tag.as_str(), Some(&release.released)),
            &read(source.url.file()),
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
        ("v1.0", Some(&signed_here())),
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
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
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
            ("v1.0", Some(&signed_here())),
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
