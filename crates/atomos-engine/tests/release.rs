// SPDX-License-Identifier: Apache-2.0

//! The one verification of a release (`atomos_engine::release`), held to
//! releases signed in each of the ways a project signs one -- a detached
//! signature over the file or over it decompressed, a clear-signed list of
//! checksums, a signed git tag -- by gpg (`tests/fixtures/release/
//! make-fixtures.sh`), and to their breakers: the wrong key, the wrong hash,
//! a missing signature, evidence that says otherwise than the recipe, a
//! stream appended after the signed one.

mod common;

use std::fmt::Write as _;
use std::path::Path;
use std::time::{Duration, SystemTime};

use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_methods::{Gzip, Xz};
use atomos_engine::openpgp::Keyring;
use atomos_engine::release::{Evidence, NOTICE, Unverified, Verified, admit, verify};
use atomos_recipe::source::{Authentication, Source};
use atomos_recipe::value::{Moment, Sha256};
use atomos_testkit::timeout::Timeout;

use common::tar::{TIME, gzipped, padded, ustar_block};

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

/// Requirement: every key the line carries for a recipe or a finished
/// release is that source's pinned certificate alone, so that a recipe or a
/// finished release added with a key file that holds another is refused
/// here, before any release is verified against it; a
/// recipe whose project signs nothing (k3s) carries none. Technique: exhaustive
/// over the line, each source judged by its kind of authentication with no
/// arm left to a wildcard, so that a new kind must be judged here before it
/// compiles. Oracle: each source's own pin.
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

/// Verifies: M24.14, 0300. Technique: partition. Oracle: observation; the
/// project's own signature, which `git verify-tag` took by the same key
/// when the source was pinned (2027-01-02: GOODSIG, and VALIDSIG by the
/// fingerprint below).
/// OpenZFS's tag, which the line carries -- the one foreign release
/// compiled into images, built from its signed tag rather than its maker's
/// tarball (brief zfsfromtag) -- is signed by the key its recipe pins, at
/// the moment the recipe says it was released, and names the recipe's tag
/// and commit; held to the key of another signed tag of the line
/// (systemd's) it is refused by its signature, and a file other than the
/// one its source pins is refused before the tag is read. The tag object
/// is verified without its archive, a stand-in file pinned in its place.
#[test]
fn openzfs_s_tag_is_signed_by_its_pinned_key_at_its_moment() {
    let now = SystemTime::now();
    let line = the_line();
    let tagged = |name: &str| {
        let recipe = (line.iter())
            .find(|recipe| recipe.name.as_str() == name)
            .unwrap_or_else(|| panic!("{name} is a recipe of the line"));
        match &recipe.source.authentication {
            Authentication::Tag(tag) => (recipe, tag),
            other => panic!("{name} is built from its signed tag, not {other:?}"),
        }
    };
    let (recipe, tag) = tagged("openzfs");
    let (_, other) = tagged("systemd");
    let carried = |tag: &atomos_recipe::source::Tag| {
        (
            atomos_base_line::tag(tag.file.as_str()).expect("the tag object is carried"),
            atomos_base_line::key(tag.key.file.as_str()).expect("the key is carried"),
        )
    };
    let (object, key) = carried(tag);
    let stand_in: &[u8] = b"a file pinned in the archive's place";
    let mut source = recipe.source.clone();
    source.pin = atomos_recipe::source::Pin::File {
        sha256: Sha256::of(stand_in),
        size: u64::try_from(stand_in.len()).expect("a length"),
    };
    let asked = (recipe.tag.as_str(), Some(&recipe.released));
    let verified = verify(&source, asked, stand_in, presented(object, key), now)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(verified.kind, "tag");
    assert_eq!(
        verified.signers,
        ["4F3BA9AB6D1F8D683DC2DFB56AD860EED4598027".to_owned()]
    );
    // systemd's key, pinned in its place: a key the line trusts, which
    // signed another project's tag and not this one.
    assert_ne!(other.key.file, tag.key.file);
    let mut foreign = source.clone();
    if let Authentication::Tag(held) = &mut foreign.authentication {
        held.key = other.key.clone();
    }
    let (_, other_key) = carried(other);
    assert!(
        matches!(
            verify(&foreign, asked, stand_in, presented(object, other_key), now),
            Err(Unverified::Signature { .. })
        ),
        "its tag held to {}",
        other.key.file
    );
    // Its own source, whose pin is the forge's archive: the stand-in is
    // another file.
    assert!(matches!(
        verify(&recipe.source, asked, stand_in, presented(object, key), now),
        Err(Unverified::NotPinned { .. })
    ));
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
        "https://example.org/release-1.0.tar.gz: its content does not read: it is compressed in \
         no form read here, of those a release's archive takes: gzip, xz and bzip2"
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

/// Requirement: a tag object must name the recipe's tag and commit and
/// carry a signature, and be the one pinned, by its bytes and by the name
/// git gives it, of which its release's `swh:1:rel:` identifier is made
/// (brief zfsfromtag, the coordinator's ruling of 2027-01-02 05:18); a
/// release signed decompressed must decompress (debianexit's addendum,
/// item 4). Technique: breakers per field. Oracle: the recipe's pins.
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
    // The object pinned and signed, the recipe naming another object of
    // git's by it: the name its release's identifier is made of.
    let misnamed = fixture_source(
        "release-1.0.tar.gz",
        &format!(
            "tag:\n  file: t.tag\n  sha256: {}\n  object: {}\n  commit: {}\n  tree: {}\n  key:\n    file: signer.asc\n    sha256: PIN\n",
            Sha256::of(&object),
            "a".repeat(40),
            names[1],
            names[2]
        ),
    );
    disagrees(
        verify(
            &misnamed,
            ("v1.0", Some(&released())),
            &bytes,
            presented(&object, &signer),
            now,
        ),
        &format!(
            "is git's object {}, and the recipe names {}",
            names[0],
            "a".repeat(40)
        ),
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
    let mut xz = Encoder::new(Encoding::Xz(Xz::preset(6)), Vec::new()).expect("an encoder");
    std::io::Write::write_all(&mut xz, b"unsigned").expect("compressed");
    let mut gz = Encoder::new(Encoding::Gzip(Gzip(6)), Vec::new()).expect("an encoder");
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

/// No file of differences to a second holder: the fixtures' recipes have
/// tags or no tree.
fn no_differences(_: &str) -> Option<&'static str> {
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
    // A release's file names its tag's tree -- the fixtures' none, and why;
    // a tag's own archive names none.
    recipe.tag_tree = atomos_recipe::named_where_a_file(&source, None)
        .is_err()
        .then(|| atomos_recipe::tag_tree::TagTree::Absent {
            reason: FIXTURES_TREE.to_owned(),
        });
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
    holders: no_differences,
};

/// A build system that unpacks no release beside the recipe's own.
const ALONE: &str = "autotools:\n  switches: []\n";

/// Why the fixtures' recipe names no tag's tree for a release's file.
const FIXTURES_TREE: &str = "the fixtures' project keeps no git";

/// A build system that unpacks the fixtures' release signed over its
/// decompressed bytes beside the recipe's own, its `tag_tree` the YAML
/// `tag_tree` says -- each line below the key, as it is written at the top
/// of a recipe -- or none where it is empty.
fn built_with_a_release_beside(tag_tree: &str) -> String {
    let mut written = String::new();
    if !tag_tree.is_empty() {
        written.push_str("      tag_tree:\n");
        for line in tag_tree.lines() {
            let _ = writeln!(written, "        {line}");
        }
    }
    let tag_tree = written;
    format!(
        "autotools:\n  beside:\n    - directory: other\n      licence:\n        expression: \
         MIT\n        verified_in: [\"COPYING:1\"]\n      source:\n        url: \
         https://example.org/release-1.0.tar.xz\n        sha256: {}\n        size: {}\n        \
         signature:\n          url: https://example.org/a.tar.sign\n          over: \
         decompressed\n          key:\n            file: signer.asc\n            sha256: {}\n      \
         verified_in: [\"README:1\"]\n{tag_tree}",
        Sha256::of(&fixture("release-1.0.tar.xz")),
        fixture("release-1.0.tar.xz").len(),
        pin("signer.asc")
    )
}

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
) -> Result<atomos_engine::facility::Released, atomos_modulekit::sandbox::Refusal> {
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
    let beside = built_with_a_release_beside(&format!("absent: {FIXTURES_TREE}"));
    for (file, how, _) in the_four_kinds() {
        let recipe = fixture_recipe(fixture_source(file, &how), &beside);
        let (_kept, cache) = fresh_store();
        let had = releases_from(&cache, &recipe, FIXTURES_CARRIED, &answers)
            .unwrap_or_else(|refusal| panic!("{how}: {}", refusal.0))
            .files;
        let names: Vec<&str> = had.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, [file, "release-1.0.tar.xz"], "{how}");
        assert_eq!(had[0].1, fixture(file), "{how}");
        assert_eq!(had[1].1, fixture("release-1.0.tar.xz"), "{how}");
    }
}

/// The fixtures' key of a second holder, and its file of differences,
/// as the line carries its own (`tests/fixtures/holder`).
fn holder_carried(name: &str) -> Option<&'static [u8]> {
    (name == "holder.asc").then_some(include_bytes!("fixtures/holder/holder.asc").as_slice())
}

/// The fixtures' file of differences, `x.tsv`, which `tests/holder.rs`
/// holds to what the two archives make.
fn holder_differences(name: &str) -> Option<&'static str> {
    (name == "x.tsv").then_some(include_str!("fixtures/holder/x.tsv"))
}

/// Verifies: M24.86. Technique: one positive, cold and warm, then a
/// breaker for each thing the line carries or the facility fetches: no
/// file of differences, no key, no description. Oracle: the fixtures signed
/// by gpg (`tests/fixtures/holder/make-fixtures.sh`).
/// A release whose project keeps no repository comes to its build held to
/// its second holder, its record saying so; the holder's archive is kept
/// in the source store once it held to the description, so that the next
/// build fetches neither; what is not carried or not had refuses it,
/// saying which.
#[test]
fn a_release_without_a_repository_comes_held_to_its_second_holder() {
    let holder = |name: &str| common::fixture("holder", name);
    let release = holder("x-1.0.tar.gz");
    let mut recipe = fixture_recipe(
        source_of(
            "x-1.0.tar.gz",
            &release,
            "unsigned:\n  reason: the project signs nothing\n  announced: https://example.org/news\n",
        ),
        ALONE,
    );
    let mut keyring = Keyring::default();
    keyring.read(&holder("holder.asc")).expect("a key");
    recipe.tag_tree = Some(
        atomos_yaml::read(&format!(
            "no_repository:\n  page: https://example.org/download.html\n  read: 2026-12-31\n\
             holder:\n  description: https://example.org/x_1.0+dfsg-1.dsc\n  key: {{file: \
             holder.asc, sha256: {}}}\n  archive: https://example.org/x_1.0+dfsg.orig.tar.xz\n  \
             sha256: {}\n  differences: x.tsv\n",
            keyring.pins().remove(0),
            Sha256::of(&holder("x_1.0+dfsg.orig.tar.xz"))
        ))
        .expect("a tag's tree"),
    );
    let mut answers = std::collections::BTreeMap::new();
    for name in ["x-1.0.tar.gz", "x_1.0+dfsg-1.dsc", "x_1.0+dfsg.orig.tar.xz"] {
        answers.insert(format!("https://example.org/{name}"), holder(name));
    }
    let carried = atomos_engine::facility::Carried {
        keys: holder_carried,
        tags: nothing_carried,
        holders: holder_differences,
    };
    let (_kept, cache) = fresh_store();
    let cold = releases_from(&cache, &recipe, carried, &answers).expect("held");
    let [(name, atomos_engine::tagged::Record::Holder(record))] = &cold.tagged[..] else {
        panic!("{:?}", cold.tagged);
    };
    assert_eq!(name, "x-1.0.tar.gz");
    assert_eq!(record.counted, (1, 2, 1));
    // Warm: the archive comes from the store, and no description is read.
    let mut stored = answers.clone();
    stored.remove("https://example.org/x_1.0+dfsg.orig.tar.xz");
    stored.remove("https://example.org/x_1.0+dfsg-1.dsc");
    let warm = releases_from(&cache, &recipe, carried, &stored).expect("held warm");
    assert_eq!(warm, cold);
    refused_saying(
        &recipe,
        atomos_engine::facility::Carried {
            holders: no_differences,
            ..carried
        },
        &answers,
        "the line carries no file of differences x.tsv",
    );
    refused_saying(
        &recipe,
        atomos_engine::facility::Carried {
            keys: nothing_carried,
            ..carried
        },
        &answers,
        "the line carries no key holder.asc",
    );
    answers.remove("https://example.org/x_1.0+dfsg-1.dsc");
    refused_saying(
        &recipe,
        carried,
        &answers,
        "its second holder's https://example.org/x_1.0+dfsg-1.dsc",
    );
}

/// Verifies: M24.86. Technique: partition. Oracle: specification.
/// A release beside a recipe's own is held to its tag's tree as the own
/// one is, before the build: one its tree accounts for held and said under
/// its file's name; one with a file its recipe does not account for
/// refused, naming the release and the file; one whose recipe -- made
/// otherwise than read -- names no tree refused.
#[test]
fn a_release_beside_a_recipe_s_own_is_held_to_its_tag_s_tree_before_the_build() {
    let kinds = the_four_kinds();
    let with = |tag_tree: &str| {
        fixture_recipe(
            fixture_source(kinds[0].0, &kinds[0].1),
            &built_with_a_release_beside(tag_tree),
        )
    };
    let mut answers = kinds_answered();
    answers.insert(EXPORT_URL.to_owned(), fixture("release-1.0.tar.gz"));
    let held = with(&tag_tree_written(
        EXPORT_URL,
        &fixture("release-1.0.tar.gz"),
        "",
    ));
    let (_kept, cache) = fresh_store();
    let said = records(&releases_from(&cache, &held, FIXTURES_CARRIED, &answers).expect("held"));
    assert_eq!(
        said[0],
        (
            "release-1.0.tar.gz".to_owned(),
            format!("no tag's tree: {FIXTURES_TREE}\n")
        )
    );
    assert_eq!(said[1].0, "release-1.0.tar.xz");
    assert!(
        said[1]
            .1
            .starts_with(&format!("tree swh:1:dir:{RELEASE_TREE}\n")),
        "{said:?}"
    );

    // Its tag's tree holds README with other bytes, which nothing accounts
    // for.
    answers.insert(EXPORT_URL.to_owned(), gzipped(&git_archive(&[], 0o755)));
    let unaccounted = with(&tag_tree_written(
        EXPORT_URL,
        &gzipped(&git_archive(&[], 0o755)),
        "",
    ));
    refused_saying(
        &unaccounted,
        FIXTURES_CARRIED,
        &answers,
        "https://example.org/release-1.0.tar.xz: the release changes README, against its tag's \
         tree, and its recipe accounts for none of them",
    );
    refused_saying(
        &with(""),
        FIXTURES_CARRIED,
        &answers,
        "https://example.org/release-1.0.tar.xz: a source that is a release's file names its \
         tag's tree (tag_tree)",
    );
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
        had.files,
        [(
            "release-1.0.tar.gz".to_owned(),
            fixture("release-1.0.tar.gz")
        )]
    );
    // Kept in the source store by its content: the next build fetches
    // nothing, and holds what was kept to the pin all the same.
    let again = releases_from(
        &cache,
        &commit,
        FIXTURES_CARRIED,
        &std::collections::BTreeMap::new(),
    )
    .expect("kept, not fetched again");
    assert_eq!(again.files, had.files);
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
        holders: no_differences,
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
        holders: no_differences,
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

/// The manifest the fixture crate's repository holds at its tag, which
/// `cargo package` keeps as `Cargo.toml.orig`.
const CRATE_MANIFEST: &[u8] = b"[package]\nname = \"one\"\nversion = \"1.0.0\"\n";

/// The manifest `cargo package` rewrote from [`CRATE_MANIFEST`].
const CRATE_REWRITTEN: &[u8] = b"# generated by cargo\n[package]\nname = \"one\"\n";

/// Where the fixture crate's tag's export is fetched.
const CRATE_EXPORT_URL: &str = "https://example.org/one-v1.0.0.tar.gz";

/// Where crates.io serves the fixture crate.
const CRATE_URL: &str = "https://static.crates.io/crates/one/one-1.0.0.crate";

/// `members` -- each a path, its bytes and its mode -- as a gzip'd tar below
/// `top/`, as a forge's export and crates.io's crate both are.
fn tarred(top: &str, members: &[(&str, &[u8], u32)]) -> Vec<u8> {
    use std::io::Write as _;
    let mut writer = atomos_archive::tar::Writer::new(Vec::new(), atomos_archive::tar::Format::Pax);
    for (path, bytes, mode) in members {
        let name = format!("{top}/{path}");
        let header = atomos_archive::tar::Header {
            mode: *mode,
            ..atomos_archive::tar::Header::file(name.as_bytes(), bytes.len() as u64)
        };
        writer.put(&header, &mut &bytes[..]).expect("written");
    }
    let tar = writer.finish().expect("finished");
    let mut encoder = Encoder::new(Encoding::Gzip(Gzip(6)), Vec::new()).expect("an encoder");
    encoder.write_all(&tar).expect("compressed");
    encoder.finish().expect("finished")
}

/// The fixture crate's repository at its tag, exported.
fn crate_export() -> Vec<u8> {
    tarred(
        "one-v1.0.0",
        &[
            ("Cargo.toml", CRATE_MANIFEST, 0o644),
            ("build.rs", b"fn main() {}\n", 0o644),
            ("src/lib.rs", b"pub fn one() {}\n", 0o644),
        ],
    )
}

/// What `cargo package` made of the fixture crate's tree, its build script
/// `build` -- the tree's, or one a publisher changed.
fn packaged_crate(build: &[u8]) -> Vec<u8> {
    let vcs_info = format!(
        "{{\"git\": {{\"sha1\": \"{}\"}}, \"path_in_vcs\": \"\"}}",
        "b".repeat(40)
    );
    tarred(
        "one-1.0.0",
        &[
            (".cargo_vcs_info.json", vcs_info.as_bytes(), 0o644),
            ("Cargo.toml", CRATE_REWRITTEN, 0o644),
            ("Cargo.toml.orig", CRATE_MANIFEST, 0o644),
            ("build.rs", build, 0o644),
            ("src/lib.rs", b"pub fn one() {}\n", 0o644),
        ],
    )
}

/// A cargo build compiling the fixture crate `crated`, as its release's
/// lock records it, held to its tag's tree [`crate_export`].
fn compiling(crated: &[u8]) -> String {
    let content = atomos_engine::content::content(&crate_export()).expect("an export");
    format!(
        "cargo:\n  directory: one\n  crates:\n    - name: one\n      version: 1.0.0\n      \
         sha256: {}\n      tag: v1.0.0\n      tag_tree:\n        object: {}\n        commit: {}\n        \
         tree: {tree}\n        export_tree: {tree}\n        url: {CRATE_EXPORT_URL}\n        \
         content: {}\n        trusted:\n          - why: rewritten by cargo package\n            \
         row: M24.116\n            files:\n              - {{path: Cargo.toml, sha256: {}}}\n",
        Sha256::of(crated),
        "a".repeat(40),
        "b".repeat(40),
        atomos_hexadecimal::encode(content.sha256),
        Sha256::of(CRATE_REWRITTEN),
        tree = atomos_hexadecimal::encode(content.tree),
    )
}

/// Requirement: each crate a cargo build compiles is handed after the
/// recipe's own release, held to the SHA-256 its release's `Cargo.lock`
/// records and then to its repository's tree at its release tag, with
/// cargo's rules (attack-r52-1; M24.116, M24.86; the facility's
/// `releases`): its record kept beside the release's, under the crate's
/// file's name; the crate and its tag's export fetched once, then from the
/// store; an upload a publisher changed after its commit -- named by its
/// own SHA-256, as an upstream lock records a poisoned upload -- refused
/// before the build is handed it, naming the file; a crate that is not the
/// one locked, or that cannot be had, or whose tree cannot be had,
/// refused. Technique: state transition (fetched, kept) and fault
/// injection, attack-r52's probe as a breaker. Oracle: the crate's bytes,
/// `tagged::held`'s record and the refusals' words.
#[test]
fn a_crate_is_held_to_its_lock_and_its_tag_s_tree_and_fetched_once() {
    let answers = kinds_answered();
    let unsigned = source_of(
        "release-1.0.tar.gz",
        &fixture("release-1.0.tar.gz"),
        "unsigned:\n  reason: the project signs nothing\n  announced: https://example.org/news\n",
    );
    let crated = packaged_crate(b"fn main() {}\n");
    let recipe = fixture_recipe(unsigned.clone(), &compiling(&crated));
    let mut crate_answers = answers.clone();
    crate_answers.insert(CRATE_URL.to_owned(), crated.clone());
    crate_answers.insert(CRATE_EXPORT_URL.to_owned(), crate_export());
    let (_kept, cache) = fresh_store();
    let had = releases_from(&cache, &recipe, FIXTURES_CARRIED, &crate_answers).expect("the crate");
    assert_eq!(
        had.files.last(),
        Some(&("one-1.0.0.crate".to_owned(), crated.clone())),
        "after the recipe's own"
    );
    let said = records(&had);
    assert_eq!(said.len(), 2, "{said:?}");
    assert_eq!(said[0].0, "release-1.0.tar.gz");
    assert_eq!(said[1].0, "one-1.0.0.crate");
    let tree = atomos_hexadecimal::encode(
        atomos_engine::content::content(&crate_export())
            .expect("an export")
            .tree,
    );
    assert_eq!(
        said[1].1,
        format!(
            "tree swh:1:dir:{tree}\nexport's tree {tree}\nrelease swh:1:rel:{}\nadds \
             .cargo_vcs_info.json: written by cargo package, naming the commit {}, the one \
             pinned\nchanges Cargo.toml: trusted by its SHA-256 until row M24.116 regenerates \
             it, rewritten by cargo package\nadds Cargo.toml.orig: the tree's Cargo.toml, kept \
             by cargo package byte for byte\n",
            "a".repeat(40),
            "b".repeat(40)
        )
    );
    // Warm: neither the crate nor its tag's export is fetched again.
    let warm = releases_from(&cache, &recipe, FIXTURES_CARRIED, &answers).expect("kept");
    assert_eq!(warm, had);
    // attack-r52's probe: one line more in the build script, the file
    // naming the tag's commit still, its own SHA-256 locked.
    let poisoned = packaged_crate(b"fn main() {}\n// a line no commit of the project holds\n");
    let poisoned_recipe = fixture_recipe(unsigned, &compiling(&poisoned));
    let mut poisoned_answers = crate_answers.clone();
    poisoned_answers.insert(CRATE_URL.to_owned(), poisoned);
    refused_saying(
        &poisoned_recipe,
        FIXTURES_CARRIED,
        &poisoned_answers,
        &format!(
            "{CRATE_URL}: the crate changes build.rs, against its tag's tree, and its entry \
             accounts for none of them"
        ),
    );
    let mut other_answers = crate_answers.clone();
    other_answers.insert(CRATE_URL.to_owned(), b"another crate".to_vec());
    refused_saying(
        &recipe,
        FIXTURES_CARRIED,
        &other_answers,
        "its release's Cargo.lock records",
    );
    let mut treeless = crate_answers.clone();
    treeless.remove(CRATE_EXPORT_URL);
    refused_saying(
        &recipe,
        FIXTURES_CARRIED,
        &treeless,
        &format!("{CRATE_URL}: its tag's tree: "),
    );
    refused_saying(&recipe, FIXTURES_CARRIED, &answers, "404");
}

/// Where the fixtures' tag's export is fetched, apart from the release.
const EXPORT_URL: &str = "https://example.org/v1.0-export.tar.gz";

/// The fixtures' tag's tree, its export at `url` pinned by what `export`
/// holds, the release's differences from it accounted for as `accounting`
/// -- the YAML of its classes -- says.
fn tag_tree(url: &str, export: &[u8], accounting: &str) -> atomos_recipe::tag_tree::TagTree {
    atomos_yaml::read(&tag_tree_written(url, export, accounting)).expect("a tag's tree")
}

/// [`tag_tree`]'s YAML, as a recipe writes it below its key.
fn tag_tree_written(url: &str, export: &[u8], accounting: &str) -> String {
    let found = atomos_engine::content::content(export).expect("an export");
    format!(
        "object: {}\ncommit: {}\ntree: {tree}\nexport_tree: {tree}\nurl: {url}\ncontent: {}\n\
         {accounting}",
        "a".repeat(40),
        "b".repeat(40),
        atomos_hexadecimal::encode(found.sha256),
        tree = atomos_hexadecimal::encode(found.tree),
    )
}

/// The fixtures' release signed over its file, held to `tree`.
fn signed_release_held_to(tree: atomos_recipe::tag_tree::TagTree) -> atomos_recipe::Recipe {
    let kinds = the_four_kinds();
    let mut recipe = fixture_recipe(fixture_source(kinds[0].0, &kinds[0].1), ALONE);
    recipe.tag_tree = Some(tree);
    recipe
}

/// The records `released` says of its releases' files, each said.
fn records(released: &atomos_engine::facility::Released) -> Vec<(String, String)> {
    (released.tagged.iter())
        .map(|(name, record)| (name.clone(), record.to_string()))
        .collect()
}

/// Verifies: M24.86. Technique: state-transition. Oracle: specification.
/// A recipe's release is held to its tag's tree before its build is handed
/// it -- the export fetched from its forge, held to its content, and kept
/// in the source store by that content, so that the next build fetches
/// nothing and pays only the reading; the record of the comparison is
/// handed back beside the files. The states: fetched, kept, kept and asked
/// again of a store that fetches nothing, with one fault in each; the
/// fixtures' content as `content` names it, and the record's lines as
/// `tagged::Held` says them.
#[test]
fn a_release_is_held_to_its_tag_s_tree_before_its_build_and_its_export_fetched_once() {
    // The export is the release's tar compressed otherwise: other bytes,
    // the same content -- as a forge makes its archive anew.
    let export = fixture("release-1.0.tar.xz");
    let recipe = signed_release_held_to(tag_tree(EXPORT_URL, &export, ""));
    let mut answers = kinds_answered();
    answers.insert(EXPORT_URL.to_owned(), export.clone());
    let (_kept, cache) = fresh_store();
    let first = releases_from(&cache, &recipe, FIXTURES_CARRIED, &answers).expect("held");
    let said = format!(
        "tree swh:1:dir:{RELEASE_TREE}\nexport's tree {RELEASE_TREE}\nrelease swh:1:rel:{}\n",
        "a".repeat(40)
    );
    assert_eq!(
        records(&first),
        [("release-1.0.tar.gz".to_owned(), said)],
        "held, and said so"
    );
    let again = releases_from(
        &cache,
        &recipe,
        FIXTURES_CARRIED,
        &std::collections::BTreeMap::new(),
    )
    .expect("the release and its tag's export kept, nothing fetched");
    assert_eq!(again, first);

    // An export kept that does not read as its pin says -- damaged -- is
    // taken away and fetched again, and the one fetched kept in its stead.
    let (_kept, cache) = fresh_store();
    let content = atomos_engine::content::content(&export)
        .expect("an export")
        .sha256;
    cache
        .keep_tree_archive(&content, b"no archive")
        .expect("kept");
    let again = releases_from(&cache, &recipe, FIXTURES_CARRIED, &answers).expect("fetched again");
    assert_eq!(again, first);
    let kept = releases_from(
        &cache,
        &recipe,
        FIXTURES_CARRIED,
        &std::collections::BTreeMap::new(),
    )
    .expect("the export fetched again, kept");
    assert_eq!(kept, first);

    // An export of other content than its pin is refused, named.
    let mut other = answers.clone();
    other.insert(EXPORT_URL.to_owned(), gzipped(&git_archive(&[], 0o755)));
    let (_kept, cache) = fresh_store();
    let refused = releases_from(&cache, &recipe, FIXTURES_CARRIED, &other).expect_err("another");
    assert!(
        refused.0.starts_with(&format!(
            "https://example.org/release-1.0.tar.gz: {EXPORT_URL} holds the export's tree "
        )) && refused.0.contains(&format!(
            "and the recipe pins the export's tree {RELEASE_TREE} with"
        )),
        "{}",
        refused.0
    );
    // Nor kept: the next build asks its forge again.
    let refused =
        releases_from(&cache, &recipe, FIXTURES_CARRIED, &kinds_answered()).expect_err("not kept");
    assert!(refused.0.contains(": its tag's tree: "), "{}", refused.0);
    // One that cannot be had is refused with what its forge said.
    let mut gone = answers.clone();
    gone.remove(EXPORT_URL);
    refused_saying(
        &recipe,
        FIXTURES_CARRIED,
        &gone,
        "https://example.org/release-1.0.tar.gz: its tag's tree: ",
    );
}

/// Verifies: M24.86. Technique: decision-table. Oracle: specification.
/// Each file the release holds otherwise than its tag's tree is accounted
/// for, or the release is refused before its build, naming the file; a
/// trusted file is held by its bytes. The rules: one changed file accounted
/// for not at all, trusted by other bytes -- the shape of CVE-2024-3094 --
/// and trusted by its own; the refusals' and the record's words as `tagged`
/// says them.
#[test]
fn a_release_s_file_its_recipe_does_not_account_for_is_refused_before_its_build() {
    // The tag's tree holds README with other bytes, and two files the
    // release leaves out.
    let export = gzipped(&git_archive(&[], 0o755));
    let mut answers = kinds_answered();
    answers.insert(EXPORT_URL.to_owned(), export.clone());
    let trusting = |sha256: &str| {
        format!(
            "trusted:\n  - why: made by the test\n    row: M24.87\n    files:\n      - {{path: \
             README, sha256: {sha256}}}\n"
        )
    };
    let unaccounted = signed_release_held_to(tag_tree(EXPORT_URL, &export, ""));
    refused_saying(
        &unaccounted,
        FIXTURES_CARRIED,
        &answers,
        "https://example.org/release-1.0.tar.gz: the release changes README, against its tag's \
         tree, and its recipe accounts for none of them",
    );
    let other_bytes = signed_release_held_to(tag_tree(
        EXPORT_URL,
        &export,
        &trusting(&Sha256::of(b"a release, changed\n").to_string()),
    ));
    refused_saying(
        &other_bytes,
        FIXTURES_CARRIED,
        &answers,
        "https://example.org/release-1.0.tar.gz: the release's README hold other bytes than those \
         the recipe trusts them by",
    );
    let trusted = signed_release_held_to(tag_tree(
        EXPORT_URL,
        &export,
        &trusting(&Sha256::of(b"a release\n").to_string()),
    ));
    let (_kept, cache) = fresh_store();
    let held = releases_from(&cache, &trusted, FIXTURES_CARRIED, &answers).expect("held");
    let said = &records(&held)[0].1;
    assert!(
        said.ends_with(
            "changes README: trusted by its SHA-256 until row M24.87 regenerates it, made by the \
             test\nleaves out configure\nleaves out link\n"
        ),
        "{said}"
    );
}

/// Verifies: M24.86, 0300. Technique: partition. Oracle: specification.
/// A release whose tag's export is the release itself -- a forge's archive
/// of an unsigned tag -- is held to it without a second fetch; a recipe
/// that names no tree says why, its reason the record; a source that is its
/// tag's own archive has no record.
#[test]
fn a_release_that_is_its_tag_s_export_or_names_no_tree_says_so() {
    let answers = kinds_answered();
    let kinds = the_four_kinds();
    let at_its_own = signed_release_held_to(tag_tree(
        "https://example.org/release-1.0.tar.gz",
        &fixture("release-1.0.tar.gz"),
        "",
    ));
    let (_kept, cache) = fresh_store();
    let held = releases_from(&cache, &at_its_own, FIXTURES_CARRIED, &answers).expect("held");
    assert!(
        records(&held)[0]
            .1
            .starts_with(&format!("tree swh:1:dir:{RELEASE_TREE}\n")),
        "{:?}",
        records(&held)
    );
    let absent = signed_release_held_to(atomos_recipe::tag_tree::TagTree::Absent {
        reason: "the project keeps no git".to_owned(),
    });
    let (_kept, cache) = fresh_store();
    let said = releases_from(&cache, &absent, FIXTURES_CARRIED, &answers).expect("taken");
    assert_eq!(
        records(&said),
        [(
            "release-1.0.tar.gz".to_owned(),
            "no tag's tree: the project keeps no git\n".to_owned()
        )]
    );
    let mut tagged = fixture_recipe(fixture_source(kinds[3].0, &kinds[3].1), ALONE);
    tagged.tag_tree = None;
    let (_kept, cache) = fresh_store();
    let own = releases_from(&cache, &tagged, FIXTURES_CARRIED, &answers).expect("its tree");
    assert_eq!(records(&own), [], "the tag's archive is its tree");
}

/// Where the measurements below find the files the line's recipes fetch,
/// each under the SHA-256 of its address, in lower-case hexadecimal.
const LINE_FILES: &str = "ATOMOS_LINE_FILES";

/// The line's recipes and the toolchain's.
fn the_line() -> Vec<atomos_recipe::Recipe> {
    let mut line = atomos_base_line::recipes().expect("the line's recipes");
    line.extend(atomos_base_line::toolchain_recipes().expect("the toolchain's recipes"));
    line
}

/// Every address `recipe`'s releases are had from by the facility: each
/// release's file, its project's word where it is fetched, its tag's
/// export where that is not the release, its second holder's description
/// and archive, and each crate and its tag's export.
fn addresses(recipe: &atomos_recipe::Recipe) -> Vec<String> {
    let own = std::iter::once((&recipe.source, recipe.tag_tree.as_ref()));
    let beside =
        (recipe.build.beside().iter()).map(|beside| (&beside.source, beside.tag_tree.as_ref()));
    let mut addresses = Vec::new();
    for (source, tree) in own.chain(beside) {
        addresses.push(source.url.to_string());
        if let Authentication::Signature { url, .. } | Authentication::Checksums { url, .. } =
            &source.authentication
        {
            addresses.push(url.to_string());
        }
        if let Some(pinned) = tree.and_then(|tree| tree.pinned()) {
            addresses.push(pinned.url.to_string());
        }
        if let Some(holder) = tree.and_then(|tree| tree.holder()) {
            addresses.push(holder.description.to_string());
            addresses.push(holder.archive.to_string());
        }
    }
    if let atomos_recipe::system::Build::Cargo(cargo) = &recipe.build {
        for each in cargo.crates() {
            addresses.push(each.url());
            addresses.push(each.tag_tree.url.to_string());
        }
    }
    addresses.sort();
    addresses.dedup();
    addresses
}

/// The name the measurements give the file fetched from `url`.
fn under(url: &str) -> String {
    Sha256::of(url.as_bytes()).to_string()
}

/// Verifies: M24.86. Technique: exhaustive, over every recipe of the line.
/// Oracle: specification (the addresses the recipes name).
/// What the measurement below reads: each address the line's recipes fetch
/// from, with the name its file is had under, written into the directory
/// [`LINE_FILES`] names as `wanted` -- `<name> <address>` a line -- for
/// whoever fetches them there; nothing where it names none.
#[test]
#[ignore = "a measurement: run it with --ignored when ATOMOS_LINE_FILES names a directory, \
            to list the files the line's recipes fetch"]
fn the_line_s_releases_are_had_from_the_addresses_its_recipes_name() {
    let Some(place) = std::env::var_os(LINE_FILES) else {
        return;
    };
    let mut wanted = String::new();
    for url in the_line().iter().flat_map(addresses) {
        let _ = writeln!(wanted, "{} {url}", under(&url));
    }
    std::fs::write(std::path::Path::new(&place).join("wanted"), wanted).expect("written");
}

/// Verifies: M24.86. Technique: exhaustive, over every recipe of the line
/// held to a second holder. Oracle: reference (the release and the
/// holder's archive as their hosts serve them, under the SHA-256s the
/// recipe pins).
/// Every file of differences the line carries is what its release and its
/// second holder's archive make (`atomos_engine::holder::differences`),
/// read from the files fetched into the directory [`LINE_FILES`] names;
/// `ATOMOS_BLESS=1` writes each anew -- the one way it is written, never by
/// hand. Nothing where it names no directory, as in every ordinary run of
/// the tests.
#[test]
#[ignore = "a measurement: run it with --ignored when ATOMOS_LINE_FILES names a directory of \
            the files the line's recipes fetch; ATOMOS_BLESS=1 writes the files of differences"]
fn every_nearest_holder_s_differences_are_the_line_s() {
    let Some(place) = std::env::var_os(LINE_FILES) else {
        return;
    };
    let place = std::path::PathBuf::from(place);
    let holders =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../atomos-base-line/data/holders");
    let mut measured = 0;
    for recipe in the_line() {
        let Some(holder) = recipe.tag_tree.as_ref().and_then(|tree| tree.holder()) else {
            continue;
        };
        let read = |url: String| {
            std::fs::read(place.join(under(&url))).unwrap_or_else(|_| panic!("{url}: not fetched"))
        };
        let (release, archive) = (
            read(recipe.source.url.to_string()),
            read(holder.archive.to_string()),
        );
        assert_eq!(
            Sha256::of(&archive),
            holder.sha256,
            "{}: the holder's archive",
            recipe.name
        );
        let made = atomos_engine::holder::differences(
            (recipe.source.url.file(), &release),
            (holder.archive.file(), &archive),
        )
        .unwrap_or_else(|error| panic!("{}: {}", recipe.name, atomos_error::said(&error)));
        atomos_testkit::golden::held(holders.join(holder.differences.as_str()), made.to_string());
        measured += 1;
    }
    assert!(
        measured > 0,
        "no recipe of the line is held to a second holder"
    );
}

/// Verifies: M24.116. Technique: exhaustive, over every cargo recipe of the
/// line, entry by entry. Oracle: reference (each release's own
/// `Cargo.lock`, as its forge serves the release, read by the workspace's
/// one reader of a lock).
/// Every crate a cargo recipe of the line compiles is a package of its
/// release's `Cargo.lock` -- the lock nearest the package's directory, as
/// cargo finds its workspace's going up from it -- from crates.io, with the
/// very checksum the recipe pins it by: the recipe takes its crates from
/// the release's lock, never from elsewhere, read from the files fetched
/// into the directory [`LINE_FILES`] names. Nothing where it names none,
/// as in every ordinary run of the tests.
#[test]
#[ignore = "a measurement: run it with --ignored when ATOMOS_LINE_FILES names a directory of \
            the files the line's recipes fetch, each under the SHA-256 of its address"]
fn every_crate_of_a_cargo_recipe_is_its_release_s_lock_entry_by_entry() {
    const REGISTRY: &str = "registry+https://github.com/rust-lang/crates.io-index";
    let Some(place) = std::env::var_os(LINE_FILES) else {
        return;
    };
    let place = std::path::PathBuf::from(place);
    let mut held = Vec::new();
    for recipe in the_line() {
        let atomos_recipe::system::Build::Cargo(cargo) = &recipe.build else {
            continue;
        };
        let release = std::fs::read(place.join(under(&recipe.source.url.to_string())))
            .unwrap_or_else(|_| panic!("{}: not fetched", recipe.name));
        // The package's directory, then each above it, to the release's top.
        let mut places = Vec::new();
        let mut directory = cargo.directory().as_str().trim_end_matches('/').to_owned();
        loop {
            places.push(if directory.is_empty() {
                "Cargo.lock".to_owned()
            } else {
                format!("{directory}/Cargo.lock")
            });
            match directory.rsplit_once('/') {
                Some((above, _)) => directory = above.to_owned(),
                None if directory.is_empty() => break,
                None => directory.clear(),
            }
        }
        let wanted: Vec<&str> = places.iter().map(String::as_str).collect();
        let (_, kept) = atomos_engine::content::released_keeping(&release, &wanted)
            .unwrap_or_else(|error| panic!("{}: {}", recipe.name, atomos_error::said(&error)));
        let (at, text) = places
            .iter()
            .find_map(|at| Some((at, kept.get(at)?)))
            .unwrap_or_else(|| panic!("{}: no Cargo.lock at {places:?}", recipe.name));
        let lock = atomos_cargo::lock::read(std::str::from_utf8(text).expect("text"))
            .unwrap_or_else(|error| panic!("{} {at}: {}", recipe.name, atomos_error::said(&error)));
        for each in cargo.crates() {
            let locked = lock.packages.iter().find(|package| {
                package.name == each.name.as_str() && package.version == each.version.as_str()
            });
            assert_eq!(
                locked.map(|package| (package.source.as_deref(), package.checksum.clone())),
                Some((Some(REGISTRY), Some(each.sha256.to_string()))),
                "{} {at}: {} {}",
                recipe.name,
                each.name,
                each.version
            );
            held.push(format!(
                "{} {at}: {} {}",
                recipe.name, each.name, each.version
            ));
        }
    }
    println!("{}", held.join("\n"));
    assert!(!held.is_empty(), "no cargo recipe compiles a crate");
}

/// Each release of `recipe`, and each crate its cargo build compiles, held
/// to its tag's tree alone, from the files in `place` -- what the tree says
/// of a release the facility refused before it came to the tree: `<file>:
/// held` or why not, for each that pins one.
fn trees_alone(place: &std::path::Path, recipe: &atomos_recipe::Recipe) -> String {
    use atomos_engine::tagged::Packaging;
    let own = std::iter::once((&recipe.source, recipe.tag_tree.as_ref()));
    let beside =
        (recipe.build.beside().iter()).map(|beside| (&beside.source, beside.tag_tree.as_ref()));
    let mut held: Vec<(String, String, &atomos_recipe::tag_tree::Pinned, Packaging)> = own
        .chain(beside)
        .filter_map(|(source, tree)| {
            let pinned = tree?.pinned()?;
            let name = source.url.file().to_owned();
            Some((name, source.url.to_string(), pinned, Packaging::Release))
        })
        .collect();
    if let atomos_recipe::system::Build::Cargo(cargo) = &recipe.build {
        held.extend(cargo.crates().iter().map(|each| {
            let name =
                atomos_ecosystem::cargo::file_name(each.name.as_str(), each.version.as_str());
            (name, each.url(), each.tag_tree.as_ref(), Packaging::Crate)
        }));
    }
    let read = |url: &str| std::fs::read(place.join(under(url))).ok();
    let said: Vec<String> = held
        .into_iter()
        .map(|(name, url, pinned, packaging)| {
            let held = match (read(&url), read(&pinned.url.to_string())) {
                (Some(release), Some(export)) => atomos_engine::tagged::read(pinned, &export)
                    .and_then(|export| {
                        atomos_engine::tagged::held(pinned, &release, &export, packaging)
                    })
                    .map_or_else(|error| atomos_error::said(&error), |_| "held".to_owned()),
                _ => "not fetched".to_owned(),
            };
            format!("{name}: {held}")
        })
        .collect();
    said.join(", ")
}

/// A record of a release's file, `name`, as the line's measurement says it
/// in its table: a tree's by its lines, an absent one, a holder's line.
fn cell((name, record): &(String, atomos_engine::tagged::Record)) -> String {
    use atomos_engine::tagged::Record;
    match record {
        Record::Held(_) => format!("{name}: {} lines", record.to_string().lines().count()),
        Record::Absent(_) => format!("{name}: absent"),
        Record::Holder(held) => format!(
            "{name}: held by its holder, {}",
            held.to_string().trim_end()
        ),
    }
}

/// Verifies: M24.86. Technique: exhaustive, over every recipe of the line,
/// cold then warm. Oracle: reference (the projects' own files and
/// signatures, and their tags' exports, as the line pins them).
/// Every release of the line is had by the facility as a build has it --
/// held to its pin, to its project's word and to its tag's tree -- from
/// the files fetched into the directory [`LINE_FILES`] names; and a second
/// build from the same store fetches nothing, its records the first's.
/// What each costs is said: the bytes fetched, the time cold and warm;
/// every record is written there as `records`. A release refused is said
/// with what its tags' trees alone say, and fails the measurement once
/// every recipe is measured -- as it does while the facility refuses those
/// the roadmap's row M24.86 names (2026-12-29). Nothing where it names no
/// directory, as in every ordinary run of the tests.
#[test]
#[ignore = "a measurement: run it with --ignored when ATOMOS_LINE_FILES names a directory of \
            the files the line's recipes fetch, each under the SHA-256 of its address"]
fn every_release_of_the_line_is_held_to_its_tag_s_tree_cold_and_warm() {
    use std::sync::atomic::{AtomicU64, Ordering};
    let Some(place) = std::env::var_os(LINE_FILES) else {
        return;
    };
    let place = std::path::PathBuf::from(place);
    let (fetched, bytes) = (AtomicU64::new(0), AtomicU64::new(0));
    let fetch = |url: &str, _: u64| -> Result<Vec<u8>, atomos_engine::upstream::Unfetched> {
        let had = std::fs::read(place.join(under(url))).map_err(|_| {
            atomos_engine::upstream::Unfetched::from(atomos_oci::fetch::Error::Refused {
                url: url.to_owned(),
                status: 404,
            })
        })?;
        // Ordering: Relaxed -- a count, read once all that adds to it is done.
        fetched.fetch_add(1, Ordering::Relaxed);
        // Ordering: Relaxed -- a count, read once all that adds to it is done.
        bytes.fetch_add(had.len() as u64, Ordering::Relaxed);
        Ok(had)
    };
    let carried = atomos_engine::facility::Carried {
        keys: atomos_base_line::key,
        tags: atomos_base_line::tag,
        holders: atomos_base_line::holder,
    };
    let (_kept, cache) = fresh_store();
    let mut records = String::new();
    let mut refused = Vec::new();
    let mut table = String::from("recipe\tfetched\tbytes\tcold s\twarm s\trecords\n");
    for recipe in the_line() {
        let (before, before_bytes) = (
            // Ordering: Relaxed -- a count, read once all that adds to it is done.
            fetched.load(Ordering::Relaxed),
            // Ordering: Relaxed -- a count, read once all that adds to it is done.
            bytes.load(Ordering::Relaxed),
        );
        let started = std::time::Instant::now();
        let cold = match atomos_engine::facility::releases(
            &cache,
            (&fetch, &fetch),
            &recipe,
            carried,
            SystemTime::now(),
        ) {
            Ok(cold) => cold,
            // Every recipe is measured: a refusal is said in the table, with
            // what its tags' trees alone say, and fails the measurement once
            // all are.
            Err(refusal) => {
                let _ = writeln!(
                    table,
                    "{}\trefused: {}\t{}",
                    recipe.name,
                    refusal.0,
                    trees_alone(&place, &recipe)
                );
                refused.push(recipe.name.to_string());
                continue;
            }
        };
        let cold_time = started.elapsed();
        let (after, after_bytes) = (
            // Ordering: Relaxed -- a count, read once all that adds to it is done.
            fetched.load(Ordering::Relaxed),
            // Ordering: Relaxed -- a count, read once all that adds to it is done.
            bytes.load(Ordering::Relaxed),
        );
        let started = std::time::Instant::now();
        let warm = atomos_engine::facility::releases(
            &cache,
            (&fetch, &fetch),
            &recipe,
            carried,
            SystemTime::now(),
        )
        .unwrap_or_else(|refusal| panic!("{} warm: {}", recipe.name, refusal.0));
        let warm_time = started.elapsed();
        assert_eq!(
            // Ordering: Relaxed -- a count, read once all that adds to it is done.
            fetched.load(Ordering::Relaxed),
            after,
            "{}: warm, nothing fetched",
            recipe.name
        );
        assert_eq!(warm, cold, "{}: the same releases and records", recipe.name);
        let said: Vec<String> = cold.tagged.iter().map(cell).collect();
        let _ = writeln!(
            table,
            "{}\t{}\t{}\t{:.2}\t{:.2}\t{}",
            recipe.name,
            after - before,
            after_bytes - before_bytes,
            cold_time.as_secs_f64(),
            warm_time.as_secs_f64(),
            said.join(", ")
        );
        for (name, record) in &cold.tagged {
            let _ = write!(records, "== {} {name}\n{record}", recipe.name);
        }
    }
    std::fs::write(place.join("records"), records).expect("written");
    println!("{table}");
    assert_eq!(refused, Vec::<String>::new(), "the recipes refused");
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
    [
        ustar_block(
            b"pax_global_header",
            b'g',
            records.len() as u64,
            0o666,
            b"",
            TIME,
        ),
        padded(&records),
        ustar_block(b"top/", b'5', after_top.len() as u64, 0o775, b"", TIME),
        after_top.to_vec(),
        ustar_block(b"top/README", b'0', 6, 0o664, b"", TIME),
        padded(b"hello\n"),
        ustar_block(b"top/configure", b'0', 10, executable, b"", TIME),
        padded(b"#!/bin/sh\n"),
        ustar_block(b"top/link", b'2', 0, 0o777, b"README", TIME),
        vec![0; 1024],
    ]
    .concat()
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
    // A size on the top directory, the block after it a header of a file
    // of its own: laid by GNU tar, and read by the tar reader as GNU tar
    // reads it (REQ-SIGN-220), the content named as GNU tar lays it.
    let evil = ustar_block(b"top/evil", b'0', 0, 0o664, b"", TIME);
    let sized = git_archive_with(&[comment], 0o775, &evil);
    let laid = laid_by_gnu_tar(&sized);
    assert!(
        laid.contains(&("top/evil".to_owned(), false, 0o664, Vec::new())),
        "{laid:?}"
    );
    assert_eq!(
        content_of_laid(&laid),
        content(&gzipped(&sized)).expect("a directory's size is no data")
    );
}

/// A pax global header naming `commit`, of the time `mtime`.
fn global(commit: &str, mtime: u64) -> Vec<u8> {
    let record = format!("52 comment={commit}\n");
    let mut out = ustar_block(
        b"pax_global_header",
        b'g',
        record.len() as u64,
        0o666,
        b"",
        mtime,
    );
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
    (mtime, later): (u64, u64),
    between: Option<&str>,
) -> Vec<u8> {
    let mut tar = Vec::new();
    if let Some(commit) = commit {
        tar.extend(global(commit, mtime));
    }
    tar.extend(ustar_block(b"k3s/", b'5', 0, 0o775, b"", mtime));
    if let Some(other) = between {
        tar.extend(global(other, mtime));
    }
    tar.extend(ustar_block(b"k3s/go.mod", b'0', 2, 0o664, b"", later));
    tar.extend(padded(b"m\n"));
    tar.extend([0_u8; 1024]);
    gzipped(&tar)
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
            ("v1", Some(&moment("2026-12-10T20:42:59Z"))),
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
    disagrees(
        checked(&gzipped(&[1_u8; 512]), &named),
        "it is no tar archive: ",
    );
    disagrees(checked(b"not compressed", &named), "neither xz nor gzip");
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
    let encoding = match form {
        "gzip" => Encoding::Gzip(Gzip(1)),
        "xz" => Encoding::Xz(Xz::preset(1)),
        _ => return vec![UNIFORM; LARGE],
    };
    let mut uniform = std::io::Read::take(std::io::repeat(UNIFORM), LARGE as u64);
    let mut encoder = Encoder::new(encoding, Vec::new()).expect("an encoder");
    std::io::copy(&mut uniform, &mut encoder).expect("compressed");
    encoder.finish().expect("compressed")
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
    signed_source(file, "", over, key)
}

/// A source of the release `file` made here, `named` before its kind --
/// the commit or the date of a forge's archive, or nothing -- signed `over`
/// the file or decompressed by the key in `key`.
fn signed_source(file: &[u8], named: &str, over: &str, key: &[u8]) -> Source {
    let mut keyring = Keyring::default();
    keyring.read(key).expect("a key");
    let text = format!(
        "url: https://example.org/large.tar.gz\nsha256: {}\nsize: {}\n{named}signature:\n  \
         url: https://example.org/large.sig\n  over: {over}\n  key:\n    file: large.pgp\n    \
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
    let output =
        atomos_testkit::run::test_output(MEASURING, MEASURED, directory.path(), Timeout::Start)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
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
        println!(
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
    let mut encoder = Encoder::new(Encoding::Xz(Xz::preset(1)), Vec::new()).expect("an encoder");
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

/// The tar inside [`forge_archive`]'s gzip, as its project signs it
/// decompressed: a pax global header naming `commit`, then a directory and
/// a file of the time `mtime`.
fn forge_tar(commit: &str, mtime: u64) -> Vec<u8> {
    let mut tar = global(commit, mtime);
    tar.extend(ustar_block(b"k3s/", b'5', 0, 0o775, b"", mtime));
    tar.extend(ustar_block(b"k3s/go.mod", b'0', 2, 0o664, b"", mtime));
    tar.extend(padded(b"m\n"));
    tar.extend([0_u8; 1024]);
    tar
}

/// Requirement: a forge's archive signed decompressed is read once -- the
/// one pass that feeds the signature's check reads its members -- and what
/// it says is trusted only once the signature holds over all of it: an
/// archive whose signature fails yields nothing it says, neither its commit
/// nor its members' dates nor that it is no tar, only that its signature
/// does not hold; one whose signature holds is held to the commit and the
/// date its source names (coretech-r110 D7, roadmap M4.158). Technique:
/// equivalence partitioning of the verdict against what the archive says,
/// with breakers of the signature (signed over other bytes) and of the
/// archive (another commit, another date, no tar). Oracle: the signature
/// made here as RFC 9580 says a signer makes one, and `git archive`'s form
/// as [`a_forge_s_archive_is_held_to_the_commit_and_date_its_source_names`]
/// holds it.
#[test]
fn a_forge_s_archive_signed_decompressed_says_nothing_before_its_signature_holds() {
    let commit = "7543011913203918f19d4049d8cc58ab42d67605";
    let other = "0123456789abcdef0123456789abcdef01234567";
    let date = 1_796_935_379;
    let named = format!("revision: {commit}\ndate: 2026-12-10T20:42:59Z\n");
    let checked = |tar: &[u8], signed: &[u8]| {
        let (key, signature) = common::signer::signed(&[], |digest| {
            digest.update(signed).expect("fed");
        });
        let file = gzipped(tar);
        verify(
            &signed_source(&file, &named, "decompressed", &key),
            ("v1.0", Some(&signed_here())),
            &file,
            presented(&signature, &key),
            SystemTime::now(),
        )
    };
    let archive = forge_tar(commit, date);
    // Signed as it is, it is taken; what it says, held to its source.
    assert_eq!(
        checked(&archive, &archive).map(|verified| verified.signers.len()),
        Ok(1)
    );
    let another_commit = forge_tar(other, date);
    disagrees(
        checked(&another_commit, &another_commit),
        &format!("its archive names the commit {other}, and the recipe {commit}"),
    );
    let another_date = forge_tar(commit, date + 1);
    disagrees(
        checked(&another_date, &another_date),
        "its member k3s/ is of 1796935380 seconds since the epoch",
    );
    let no_tar = [1_u8; 512];
    disagrees(checked(&no_tar, &no_tar), "it is no tar archive: ");
    // Signed over other bytes, whatever the archive says -- the commit
    // named, another, another date, no tar at all -- it says nothing: the
    // verdict is the signature's alone.
    for tar in [&archive[..], &another_commit, &another_date, &no_tar] {
        assert!(
            matches!(
                checked(tar, b"other bytes"),
                Err(Unverified::Signature { .. })
            ),
            "{:?}",
            checked(tar, b"other bytes")
        );
    }
}
