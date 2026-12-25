// SPDX-License-Identifier: Apache-2.0

//! Debian's own signed messages, checked against Debian's own keyring (Q-083).
//!
//! The fixtures are what the archive published and what `debian-archive-keyring`
//! ships, copied as they were: three `InRelease` files from trixie and its
//! updates and security suites, signed by the archive's subkeys and the release
//! key, and the keyring that names them. What is held here is that each verifies
//! with the signers `gpgv` names, that anything a forger would change is caught,
//! and that what `gpgv` ignores -- the spaces at the ends of lines -- is ignored
//! here too. And trixie-updates' `Release` beside its detached `Release.gpg`,
//! as Rust's manifests are signed (Q-212). `oracle` holds the verdicts to
//! `gpgv`'s and `sqv`'s themselves.

mod common;

use std::path::Path;
use std::time::{Duration, SystemTime};

use atomos_engine::openpgp::{
    DetachedVerifier, Error, Keyring, Malformed, verify, verify_detached,
};

fn debian() -> Keyring {
    let mut keyring = Keyring::default();
    keyring
        .read(&common::debian_keyring())
        .expect("Debian's keyring reads");
    keyring
}

const SUITES: [(&str, usize); 3] = [
    ("trixie.InRelease", 3),
    ("trixie-updates.InRelease", 2),
    ("trixie-security.InRelease", 2),
];

/// Verifies: REQ-SIGN-16, REQ-SIGN-18. Technique: partition.
/// Oracle: reference (the signers `gpgv` names).
#[test]
fn each_suite_verifies_with_the_signers_gpgv_names() {
    let keyring = debian();
    for (suite, signers) in SUITES {
        let verified = verify(&keyring, &common::fixture("openpgp", suite), common::then())
            .unwrap_or_else(|error| panic!("{suite}: {}", atomos_error::said(&error)));
        assert_eq!(
            verified.signers.len(),
            signers,
            "{suite}: {:?}",
            verified.signers
        );
        assert!(verified.text.starts_with("Origin: Debian\n"), "{suite}");
        assert!(
            !verified.text.contains("PGP"),
            "{suite}: nothing of the armour"
        );
    }
    // The archive's trixie subkey and the trixie release key, by name.
    let main = verify(
        &keyring,
        &common::fixture("openpgp", "trixie.InRelease"),
        common::then(),
    )
    .expect("main");
    for signer in [
        "B8E5F13176D2A7A75220028078DBA3BC47EF2265",
        "41587F7DB8C774BCCF131416762F67A0B2C39DE4",
    ] {
        assert!(
            main.signers.contains(&signer.to_owned()),
            "{:?}",
            main.signers
        );
    }
}

/// A moment the detached fixture was current at: a day after it was signed.
fn when_detached() -> SystemTime {
    common::moment(1_793_404_800)
}

/// Verifies: REQ-SIGN-21, REQ-SIGN-16, REQ-SIGN-17. Technique: partition, fault-injection.
/// Oracle: reference (the signers `gpgv` names).
#[test]
fn a_detached_signature_verifies_with_the_signers_gpgv_names_and_nothing_else() {
    let keyring = debian();
    let release = common::fixture("openpgp", "trixie-updates.Release");
    let signature = common::fixture("openpgp", "trixie-updates.Release.gpg");
    let mut signers = verify_detached(&keyring, &release, &signature, when_detached())
        .expect("signed")
        .signers;
    signers.sort();
    assert_eq!(
        signers,
        [
            "4CB50190207B4758A3F73A796ED0E7B82643E131",
            "B8E5F13176D2A7A75220028078DBA3BC47EF2265"
        ]
    );
    // A byte of the file changed: forged, as the trusted keys say it is
    // theirs.
    let mut changed = release.clone();
    changed[10] ^= 1;
    assert!(matches!(
        verify_detached(&keyring, &changed, &signature, when_detached()),
        Err(Error::Forged(_))
    ));
    // Another file, or none: no more signed than a changed one.
    assert!(verify_detached(&keyring, b"", &signature, when_detached()).is_err());
    // Without the keys, nothing holds.
    assert!(matches!(
        verify_detached(&Keyring::default(), &release, &signature, when_detached()),
        Err(Error::Unsigned(_))
    ));
    // A clear-signed message's signature is over its text, not over a file:
    // refused here, as a file's is in a clear-signed message.
    let clear = common::fixture("openpgp", "trixie-updates.InRelease");
    let text = String::from_utf8(clear).expect("text");
    let its_signature = &text[text.find("-----BEGIN PGP SIGNATURE-----").expect("signed")..];
    assert!(matches!(
        verify_detached(&keyring, &release, its_signature.as_bytes(), common::then()),
        Err(Error::Malformed(_))
    ));
    let mut swapped =
        text[..text.find("-----BEGIN PGP SIGNATURE-----").expect("signed")].to_owned();
    swapped.push_str(std::str::from_utf8(&signature).expect("armoured"));
    assert!(matches!(
        verify(&keyring, swapped.as_bytes(), when_detached()),
        Err(Error::Malformed(_))
    ));
    // Something that is not a signature, or a signature past what is read.
    assert!(verify_detached(&keyring, &release, b"not armour", when_detached()).is_err());
    let large = vec![b'x'; 17 << 20];
    assert!(matches!(
        verify_detached(&keyring, &release, &large, when_detached()),
        Err(Error::Malformed(_))
    ));
    // Signed data of any length is only hashed -- a release's
    // tarball as much as a manifest -- and held to its signature like any.
    assert!(matches!(
        verify_detached(&keyring, &large, &signature, when_detached()),
        Err(Error::Forged(_))
    ));
}

/// `armoured`'s signature packets, as `gpg --dearmor` writes them: the
/// base64 between the armour's blank line and its checksum.
fn dearmoured(armoured: &[u8]) -> Vec<u8> {
    let text = std::str::from_utf8(armoured).expect("armoured");
    let body: String = text
        .lines()
        .skip_while(|line| !line.is_empty())
        .take_while(|line| !line.starts_with('=') && !line.starts_with("-----"))
        .collect();
    atomos_cryptography::base64::decode(&body).expect("base64")
}

/// Verifies: REQ-SIGN-21. Technique: partition. Oracle: reference (the signers `gpgv` names).
#[test]
fn a_binary_detached_signature_verifies_as_its_armour_does() {
    let keyring = debian();
    let release = common::fixture("openpgp", "trixie-updates.Release");
    let signature = dearmoured(&common::fixture("openpgp", "trixie-updates.Release.gpg"));
    assert_eq!(
        signature.first().map(|first| first & 0x80),
        Some(0x80),
        "binary"
    );
    let mut signers = verify_detached(&keyring, &release, &signature, when_detached())
        .expect("signed")
        .signers;
    signers.sort();
    assert_eq!(
        signers,
        [
            "4CB50190207B4758A3F73A796ED0E7B82643E131",
            "B8E5F13176D2A7A75220028078DBA3BC47EF2265"
        ]
    );
    let mut changed = release.clone();
    changed[10] ^= 1;
    assert!(matches!(
        verify_detached(&keyring, &changed, &signature, when_detached()),
        Err(Error::Forged(_))
    ));
    // Packets cut short are no signature, binary as armoured.
    assert!(matches!(
        verify_detached(&keyring, &release, &signature[..9], when_detached()),
        Err(Error::Malformed(_))
    ));
}

/// Requirement: a detached signature is checked over its file fed in
/// parts as it is read, holding none of it (roadmap M4.158): the verdict is
/// the file's whole, whatever its parts, and a byte changed in the first,
/// a middle or the last part, or nothing fed, is a forgery. Technique:
/// equivalence over every split into three parts at a stride, and a
/// breaker per part. Oracle: the one-part verdict, itself held to `gpgv`'s
/// signers above -- Debian's two RSA 4096 keys over SHA-512.
#[test]
fn a_detached_signature_holds_over_its_file_in_any_parts_and_a_changed_part_is_a_forgery() {
    let keyring = debian();
    let release = common::fixture("openpgp", "trixie-updates.Release");
    let signature = common::fixture("openpgp", "trixie-updates.Release.gpg");
    let whole = verify_detached(&keyring, &release, &signature, when_detached()).expect("signed");
    let fed = |parts: &[&[u8]]| {
        let mut verifier =
            DetachedVerifier::new(&keyring, &signature, when_detached()).expect("a signature");
        for part in parts {
            verifier.update(part).expect("fed");
        }
        verifier.finish()
    };
    let stride = release.len() / 7;
    for first in (0..=release.len()).step_by(stride) {
        for second in (first..=release.len()).step_by(stride) {
            let parts = [
                &release[..first],
                &release[first..second],
                &release[second..],
            ];
            assert_eq!(fed(&parts).as_ref(), Ok(&whole), "{first} {second}");
        }
    }
    let (first, second) = (release.len() / 3, 2 * release.len() / 3);
    for at in [0, release.len() / 2, release.len() - 1] {
        let mut changed = release.clone();
        changed[at] ^= 1;
        let parts = [
            &changed[..first],
            &changed[first..second],
            &changed[second..],
        ];
        assert!(matches!(fed(&parts), Err(Error::Forged(_))), "{at}");
    }
    assert!(matches!(fed(&[]), Err(Error::Forged(_))), "nothing fed");
    // Written to as a stream is fed in parts as well.
    let mut written =
        DetachedVerifier::new(&keyring, &signature, when_detached()).expect("a signature");
    std::io::copy(&mut &release[..], &mut written).expect("written");
    std::io::Write::flush(&mut written).expect("flushed");
    assert_eq!(written.finish(), Ok(whole));
}

/// Requirement: a signature by a trusted key with a critical field this
/// does not understand is no good signature (RFC 9580, 5.2.3.7) and
/// refuses the file before a byte of it is read; the same field not
/// critical is passed over and the signature holds. Technique: a breaker
/// in the hashed area, the field a notation (20) with the critical bit and
/// without. Oracle: RFC 9580, 5.2.3.7, over signatures made here as a
/// signer makes them.
#[test]
fn a_critical_field_not_understood_refuses_the_file_before_it_is_read() {
    let now = SystemTime::now();
    for (field, holds) in [(0x14, true), (0x94, false)] {
        let (key, signature) = common::signer::signed(&[2, field, 0], |digest| {
            digest.update(b"a file").expect("fed");
        });
        let mut keyring = Keyring::default();
        keyring.read(&key).expect("a key");
        let pin = keyring.pins().remove(0);
        let keyring = Keyring::pinned(&key, &[&pin]).expect("pinned");
        let verified = DetachedVerifier::new(&keyring, &signature, now)
            .and_then(|mut verifier| verifier.update(b"a file").and_then(|()| verifier.finish()));
        if holds {
            assert_eq!(
                verified.map(|held| held.signers),
                Ok(keyring.fingerprints()),
                "{field:#x}"
            );
        } else {
            assert!(
                matches!(
                    DetachedVerifier::new(&keyring, &signature, now),
                    Err(Error::Forged(_))
                ),
                "{field:#x}: refused before the file"
            );
            assert!(matches!(verified, Err(Error::Forged(_))), "{field:#x}");
        }
    }
}

/// Verifies: REQ-SIGN-17. Technique: fault-injection. Oracle: specification.
#[test]
fn a_changed_byte_in_what_was_signed_is_a_forgery() {
    let keyring = debian();
    let original = common::fixture("openpgp", "trixie-security.InRelease");
    let text = String::from_utf8(original).expect("text");
    for (from, to) in [
        ("Suite: stable-security", "Suite: stable-securitz"),
        ("Valid-Until: ", "Valid-Until:  "),
        (
            "main/binary-amd64/Packages.xz",
            "main/binary-amd64/Packages.gz",
        ),
    ] {
        assert!(text.contains(from), "{from}");
        let changed = text.replacen(from, to, 1);
        assert!(
            matches!(
                verify(&keyring, changed.as_bytes(), common::then()),
                Err(Error::Forged(_))
            ),
            "{from} -> {to}"
        );
    }
}

/// Verifies: REQ-SIGN-18. Technique: metamorphic.
/// Oracle: relation (the text verified as published).
#[test]
fn what_the_signature_does_not_cover_does_not_matter_and_is_not_returned() {
    // Spaces and tabs at the ends of lines, and CRLF for LF: the canonical
    // form takes both away, as gpgv does.
    let keyring = debian();
    let text =
        String::from_utf8(common::fixture("openpgp", "trixie-updates.InRelease")).expect("text");
    let original = verify(&keyring, text.as_bytes(), common::then()).expect("as published");
    let padded = text.replace("\nOrigin: Debian\n", "\nOrigin: Debian \t\n");
    let crlf = text.replace('\n', "\r\n");
    for variant in [padded, crlf] {
        let verified =
            verify(&keyring, variant.as_bytes(), common::then()).expect("the same message");
        assert_eq!(verified.text, original.text);
    }
}

/// Verifies: REQ-SIGN-18. Technique: partition over the header.
/// Oracle: specification (RFC 9580, 6.2.2.3).
///
/// A conformant `Hash:` header is ignored: each signature is checked by the
/// digest it says it was made with, whatever the header names, and a message
/// without one is read alike.
#[test]
fn a_conformant_hash_header_is_ignored_and_the_signature_s_own_digest_rules() {
    let signer = crafted("test-signer.pgp");
    let text = String::from_utf8(common::fixture("openpgp", "test-signed.txt")).expect("text");
    let then = made(HOUR / 4);
    let original = verify(&signer, text.as_bytes(), then).expect("as signed");
    for header in [
        "Hash: SHA512",
        "Hash: SHA1, SHA3-512",
        "Hash: MD5,RIPEMD160 , SHA224, SHA3-256, SHA384",
        "Hash: SHA256\nHash: SHA512",
    ] {
        let verified = verify(
            &signer,
            text.replace("Hash: SHA256", header).as_bytes(),
            then,
        )
        .unwrap_or_else(|error| panic!("{header}: {}", atomos_error::said(&error)));
        assert_eq!(verified, original, "{header}");
    }
    let headless = text.replace("Hash: SHA256\n", "");
    assert_eq!(
        verify(&signer, headless.as_bytes(), then).expect("without a header"),
        original
    );
}

/// Verifies: REQ-SIGN-18. Technique: exhaustive over which of the
/// fixture's lines are escaped. Oracle: specification (RFC 9580, 7.2) --
/// the message signed unescaped verifies, with the same text.
///
/// Any line of a clear-signed message may be dash-escaped, and is read as
/// the line it stands for: escaping, then reading, is the identity. The
/// escaped empty line is the unit tests' of the module.
#[test]
fn every_line_may_be_escaped_and_is_read_as_the_line_it_stands_for() {
    let signer = crafted("test-signer.pgp");
    let text = String::from_utf8(common::fixture("openpgp", "test-signed.txt")).expect("text");
    let then = made(HOUR / 4);
    let original = verify(&signer, text.as_bytes(), then).expect("as signed");
    let lines = ["Origin: atomos", "Label: a test", "end"];
    for chosen in 0_u32..(1 << lines.len()) {
        let escaped = lines
            .iter()
            .enumerate()
            .filter(|(index, _)| chosen & (1 << index) != 0)
            .fold(text.clone(), |text, (_, line)| {
                text.replace(&format!("\n{line}\n"), &format!("\n- {line}\n"))
            });
        // The fixture's own escaped line, and each one chosen.
        assert_eq!(
            escaped.matches("\n- ").count(),
            1 + usize::try_from(chosen.count_ones()).expect("small"),
            "{escaped}"
        );
        assert_eq!(
            verify(&signer, escaped.as_bytes(), then).expect("escaped"),
            original,
            "{escaped}"
        );
    }
}

/// Verifies: REQ-SIGN-18. Technique: syntax. Oracle: specification.
#[test]
fn nothing_unsigned_may_come_with_it() {
    let keyring = debian();
    let text =
        String::from_utf8(common::fixture("openpgp", "trixie-updates.InRelease")).expect("text");
    for variant in [
        format!("Origin: Evil\n{text}"),
        format!("{text}Origin: Evil\n"),
        text.replace(
            "-----BEGIN PGP SIGNATURE-----",
            "Origin: Evil\n-----BEGIN PGP SIGNATURE-----",
        )
        .replacen("Origin: Evil\n", "-Origin: Evil\n", 1),
    ] {
        assert!(verify(&keyring, variant.as_bytes(), common::then()).is_err());
    }
}

/// Verifies: REQ-SIGN-16. Technique: partition. Oracle: specification.
#[test]
fn without_a_key_the_image_trusts_nothing_holds() {
    let empty = Keyring::default();
    assert!(matches!(
        verify(
            &empty,
            &common::fixture("openpgp", "trixie.InRelease"),
            common::then()
        ),
        Err(Error::Unsigned(_))
    ));
}

/// Verifies: REQ-SIGN-12, REQ-SIGN-16. Technique: partition.
/// Oracle: specification (the expiry dates of the keys in Debian's keyring).
#[test]
fn a_key_that_has_expired_counts_for_nothing() {
    // The bookworm archive subkey that signed the main suite expires in 2031;
    // after that only trixie's keys count -- and after those, nothing.
    let keyring = debian();
    let message = common::fixture("openpgp", "trixie.InRelease");
    let in_2032 = common::moment(1_956_528_000);
    let verified = verify(&keyring, &message, in_2032).expect("trixie's keys still hold");
    assert_eq!(verified.signers.len(), 2, "{:?}", verified.signers);
    let in_2036 = common::moment(2_082_758_400);
    assert!(matches!(
        verify(&keyring, &message, in_2036),
        Err(Error::Unsigned(_))
    ));
}

/// Verifies: REQ-SIGN-16. Technique: partition. Oracle: specification.
#[test]
fn a_signature_made_after_now_is_not_one_yet() {
    let keyring = debian();
    let before = common::moment(1_700_000_000);
    assert!(matches!(
        verify(
            &keyring,
            &common::fixture("openpgp", "trixie-security.InRelease"),
            before
        ),
        Err(Error::Unsigned(_))
    ));
}

// --- a key made for the cases Debian's files never are ---------------------

/// The test key's own keyring, as one of its key files has it.
fn crafted(file: &str) -> Keyring {
    let mut keyring = Keyring::default();
    keyring
        .read(&common::fixture("openpgp", file))
        .expect("the key file reads");
    keyring
}

/// The test key's key file `file`, pinned by `pin`.
fn pinned_key(file: &str, pin: &str) -> Keyring {
    Keyring::pinned(&common::fixture("openpgp", file), &[pin]).expect("the pinned key alone")
}

/// The moment the test key was made, and a time after it.
fn made(seconds_later: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_767_225_600 + seconds_later)
}

const HOUR: u64 = 60 * 60;
const DAY: u64 = 24 * HOUR;

/// Verifies: REQ-SIGN-12, REQ-SIGN-13. Technique: partition. Oracle: specification.
#[test]
fn a_signing_subkey_and_a_signing_primary_are_both_good() {
    let signer = crafted("test-signer.pgp");
    let by_subkey = verify(
        &signer,
        &common::fixture("openpgp", "test-signed.txt"),
        made(HOUR / 4),
    )
    .expect("good");
    assert_eq!(
        by_subkey.text,
        "Origin: atomos\nLabel: a test\n-- a line with dashes\nend\n"
    );
    let by_primary = verify(
        &signer,
        &common::fixture("openpgp", "test-by-primary.txt"),
        made(HOUR / 4),
    )
    .expect("good");
    assert_ne!(by_subkey.signers, by_primary.signers, "two keys");
}

/// Verifies: REQ-SIGN-13. Technique: partition. Oracle: specification.
#[test]
fn a_primary_whose_newest_self_signature_does_not_sign_signs_nothing() {
    let certifies = crafted("test-primary-certifies.pgp");
    assert!(matches!(
        verify(
            &certifies,
            &common::fixture("openpgp", "test-by-primary.txt"),
            made(3 * HOUR / 4)
        ),
        Err(Error::Unsigned(_))
    ));
    // The subkey still does.
    verify(
        &certifies,
        &common::fixture("openpgp", "test-signed.txt"),
        made(3 * HOUR / 4),
    )
    .expect("the subkey");
}

/// Verifies: REQ-SIGN-22, REQ-SIGN-23. Technique: partition. Oracle: specification.
#[test]
fn a_primary_anchored_by_its_pin_signs_whatever_its_own_signatures_say() {
    // Q-283: a key atomos pins by the SHA-256 of its key packet signs with
    // its primary on that alone -- here one whose own newest signature says
    // it does not sign -- and a pin names the key its file holds.
    let file = common::fixture("openpgp", "test-primary-certifies.pgp");
    let unpinned = crafted("test-primary-certifies.pgp");
    let primary = unpinned.fingerprints().remove(0);
    let pin = unpinned.pins().remove(0);
    assert_eq!(pin.len(), 64, "SHA-256, in hex: {pin}");
    assert!(
        matches!(
            Keyring::pinned(&file, &[&"0".repeat(64)]),
            Err(Error::Unpinned { .. })
        ),
        "no such key"
    );
    // Its fingerprint, SHA-1, names the key and pins nothing.
    assert!(
        matches!(
            Keyring::pinned(&file, &[&primary]),
            Err(Error::Unpinned { .. })
        ),
        "a fingerprint is no pin"
    );
    assert!(
        verify(
            &unpinned,
            &common::fixture("openpgp", "test-by-primary.txt"),
            made(HOUR / 4)
        )
        .is_err(),
        "not yet"
    );
    let certifies =
        Keyring::pinned(&file, &[&pin.to_ascii_uppercase()]).expect("held, in either case");
    let verified = verify(
        &certifies,
        &common::fixture("openpgp", "test-by-primary.txt"),
        made(HOUR / 4),
    )
    .expect("signed by the anchored primary");
    // Said by its fingerprint, the name it is published by.
    assert_eq!(verified.signers, [primary]);
    // What it signs is still held to its signature.
    let mut changed = common::fixture("openpgp", "test-by-primary.txt");
    let at = changed.iter().position(|&b| b == b'O').expect("a letter");
    changed[at] = b'X';
    assert!(matches!(
        verify(&certifies, &changed, made(HOUR / 4)),
        Err(Error::Forged(_))
    ));
}

/// Verifies: REQ-SIGN-22, REQ-SIGN-24. Technique: partition. Oracle: specification.
#[test]
fn a_pinned_key_s_revocation_over_sha1_ends_it_as_its_other_signatures_cannot_vouch() {
    // The case pinning exists for: an RSA-3072 key whose self-signatures
    // are over SHA-1, signing over SHA-256. Unpinned it signs nothing, its
    // own word counting for nothing; pinned it signs. Its revocation of
    // itself, over SHA-1 as well, still ends it, pinned or not: honouring a
    // revocation can only refuse.
    let message = common::fixture("openpgp", "test-by-sha1-key.txt");
    let aged = crafted("test-sha1-key.pgp");
    assert!(
        verify(&aged, &message, made(HOUR / 4)).is_err(),
        "a SHA-1 self-signature vouches for nothing"
    );
    let pin = aged.pins().remove(0);
    let aged = pinned_key("test-sha1-key.pgp", &pin);
    verify(&aged, &message, made(HOUR / 4)).expect("signed by the pinned key");

    let revoked = pinned_key("test-sha1-key-revoked.pgp", &pin);
    assert_eq!(revoked.pins(), std::slice::from_ref(&pin), "one key");
    let Err(Error::Unsigned(why)) = verify(&revoked, &message, made(HOUR / 4)) else {
        panic!("signed by a pinned key that revoked itself over SHA-1");
    };
    assert!(
        why.ends_with("not a key the image trusts to sign now"),
        "{why}"
    );
}

/// Verifies: REQ-SIGN-22. Technique: partition. Oracle: specification.
#[test]
fn a_pinned_primary_that_revoked_itself_signs_nothing() {
    // The same key, its revocation of itself taken in: anchored or not, it
    // signs nothing -- a pin vouches for the key material, never against
    // the key's own word that it is done.
    let pin = crafted("test-primary-revoked.pgp").pins().remove(0);
    assert_eq!(
        pin,
        crafted("test-primary-certifies.pgp").pins().remove(0),
        "one key"
    );
    let revoked = pinned_key("test-primary-revoked.pgp", &pin);
    let Err(Error::Unsigned(why)) = verify(
        &revoked,
        &common::fixture("openpgp", "test-by-primary.txt"),
        made(HOUR / 4),
    ) else {
        panic!("signed by an anchored key that revoked itself");
    };
    assert!(
        why.ends_with("not a key the image trusts to sign now"),
        "{why}"
    );
}

// --- what a pinned primary binds (decision 0024, amended 2026-12-24) --------

/// Verifies: REQ-SIGN-22. Technique: partition.
/// Oracle: specification (the unpinned rule's verdict on the same files).
///
/// A signing subkey of a pinned primary signs where it would
/// under the primary unpinned -- its binding by the primary holding, backed
/// by the subkey, neither of them revoked or expired -- and not otherwise.
/// The cases: a subkey's standing, each a key file of the crafted key's.
#[test]
fn a_pinned_primary_s_subkey_signs_where_its_binding_holds_and_nowhere_else() {
    let pin = crafted("test-signer.pgp").pins().remove(0);
    let signed = common::fixture("openpgp", "test-signed.txt");
    let unsigned = |file: &str, at: u64| {
        let Err(Error::Unsigned(why)) = verify(&pinned_key(file, &pin), &signed, made(at)) else {
            panic!("{file}: signed by its subkey at {at}");
        };
        assert!(
            why.ends_with("not a key the image trusts to sign now"),
            "{file}: {why}"
        );
    };
    // An [SC] primary's subkey, and a [C] primary's: each signs.
    for (file, at) in [
        ("test-signer.pgp", HOUR / 4),
        ("test-primary-certifies.pgp", 3 * HOUR / 4),
    ] {
        verify(&pinned_key(file, &pin), &signed, made(at))
            .unwrap_or_else(|error| panic!("{file}: {}", atomos_error::said(&error)));
    }
    // Past the two days its binding gives it, revoked, without its
    // back-signature, under a primary that revoked itself: none signs.
    unsigned("test-signer.pgp", 3 * DAY);
    unsigned("test-revoked.pgp", 2 * HOUR);
    unsigned("test-no-backsig.pgp", HOUR / 4);
    unsigned("test-primary-revoked.pgp", HOUR / 4);
}

/// The certifier's key file `file`, pinned by its primary's pin.
fn certifier(file: &str) -> Keyring {
    pinned_key(file, &crafted("test-certifier.pgp").pins().remove(0))
}

/// Verifies: REQ-SIGN-22, REQ-SIGN-12. Technique: partition, differential.
/// Oracle: reference (`gpgv` and `sqv`).
///
/// Of a pinned primary that only certifies, the subkeys it
/// bound to sign over SHA-256 and that signed it back sign; one bound over
/// SHA-1, one whose back-signature is another subkey's, and one that
/// encrypts sign nothing. The cases: a binding's classes; decided by the
/// unpinned rule, and by `gpgv` and `sqv` -- which differ for the
/// binding over SHA-1 alone, the cryptography standard of 2026-12-13
/// refusing what both still accept.
#[test]
fn a_certifying_pinned_primary_s_subkeys_sign_by_a_binding_that_counts() {
    let message = |file: &str| common::fixture("openpgp", file);
    let at = made(HOUR);
    for keyring in [
        certifier("test-certifier.pgp"),
        crafted("test-certifier.pgp"),
    ] {
        for file in ["test-by-bound-subkey.txt", "test-by-second-subkey.txt"] {
            verify(&keyring, &message(file), at)
                .unwrap_or_else(|error| panic!("{file}: {}", atomos_error::said(&error)));
        }
        assert!(
            matches!(
                verify(&keyring, &message("test-by-sha1-bound-subkey.txt"), at),
                Err(Error::Unsigned(_))
            ),
            "bound over SHA-1"
        );
    }
    let foreign = certifier("test-foreign-backsig.pgp");
    assert!(
        matches!(
            verify(&foreign, &message("test-by-bound-subkey.txt"), at),
            Err(Error::Unsigned(_))
        ),
        "backed by another key"
    );
    verify(&foreign, &message("test-by-second-subkey.txt"), at).expect("its own back-signature");
    for (file, signed, ours) in [
        ("test-certifier.pgp", "test-by-bound-subkey.txt", true),
        ("test-certifier.pgp", "test-by-second-subkey.txt", true),
        (
            "test-foreign-backsig.pgp",
            "test-by-bound-subkey.txt",
            false,
        ),
        (
            "test-foreign-backsig.pgp",
            "test-by-second-subkey.txt",
            true,
        ),
    ] {
        let keyring = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/openpgp")
            .join(file);
        assert_eq!(
            (
                holds_by("gpgv", &keyring, &message(signed)),
                holds_by("sqv", &keyring, &message(signed))
            ),
            (ours, ours),
            "{file}, {signed}"
        );
    }
}

/// Verifies: REQ-SIGN-22, REQ-SIGN-192. Technique: partition.
/// Oracle: specification (the fingerprint each project publishes for its
/// signing subkey, and `gpgv`, which takes a signature by a key expired
/// since as good).
///
/// The release keys of OpenSSL, expat and pcre2 -- each a
/// primary that only certifies, signing by a subkey -- pinned as their
/// recipes pin them, sign their releases by the subkey each project
/// publishes. The cases: the real keys and the real signatures of OpenSSL
/// 3.5.10, expat 2.11.0 and pcre2 10.50, over bytes that are not the
/// release: the signer found and trusted, the signature then held to the
/// bytes (the releases themselves verified on a build VM with `gpgv` and
/// `sqv`, 2026-12-24, as the corelibs block's evidence), and again for
/// releases years on, past every end the keys say.
#[test]
fn openssl_s_expat_s_and_pcre2_s_pinned_keys_sign_by_their_published_subkeys() {
    let openssl = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../atomos-base-line/data/keys/openssl.asc"),
    )
    .expect("OpenSSL's key, as its recipe carries it");
    // A moment after the last of the three was signed, before expat's key
    // ends (2026-12-28): 2026-12-24 00:00 UTC; and 2030-01-01 00:00 UTC.
    let now = common::moment(1_798_070_400);
    let years_on = common::moment(1_893_456_000);
    for (key, pin, signature, subkey) in [
        (
            openssl,
            "3de6a2b365b2f880cb26e7aed326eb5e4607e46a2738c3fb4aa49ecd73bc4b23",
            "openssl-3.5.10.tar.gz.asc",
            "C46ED3F2CBEFDA1FDAADA44264ED7B1DCCE71CB2",
        ),
        (
            common::fixture("openpgp", "expat-release-key.asc"),
            "0c7c540cd80c8d7e79beb6a9e6090f818aa1d3cacbc94ff2cbff0540efd94d7b",
            "expat-2.11.0.tar.xz.asc",
            "CB8DE70A90CFBF6C3BF5CC5696262ACFFBD3AEC6",
        ),
        (
            common::fixture("openpgp", "pcre2-release-key.asc"),
            "5576223d2fc196bccdcca722b2e7a59a2336b6581b4a37149b7c72847c325c63",
            "pcre2-10.50.tar.bz2.sig",
            "BACF71F10404D5761C09D392021DE40BFB63B406",
        ),
    ] {
        let keyring = Keyring::pinned(&key, &[pin]).expect("the pinned key alone");
        let signature = common::fixture("openpgp", signature);
        match verify_detached(&keyring, b"not the release", &signature, now) {
            Err(Error::Forged(by)) => assert_eq!(by, subkey),
            other => panic!("{subkey}: {other:?}"),
        }
        // For releases, years on, past every end the three keys say: each
        // certificate as carried keeps the binding that held when it signed.
        match verify_detached(
            &keyring.when_signed(),
            b"not the release",
            &signature,
            years_on,
        ) {
            Err(Error::Forged(by)) => assert_eq!(by, subkey),
            other => panic!("{subkey}, years on: {other:?}"),
        }
    }
}

/// Verifies: REQ-SIGN-192. Requirement: once expat's release key has ended
/// (2026-12-28 19:31:59 UTC), a keyring for releases still trusts its subkey
/// for expat 2.11.0, signed while it lasted, and a keyring judged at the
/// check's moment -- the archive's -- no longer does (the corelibs ruling of
/// 2026-12-24, item 10). Technique: the real key and signature over bytes that
/// are not the release, checked a day after the end: the signer trusted shows
/// as a forgery, the signer refused as no signature that holds. Oracle: `gpgv`,
/// which takes a signature by a key expired since as good.
#[test]
fn expat_s_release_stays_checkable_once_its_key_has_ended() {
    let key = common::fixture("openpgp", "expat-release-key.asc");
    let pin = "0c7c540cd80c8d7e79beb6a9e6090f818aa1d3cacbc94ff2cbff0540efd94d7b";
    let signature = common::fixture("openpgp", "expat-2.11.0.tar.xz.asc");
    let after = common::moment(1_798_486_319 + 86_400);
    let checked = Keyring::pinned(&key, &[pin]).expect("the pinned key alone");
    assert!(matches!(
        verify_detached(&checked, b"not the release", &signature, after),
        Err(Error::Unsigned(_))
    ));
    match verify_detached(
        &checked.when_signed(),
        b"not the release",
        &signature,
        after,
    ) {
        Err(Error::Forged(by)) => assert_eq!(by, "CB8DE70A90CFBF6C3BF5CC5696262ACFFBD3AEC6"),
        other => panic!("{other:?}"),
    }
    // Another project's key, judged when the signature was made, does not
    // take it, and says when it judged.
    let pcre2 = Keyring::pinned(
        &common::fixture("openpgp", "pcre2-release-key.asc"),
        &["5576223d2fc196bccdcca722b2e7a59a2336b6581b4a37149b7c72847c325c63"],
    )
    .expect("pcre2's key alone")
    .when_signed();
    assert_eq!(
        verify_detached(&pcre2, b"not the release", &signature, after),
        Err(Error::Unsigned(
            "CB8DE70A90CFBF6C3BF5CC5696262ACFFBD3AEC6: not a key the image trusts to sign when it \
             was made"
                .to_owned()
        ))
    );
}

/// Verifies: REQ-SIGN-192, REQ-SIGN-193. Requirement: what a signature that
/// holds says besides that it holds includes when its signer's key stops
/// signing -- a subkey at its binding's end, a key that does not end never --
/// and a signature by a subkey that has ended since holds for releases, still
/// saying that end. Technique: the crafted signer's two messages, one by its
/// subkey (which lasts two days), checked within its life and a month on, one
/// by its primary (which does not end). Oracle: `gpg --show-keys` of its key
/// file, and `gpgv`, which takes test-signed.txt as good on 2026-12-25.
#[test]
fn a_signature_that_holds_says_when_its_key_stops_signing() {
    let by_subkey = verify(
        &crafted("test-signer.pgp"),
        &common::fixture("openpgp", "test-signed.txt"),
        made(HOUR),
    )
    .expect("within its two days");
    assert_eq!(by_subkey.ends, [Some(1_767_398_400)]);
    // A month on, past the subkey's end: judged now it signs no more; for
    // releases it still vouches for what it signed, and says it has ended.
    let signed = common::fixture("openpgp", "test-signed.txt");
    assert!(matches!(
        verify(&crafted("test-signer.pgp"), &signed, made(30 * DAY)),
        Err(Error::Unsigned(_))
    ));
    let for_releases = verify(
        &crafted("test-signer.pgp").when_signed(),
        &signed,
        made(30 * DAY),
    )
    .expect("signed while its subkey lasted");
    assert_eq!(
        for_releases.signers,
        ["3A94C366BC7FF9633CFC9C36619AD0185CDD4D49"]
    );
    assert_eq!(for_releases.ends, [Some(1_767_398_400)]);
    let by_primary = verify(
        &crafted("test-signer.pgp"),
        &common::fixture("openpgp", "test-by-primary.txt"),
        made(HOUR / 4),
    )
    .expect("by the primary");
    assert_eq!(by_primary.ends, [None]);
}

/// Verifies: REQ-SIGN-11. Technique: partition. Oracle: specification.
#[test]
fn a_signature_over_sha1_counts_for_nothing() {
    let Err(Error::Unsigned(why)) = verify(
        &crafted("test-signer.pgp"),
        &common::fixture("openpgp", "test-sha1.txt"),
        made(HOUR / 4),
    ) else {
        panic!("SHA-1 can be collided");
    };
    assert!(why.contains("too weak"), "{why}");
}

/// Verifies: REQ-SIGN-12. Technique: partition. Oracle: specification.
#[test]
fn a_signature_ends_when_it_says_and_a_subkey_when_its_binding_does() {
    let signer = crafted("test-signer.pgp");
    verify(
        &signer,
        &common::fixture("openpgp", "test-expires.txt"),
        made(HOUR),
    )
    .expect("within its day");
    assert!(matches!(
        verify(
            &signer,
            &common::fixture("openpgp", "test-expires.txt"),
            made(DAY + HOUR)
        ),
        Err(Error::Unsigned(_))
    ));
    // The subkey itself lasts two days.
    verify(
        &signer,
        &common::fixture("openpgp", "test-signed.txt"),
        made(DAY + HOUR),
    )
    .expect("within its two days");
    assert!(matches!(
        verify(
            &signer,
            &common::fixture("openpgp", "test-signed.txt"),
            made(3 * DAY)
        ),
        Err(Error::Unsigned(_))
    ));
}

/// Verifies: REQ-SIGN-12. Technique: partition. Oracle: specification.
#[test]
fn a_revoked_subkey_signs_nothing() {
    assert!(matches!(
        verify(
            &crafted("test-revoked.pgp"),
            &common::fixture("openpgp", "test-signed.txt"),
            made(2 * HOUR)
        ),
        Err(Error::Unsigned(_))
    ));
}

/// Verifies: REQ-SIGN-12. Technique: partition. Oracle: specification.
#[test]
fn a_subkey_that_has_not_signed_its_binding_back_signs_nothing() {
    // Without the cross-signature anybody could bind somebody else's subkey to
    // their own primary and claim its signatures.
    assert!(matches!(
        verify(
            &crafted("test-no-backsig.pgp"),
            &common::fixture("openpgp", "test-signed.txt"),
            made(HOUR / 4)
        ),
        Err(Error::Unsigned(_))
    ));
}

/// Verifies: REQ-SIGN-16. Technique: partition. Oracle: specification.
#[test]
fn before_a_key_was_made_it_signs_nothing() {
    assert!(matches!(
        verify(
            &crafted("test-signer.pgp"),
            &common::fixture("openpgp", "test-signed.txt"),
            made(0) - Duration::from_secs(2 * HOUR)
        ),
        Err(Error::Unsigned(_))
    ));
}

/// Verifies: REQ-SIGN-11. Technique: partition.
/// Oracle: relation (the verdict and the text of the same message over SHA-256).
#[test]
fn signatures_over_sha384_and_sha512_hold_as_one_over_sha256_does() {
    let signer = crafted("test-signer.pgp");
    let by_sha256 = verify(
        &signer,
        &common::fixture("openpgp", "test-signed.txt"),
        made(HOUR / 4),
    )
    .expect("good");
    for file in ["test-sha384.txt", "test-sha512.txt"] {
        let verified =
            verify(&signer, &common::fixture("openpgp", file), made(HOUR / 4)).expect(file);
        assert_eq!(
            verified, by_sha256,
            "{file}: the same text, by the same key"
        );
    }
}

/// Verifies: REQ-SIGN-18. Technique: boundary. Oracle: specification.
#[test]
fn a_message_of_no_lines_is_the_empty_text() {
    let verified = verify(
        &crafted("test-signer.pgp"),
        &common::fixture("openpgp", "test-empty.txt"),
        made(HOUR / 4),
    )
    .expect("signed");
    assert_eq!(verified.text, "", "not a line of nothing");
}

/// Verifies: REQ-SIGN-12. Technique: partition. Oracle: specification.
#[test]
fn a_revoked_primary_signs_nothing_and_its_subkey_nothing_either() {
    let signed = common::fixture("openpgp", "test-signed.txt");
    verify(&crafted("test-signer.pgp"), &signed, made(HOUR / 4)).expect("before it was revoked");
    let Err(Error::Unsigned(why)) = verify(
        &crafted("test-primary-revoked.pgp"),
        &signed,
        made(HOUR / 4),
    ) else {
        panic!("signed by a subkey of a revoked key");
    };
    assert!(
        why.ends_with("not a key the image trusts to sign now"),
        "{why}"
    );
}

#[test]
fn a_message_that_cannot_be_one_is_refused_for_what_it_is() {
    let signer = crafted("test-signer.pgp");
    let text = String::from_utf8(common::fixture("openpgp", "test-signed.txt")).expect("text");
    let refused = |message: &[u8], then: SystemTime| match verify(&signer, message, then) {
        Err(Error::Malformed(cause)) => cause,
        other => panic!("{other:?}"),
    };
    let then = made(HOUR / 4);
    assert_eq!(
        refused(&vec![b'\n'; (16 << 20) + 1], then),
        Malformed::Bound(format!(
            "a signed message of {} bytes, past the {} this reads",
            (16 << 20) + 1,
            16 << 20
        ))
    );
    assert_eq!(
        refused(&[text.as_bytes(), b"\xff"].concat(), then),
        Malformed::Armour("a signed message that is not UTF-8".to_owned())
    );
    // A `Hash:` header that is no list of the registry's names (RFC 9580,
    // 6.2.2.3).
    for (header, name) in [
        ("Hash: SHA256, anything", "anything"),
        ("Hash: SHA256,", ""),
        ("Hash: sha256", "sha256"),
        ("Hash:", ""),
    ] {
        assert_eq!(
            refused(text.replace("Hash: SHA256", header).as_bytes(), then),
            Malformed::Header(format!(
                "a `Hash:` header that lists {name:?}, the name of no hash algorithm"
            ))
        );
    }
    assert_eq!(
        refused(
            text.replace("Hash: SHA256", "Charset: UTF-8").as_bytes(),
            then
        ),
        Malformed::Header("a header on a clear-signed message other than `Hash:`".to_owned())
    );
    let (head, _) = text.split_once("\n\n").expect("headers, then the text");
    assert_eq!(
        refused(head.as_bytes(), then),
        Malformed::Armour("a signed message that ends in its headers".to_owned())
    );
    let (unsigned, _) = text
        .split_once("-----BEGIN PGP SIGNATURE-----")
        .expect("a signature");
    assert_eq!(
        refused(unsigned.as_bytes(), then),
        Malformed::Armour("a signed message with no signature".to_owned())
    );
}

// --- the oracles ------------------------------------------------------------

/// What `sqv` -- the verifier apt runs -- says of a message: whether it holds,
/// and the text it authenticates.
fn sqv(message: &[u8]) -> (bool, String) {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-sqv-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let work = temporary.path();
    let (signed, out) = (work.join("InRelease"), work.join("out"));
    std::fs::write(&signed, message).expect("written");
    let keyring = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../atomos-modules/data/debian-archive-keyring.pgp");
    let status = atomos_testkit::run::command("sqv")
        .arg("--keyring")
        .arg(&keyring)
        .arg("--cleartext")
        .arg("--output")
        .arg(&out)
        .arg(&signed)
        .output()
        .expect("sqv runs")
        .status;
    let text = std::fs::read_to_string(&out).unwrap_or_default();
    (status.success(), text)
}

/// Whether `gpgv` says a message holds.
fn gpgv(message: &[u8]) -> bool {
    use std::io::Write as _;
    let keyring = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../atomos-modules/data/debian-archive-keyring.pgp");
    let mut child = atomos_testkit::run::command("gpgv")
        .arg("--keyring")
        .arg(&keyring)
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("gpgv runs");
    let _ = child.stdin.take().expect("stdin").write_all(message);
    atomos_testkit::run::reaped(&mut child, atomos_testkit::timeout::Timeout::Answer)
        .expect("gpgv ends")
        .success()
}

/// Whether `program` -- `gpgv` or `sqv` -- says the clear-signed `message`
/// holds under the key file `keyring`.
fn holds_by(program: &str, keyring: &Path, message: &[u8]) -> bool {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-oracle-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let (signed, out) = (
        temporary.path().join("signed"),
        temporary.path().join("out"),
    );
    std::fs::write(&signed, message).expect("written");
    let mut command = atomos_testkit::run::command(program);
    command.arg("--keyring").arg(keyring);
    if program == "sqv" {
        command.arg("--cleartext").arg("--output").arg(&out);
    }
    command
        .arg(&signed)
        .output()
        .unwrap_or_else(|error| panic!("{program} runs: {}", atomos_error::said(&error)))
        .status
        .success()
}

/// Whether `sqv` and `gpgv` say `signature` holds over `data`, detached.
fn detached_verdicts(data: &[u8], signature: &[u8]) -> (bool, bool) {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-detached-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let work = temporary.path();
    let (file, signed) = (work.join("Release"), work.join("Release.gpg"));
    std::fs::write(&file, data).expect("written");
    std::fs::write(&signed, signature).expect("written");
    let keyring = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../atomos-modules/data/debian-archive-keyring.pgp");
    let holds = |program: &str| {
        atomos_testkit::run::command(program)
            .arg("--keyring")
            .arg(&keyring)
            .arg(&signed)
            .arg(&file)
            .output()
            .unwrap_or_else(|error| panic!("{program} runs: {}", atomos_error::said(&error)))
            .status
            .success()
    };

    (holds("sqv"), holds("gpgv"))
}

/// One way a forger, a broken mirror or a careless editor changes a file.
#[derive(Debug, Clone)]
enum Edit {
    /// A byte becomes another printable one.
    Replace(usize, u8),
    /// A byte goes.
    Delete(usize),
    /// A byte arrives.
    Insert(usize, u8),
    /// A line is written twice.
    Repeat(usize),
}

impl Edit {
    fn apply(&self, file: &[u8]) -> Vec<u8> {
        let mut out = file.to_vec();
        let at = |fraction: usize| fraction % out.len().max(1);
        match *self {
            Self::Replace(fraction, byte) => {
                let position = at(fraction);
                out[position] = byte;
            }
            Self::Delete(fraction) => {
                let position = at(fraction);
                out.remove(position);
            }
            Self::Insert(fraction, byte) => {
                let position = at(fraction);
                out.insert(position, byte);
            }
            Self::Repeat(fraction) => {
                let position = at(fraction);
                let start = out[..position]
                    .iter()
                    .rposition(|&b| b == b'\n')
                    .map_or(0, |n| n + 1);
                let end = out[position..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map_or(out.len(), |n| position + n + 1);
                let line = out[start..end].to_vec();
                out.splice(end..end, line);
            }
        }
        out
    }
}

/// Whether a refusal where `sqv` accepts is one this verifier declares:
/// a form it refuses and `sqv` reads (the [`Malformed`] causes that say so:
/// armour that only nearly says where a part starts, a header that is no
/// list of hash names, a packet it cannot frame after the good signatures,
/// a signature of the other type) -- or a signature beside a good one that
/// this cannot read or that does not hold, by a trusted key, which refuses
/// the file here as it does for gpgv (`gnupg` false), where sqv lets the
/// good one carry it.
fn declared_strictness<T>(ours: &Result<T, Error>, gnupg: bool) -> bool {
    match ours {
        Err(Error::Malformed(Malformed::Packet(_)) | Error::Forged(_)) => !gnupg,
        Err(Error::Malformed(cause)) => matches!(
            cause,
            Malformed::Armour(_)
                | Malformed::Header(_)
                | Malformed::Framing(_)
                | Malformed::SignatureType(_)
        ),
        _ => false,
    }
}

fn edit() -> impl proptest::strategy::Strategy<Value = Edit> {
    use proptest::prelude::*;
    // What an edit writes is what a text file holds: letters, digits, the
    // characters armour and dash-escaping are made of, and white space.
    let byte = prop_oneof![
        prop::sample::select(b" \t\n\r-:=+/AZaz09".to_vec()),
        0x20u8..0x7f,
    ];
    prop_oneof![
        (any::<usize>(), byte.clone()).prop_map(|(at, byte)| Edit::Replace(at, byte)),
        any::<usize>().prop_map(Edit::Delete),
        (any::<usize>(), byte).prop_map(|(at, byte)| Edit::Insert(at, byte)),
        any::<usize>().prop_map(Edit::Repeat),
    ]
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::with_cases(
        400,
        "More than the tier's count: most edits land in text the signature covers, where \
        every verifier refuses alike; the few that reach the armour or the signature are \
        what tells the three apart."
    ))]

    /// Verifies: REQ-SIGN-25, REQ-SIGN-18. Technique: differential, property.
    /// Oracle: reference (`sqv` and `gpgv`).
    #[test]
    #[ignore = "an oracle: needs sqv and gpgv, and the mechanism stage runs it"]
    fn every_verdict_is_the_one_sqv_and_gpgv_give(
        suite in 0..SUITES.len(),
        edits in proptest::collection::vec(edit(), 1..3),
    ) {
        let original = common::fixture("openpgp", SUITES[suite].0);
        let message = edits.iter().fold(original, |file, edit| edit.apply(&file));
        let ours = verify(&debian(), &message, SystemTime::now());
        let (theirs, authenticated) = sqv(&message);
        let gnupg = gpgv(&message);
        // Never more lenient: what apt's verifier refuses, this refuses --
        // and where gpgv agrees with it, gpgv's refusal counts the same.
        proptest::prop_assert!(ours.is_err() || theirs, "{:?}", edits);
        proptest::prop_assert!(ours.is_err() || gnupg || theirs != gnupg, "{:?}", edits);
        // Stricter only where this declares it.
        if theirs && ours.is_err() {
            proptest::prop_assert!(declared_strictness(&ours, gnupg), "{:?} -> {:?}", edits, ours);
        }
        if let Ok(verified) = ours {
            // The text sqv authenticates, without the line-end spaces and
            // tabs no signature covers, is the text this returns.
            let canonical = authenticated.lines().fold(String::new(), |mut text, line| {
                text.push_str(line.trim_end_matches([' ', '\t']));
                text.push('\n');
                text
            });
            proptest::prop_assert_eq!(verified.text, canonical, "{:?}", edits);
        }
    }
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::with_cases(
        300,
        "More than the tier's count, for the same reason; fewer than above, as half the cases \
        edit the signature itself, where an edit always counts."
    ))]

    /// Verifies: REQ-SIGN-25, REQ-SIGN-21. Technique: differential, property.
    /// Oracle: reference (`sqv` and `gpgv`).
    #[test]
    #[ignore = "an oracle: needs sqv and gpgv, and the mechanism stage runs it"]
    fn every_verdict_on_a_detached_signature_is_the_one_sqv_and_gpgv_give(
        on_the_signature in proptest::bool::ANY,
        edits in proptest::collection::vec(edit(), 1..3),
    ) {
        let (mut data, mut signature) = (
            common::fixture("openpgp", "trixie-updates.Release"),
            common::fixture("openpgp", "trixie-updates.Release.gpg"),
        );
        let edited = if on_the_signature { &mut signature } else { &mut data };
        *edited = edits.iter().fold(edited.clone(), |file, edit| edit.apply(&file));
        let ours = verify_detached(&debian(), &data, &signature, SystemTime::now());
        let (theirs, gnupg) = detached_verdicts(&data, &signature);
        // Never more lenient, as for a clear-signed message: what apt's
        // verifier refuses, this refuses -- and where gpgv agrees with it,
        // gpgv's refusal counts the same. A signature of a version neither
        // reads, beside a good one, is left out here and by sqv, and gpgv
        // refuses the file over it.
        proptest::prop_assert!(ours.is_err() || theirs, "{:?}", edits);
        proptest::prop_assert!(ours.is_err() || gnupg || theirs != gnupg, "{:?}", edits);
        // Stricter only where this declares it, as for a clear-signed
        // message.
        if theirs && ours.is_err() {
            proptest::prop_assert!(declared_strictness(&ours, gnupg), "{:?} -> {:?}", edits, ours);
        }
    }
}
