// SPDX-License-Identifier: Apache-2.0

//! The secrets a machine keeps sealed on its ESP -- the SSH host key, the
//! vault's passphrase -- held by PID 1 to how atomos seals them before
//! anything opens them (decisions 0065, 0258): held to credentials systemd
//! 257 sealed itself, every way it seals one (`atomos_testkit::credentials`).

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use atomos_init::sealed_key::{
    BOUND, Form, HOST_KEY, Handed, Kept, LARGEST, POLICED, Pcrs, Refusal, SHA256, Sealing, Spread,
    VAULT, base64, check, hand, spread_onto,
};
use atomos_testkit::credentials::{
    HOST, HOST_AND_TPM2_WITH_PUBLIC_KEY, NULL, POLICY_KEY, SEALED as SEALED_SO, STAGED, TPM2,
};
use atomos_testkit::decision_table::{Condition, judge_by};
use proptest::prelude::*;

/// Where the fixture sealed as atomos seals holds each field this reads,
/// decoded: the TPM's header after the credential's, of 32 bytes and an IV
/// of 12 padded to 48; the public key's after the TPM's 20 bytes, its
/// object of 240 and its policy of 32, padded to 344.
const TPM_HEADER: usize = 48;
const KEY_HEADER: usize = 344;

/// `bytes` in standard base64, padded, as `systemd-creds` writes it.
fn encoded(bytes: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    for chunk in bytes.chunks(3) {
        let mut value = 0u32;
        for (index, byte) in chunk.iter().enumerate() {
            value |= u32::from(*byte) << (16 - 8 * index);
        }
        for index in 0..4 {
            if index <= chunk.len() {
                out.push(ALPHABET[((value >> (18 - 6 * index)) & 63) as usize]);
            } else {
                out.push(b'=');
            }
        }
    }
    out
}

/// The fixture sealed as atomos seals, decoded, changed by `change`, and
/// encoded again.
fn changed(change: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut credential = base64(SEALED_SO).expect("base64");
    change(&mut credential);
    encoded(&credential)
}

#[test]
fn a_key_sealed_as_atomos_seals_it_is_accepted_and_every_other_sealing_refused() {
    assert_eq!(check(SEALED_SO, POLICY_KEY, &HOST_KEY), Ok(Form::Full));
    for (credential, sealing, said) in [
        (
            NULL,
            Sealing::Null,
            "it is sealed with systemd's null key, which anyone may seal with",
        ),
        (
            HOST,
            Sealing::Host,
            "it is sealed with a host secret alone, not to the TPM",
        ),
        (
            TPM2,
            Sealing::Tpm2,
            "it is sealed to the TPM by PCR values alone, not by the image's policy",
        ),
        (
            HOST_AND_TPM2_WITH_PUBLIC_KEY,
            Sealing::HostAndTpm2WithPublicKey,
            "it is sealed with a host secret beside the TPM, which atomos never seals with",
        ),
    ] {
        let refused = check(credential, POLICY_KEY, &HOST_KEY).expect_err(said);
        assert_eq!(refused, Refusal::Sealed(sealing));
        assert_eq!(refused.to_string(), said);
    }
    // The one sealing accepted, said as itself where it is named.
    assert_eq!(
        Sealing::Tpm2WithPublicKey.to_string(),
        "to the TPM by a signed PCR policy"
    );
    // An ID systemd may add, named by its bytes.
    let other = changed(|credential| credential[0] ^= 1);
    let refused = check(&other, POLICY_KEY, &HOST_KEY).expect_err("another ID");
    assert_eq!(
        refused.to_string(),
        "it is sealed in a way atomos never seals (fbf7eb9341e3412ca1a436f95a29362f)"
    );
}

#[test]
fn a_key_sealed_to_another_public_key_or_other_pcrs_is_refused() {
    // The same credential held to another image's key.
    let other_key = String::from_utf8(POLICY_KEY.to_vec())
        .expect("PEM")
        .replacen('A', "B", 1);
    assert_eq!(
        check(SEALED_SO, other_key.as_bytes(), &HOST_KEY),
        Err(Refusal::OtherKey)
    );
    assert_eq!(check(SEALED_SO, b"", &HOST_KEY), Err(Refusal::OtherKey));
    // Where the fixture holds each field, as systemd wrote it.
    let decoded = base64(SEALED_SO).expect("base64");
    assert_eq!(decoded[TPM_HEADER..TPM_HEADER + 8], BOUND.to_le_bytes());
    assert_eq!(
        decoded[TPM_HEADER + 8..TPM_HEADER + 10],
        SHA256.to_le_bytes()
    );
    assert_eq!(decoded[KEY_HEADER..KEY_HEADER + 8], POLICED.to_le_bytes());
    // PCR 7 alone by value, PCR 12 left out: Secure Boot's state alone.
    let unbound = changed(|credential| {
        credential[TPM_HEADER..TPM_HEADER + 8].copy_from_slice(&(1u64 << 7).to_le_bytes());
    });
    let refused = check(&unbound, POLICY_KEY, &HOST_KEY).expect_err("PCR 7 alone");
    assert_eq!(refused, Refusal::Bound(Pcrs(1 << 7)));
    assert_eq!(
        refused.to_string(),
        "it is bound to PCR 7 by value, not to PCR 7+12"
    );
    // The PCRs read in SHA-1.
    let sha1 = changed(|credential| {
        credential[TPM_HEADER + 8..TPM_HEADER + 10].copy_from_slice(&4u16.to_le_bytes());
    });
    let refused = check(&sha1, POLICY_KEY, &HOST_KEY).expect_err("SHA-1");
    assert_eq!(refused, Refusal::Bank(4));
    assert_eq!(
        refused.to_string(),
        "its PCRs are read in the bank 0x0004, not SHA-256"
    );
    // The signed policy for no PCR at all, and for more than PCR 11.
    for (policed, said) in [(0, "none"), ((1 << 11) | (1 << 14), "11+14")] {
        let unpoliced = changed(|credential| {
            credential[KEY_HEADER..KEY_HEADER + 8].copy_from_slice(&u64::to_le_bytes(policed));
        });
        let refused = check(&unpoliced, POLICY_KEY, &HOST_KEY).expect_err(said);
        assert_eq!(refused, Refusal::Policed(Pcrs(policed)));
        assert_eq!(
            refused.to_string(),
            format!("its signed policy is for PCR {said}, not PCR 11")
        );
    }
}

#[test]
fn a_header_that_ends_on_eight_bytes_is_read_without_padding() {
    // systemd's IV is 12 bytes, padded by 4 to the TPM's header at 48: the
    // same bytes read with an IV of 16 end on eight bytes, and the next
    // header follows at once -- where any other reading would refuse it.
    let decoded = base64(SEALED_SO).expect("base64");
    assert_eq!(decoded[24..28], 12u32.to_le_bytes());
    let aligned = changed(|credential| {
        credential[24..28].copy_from_slice(&16u32.to_le_bytes());
    });
    assert_eq!(check(&aligned, POLICY_KEY, &HOST_KEY), Ok(Form::Full));
    // And an IV of 20 reads the TPM's header 8 bytes late: refused.
    let late = changed(|credential| {
        credential[24..28].copy_from_slice(&20u32.to_le_bytes());
    });
    assert!(check(&late, POLICY_KEY, &HOST_KEY).is_err());
}

#[test]
fn a_credential_cut_short_or_no_base64_is_refused_and_never_read_past_its_end() {
    let decoded = base64(SEALED_SO).expect("base64");
    // Every cut through the headers, up to the key's last byte.
    for length in 0..KEY_HEADER + 12 + POLICY_KEY.len() {
        assert_eq!(
            check(&encoded(&decoded[..length]), POLICY_KEY, &HOST_KEY),
            Err(Refusal::Short),
            "{length}"
        );
    }
    // A size that runs past what any memory holds.
    let huge = changed(|credential| {
        credential[TPM_HEADER + 12..TPM_HEADER + 16].copy_from_slice(&u32::MAX.to_le_bytes());
    });
    assert_eq!(check(&huge, POLICY_KEY, &HOST_KEY), Err(Refusal::Short));
    for text in [&b"not base64!"[..], b"QUJD=RA==", b"QUJDR", b"QUI=="] {
        assert_eq!(
            check(text, POLICY_KEY, &HOST_KEY),
            Err(Refusal::NotBase64),
            "{text:?}"
        );
    }
    assert_eq!(
        Refusal::NotBase64.to_string(),
        "it is not base64, as systemd-creds writes a credential"
    );
    assert_eq!(Refusal::Short.to_string(), "it ends before its headers do");
}

#[test]
fn base64_is_read_no_looser_than_systemd_reads_it() {
    // RFC 4648's examples, padded, a space, a tab or a line's end anywhere.
    for (text, bytes) in [
        ("", &b""[..]),
        ("Zg==", b"f"),
        ("Zm8=", b"fo"),
        ("\tZm9v\r\n", b"foo"),
        ("Zm9vYg==", b"foob"),
        ("Zm9v\nYmE=", b"fooba"),
        (" Zm9v YmFy\n", b"foobar"),
    ] {
        assert_eq!(base64(text.as_bytes()).as_deref(), Some(bytes), "{text}");
    }
    // A padding character before the end, a padded text of a length no
    // writer writes, one character too many, a group left unpadded, bits
    // the padding leaves over that are not noughts, and white space systemd
    // does not skip.
    for text in [
        "Zg=a", "Zm9vY===", "Zg=", "Zm9vY", "Zg", "Zm8", "Zh==", "Zm9=", "\x0cZm9v",
    ] {
        assert_eq!(base64(text.as_bytes()), None, "{text}");
    }
}

#[test]
fn pcrs_are_said_as_systemd_creds_is_told_them() {
    assert_eq!(Pcrs(BOUND).to_string(), "7+12");
    assert_eq!(Pcrs(POLICED).to_string(), "11");
    assert_eq!(Pcrs(0).to_string(), "none");
    assert_eq!(Pcrs(1 << 63).to_string(), "63");
}

/// A directory of the test's own.
fn directory() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("atomos-init-sealed-")
        .tempdir()
        .expect("a directory")
}

/// `esp` given `credential` as its sealed key, and `root` the image's PCR
/// public key where `key` is one, as PID 1 has them when it hands it on.
fn laid(esp: &Path, root: &Path, credential: &[u8], key: Option<&[u8]>) {
    let sealed = esp.join(HOST_KEY.sealed);
    std::fs::create_dir_all(sealed.parent().expect("a directory")).expect("made");
    std::fs::write(&sealed, credential).expect("written");
    if let Some(key) = key {
        let policy = root.join(atomos_init::policy::TO);
        std::fs::create_dir_all(&policy).expect("made");
        std::fs::write(policy.join(atomos_init::policy::FILES[1]), key).expect("written");
    }
}

/// The mode of the file at `path`, without its type.
fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).expect("there").permissions().mode() & 0o777
}

#[test]
fn a_key_sealed_as_atomos_seals_it_is_handed_on_as_it_was_read() {
    let (esp, root) = (directory(), directory());
    laid(esp.path(), root.path(), SEALED_SO, Some(POLICY_KEY));
    assert_eq!(
        hand(esp.path(), root.path(), &HOST_KEY).expect("handed"),
        Handed::Handed(Form::Full)
    );
    let handed = root.path().join(HOST_KEY.handed);
    assert_eq!(std::fs::read(&handed).expect("there"), SEALED_SO);
    assert_eq!(mode(&handed), 0o400);
    assert!(!root.path().join(HOST_KEY.refused).exists());
    // Where PID 1 lays it and the unit that opens it looks.
    assert_eq!(HOST_KEY.handed, "run/atomos-init/ssh-host-key.tpm");
    assert_eq!(HOST_KEY.refused, "run/atomos-init/ssh-host-key-refused");
    assert_eq!(HOST_KEY.sealed, "EFI/atomos/ssh/host.tpm");
}

#[test]
fn a_key_sealed_otherwise_is_refused_and_why_is_left_for_the_claim() {
    for (credential, key, refusal) in [
        (NULL, Some(POLICY_KEY), Refusal::Sealed(Sealing::Null)),
        (HOST, Some(POLICY_KEY), Refusal::Sealed(Sealing::Host)),
        (SEALED_SO, Some(&b"another key"[..]), Refusal::OtherKey),
        // An image fitted for a test without a signed policy holds nothing
        // to it.
        (SEALED_SO, None, Refusal::NoPolicy),
    ] {
        let (esp, root) = (directory(), directory());
        laid(esp.path(), root.path(), credential, key);
        assert_eq!(
            hand(esp.path(), root.path(), &HOST_KEY).expect("refused"),
            Handed::Refused(refusal.clone())
        );
        let refused = root.path().join(HOST_KEY.refused);
        assert_eq!(
            std::fs::read_to_string(&refused).expect("there"),
            format!("{}\n", atomos_error::said(&refusal))
        );
        assert_eq!(mode(&refused), 0o444);
        assert!(!root.path().join(HOST_KEY.handed).exists(), "{refusal}");
    }
    assert_eq!(
        Refusal::NoPolicy.to_string(),
        "the image carries no signed PCR policy to hold it to"
    );
    assert_eq!(
        Refusal::OtherKey.to_string(),
        "it is sealed to another public key than the image's"
    );
}

#[test]
fn an_esp_that_keeps_no_key_hands_nothing_on_and_says_so_for_the_claim() {
    // A first boot: what the claim takes a key made at this boot for, and
    // only where it is said.
    let (esp, root) = (directory(), directory());
    assert_eq!(
        hand(esp.path(), root.path(), &HOST_KEY).expect("nothing"),
        Handed::Nothing
    );
    let none = root.path().join(HOST_KEY.none);
    assert_eq!(
        std::fs::read_to_string(&none).expect("there"),
        "the ESP keeps no sealed SSH host key\n"
    );
    assert_eq!(mode(&none), 0o444);
    assert!(!root.path().join(HOST_KEY.handed).exists());
    assert!(!root.path().join(HOST_KEY.refused).exists());
    assert_eq!(HOST_KEY.none, "run/atomos-init/ssh-host-key-none");
}

#[test]
fn a_file_too_large_or_unreadable_is_refused_and_said() {
    // Larger than any sealed key, by a byte.
    let (esp, root) = (directory(), directory());
    let large = vec![b'A'; LARGEST as usize + 1];
    laid(esp.path(), root.path(), &large, Some(POLICY_KEY));
    assert_eq!(
        hand(esp.path(), root.path(), &HOST_KEY).expect("refused"),
        Handed::Refused(Refusal::Large)
    );
    assert_eq!(
        Refusal::Large.to_string(),
        "it is larger than 65536 bytes, which no sealed key is"
    );
    // Where the file was read, a directory: opened, and not read.
    let (esp, root) = (directory(), directory());
    std::fs::create_dir_all(esp.path().join(HOST_KEY.sealed)).expect("a directory in its place");
    let refused = hand(esp.path(), root.path(), &HOST_KEY).expect("refused");
    assert_eq!(
        refused,
        Handed::Refused(Refusal::Unread {
            why: "Is a directory (os error 21)".to_owned()
        })
    );
    assert_eq!(
        std::fs::read_to_string(root.path().join(HOST_KEY.refused)).expect("there"),
        "it could not be read (Is a directory (os error 21))\n"
    );
    // Where the directory it lies in is a file: not opened at all.
    let (esp, root) = (directory(), directory());
    std::fs::create_dir_all(esp.path().join("EFI/atomos")).expect("made");
    std::fs::write(esp.path().join("EFI/atomos/ssh"), b"a file").expect("written");
    assert_eq!(
        hand(esp.path(), root.path(), &HOST_KEY).expect("refused"),
        Handed::Refused(Refusal::Unread {
            why: "Not a directory (os error 20)".to_owned()
        })
    );
}

#[test]
fn an_image_key_that_cannot_be_read_is_refused_and_a_root_not_written_said() {
    // The image's key a directory: read, and refused by the kernel.
    let (esp, root) = (directory(), directory());
    laid(esp.path(), root.path(), SEALED_SO, None);
    let key = root
        .path()
        .join(atomos_init::policy::TO)
        .join(atomos_init::policy::FILES[1]);
    std::fs::create_dir_all(&key).expect("a directory in its place");
    assert_eq!(
        hand(esp.path(), root.path(), &HOST_KEY).expect("refused"),
        Handed::Refused(Refusal::PolicyUnread {
            why: "Is a directory (os error 21)".to_owned()
        })
    );
    assert_eq!(
        std::fs::read_to_string(root.path().join(HOST_KEY.refused)).expect("there"),
        "the image's PCR public key could not be read (Is a directory (os error 21))\n"
    );
    assert!(!root.path().join(HOST_KEY.handed).exists());
    // `run` a file where the directory the copy goes in belongs.
    let (esp, root) = (directory(), directory());
    laid(esp.path(), root.path(), SEALED_SO, Some(POLICY_KEY));
    std::fs::create_dir_all(root.path().join("run")).expect("made");
    std::fs::write(root.path().join("run/atomos-init"), b"a file").expect("written");
    let said =
        atomos_error::said(&hand(esp.path(), root.path(), &HOST_KEY).expect_err("unwritten"));
    assert!(
        said.starts_with(&format!(
            "writing {}",
            root.path().join(HOST_KEY.handed).display()
        )),
        "{said}"
    );
    // Its directory there, and the copy's own place a directory: refused by
    // the kernel, and nothing of it left to be opened.
    let (esp, root) = (directory(), directory());
    laid(esp.path(), root.path(), SEALED_SO, Some(POLICY_KEY));
    std::fs::create_dir_all(root.path().join(HOST_KEY.handed).join("in-the-way")).expect("made");
    assert!(hand(esp.path(), root.path(), &HOST_KEY).is_err());
    assert!(
        root.path()
            .join(HOST_KEY.handed)
            .join("in-the-way")
            .is_dir()
    );
}

/// The fixture sealed as atomos seals, bound by value to `bound` alone.
fn bound_to(bound: u64) -> Vec<u8> {
    changed(|credential| {
        credential[TPM_HEADER..TPM_HEADER + 8].copy_from_slice(&bound.to_le_bytes());
    })
}

#[test]
fn the_vault_s_passphrase_is_taken_in_full_or_as_setup_stages_it_and_never_looser() {
    // In full, as the machine seals it, and staged, as atomos Setup seals it
    // in its own start: to PCR 7 beside the signed policy (decision 0258) --
    // each as systemd 257 sealed it.
    assert_eq!(check(SEALED_SO, POLICY_KEY, &VAULT), Ok(Form::Full));
    assert_eq!(check(STAGED, POLICY_KEY, &VAULT), Ok(Form::Staged));
    // The host key is never staged: PCR 7 alone is refused for it.
    assert_eq!(
        check(STAGED, POLICY_KEY, &HOST_KEY),
        Err(Refusal::Bound(Pcrs(1 << 7)))
    );
    // Anything else bound -- PCR 12 alone, nothing, more than 7 and 12 --
    // is refused for the vault as well.
    for bound in [1 << 12, 0, (1 << 7) | (1 << 12) | (1 << 14), 1 << 4] {
        assert_eq!(
            check(&bound_to(bound), POLICY_KEY, &VAULT),
            Err(Refusal::Bound(Pcrs(bound))),
            "{}",
            Pcrs(bound)
        );
    }
    // The other headers hold a staged one as they hold the full seal.
    let staged_elsewhere = changed(|credential| {
        credential[TPM_HEADER..TPM_HEADER + 8].copy_from_slice(&(1u64 << 7).to_le_bytes());
        credential[KEY_HEADER..KEY_HEADER + 8].copy_from_slice(&(1u64 << 12).to_le_bytes());
    });
    assert_eq!(
        check(&staged_elsewhere, POLICY_KEY, &VAULT),
        Err(Refusal::Policed(Pcrs(1 << 12)))
    );
    assert_eq!(
        check(STAGED, b"another key", &VAULT),
        Err(Refusal::OtherKey)
    );
    // Where PID 1 lays it, and where Setup and the machine seal it.
    assert_eq!(VAULT.sealed, "EFI/atomos/vault/vault.tpm");
    assert_eq!(VAULT.handed, "run/atomos-init/vault.tpm");
    assert_eq!(VAULT.staged, Some("run/atomos-init/vault-staged"));
    assert_eq!(VAULT.refused, "run/atomos-init/vault-refused");
    assert_eq!(VAULT.none, "run/atomos-init/vault-none");
    assert_eq!(HOST_KEY.staged, None);
}

/// `esp` given `credential` as `kept`'s seal, and `root` the image's PCR
/// public key.
fn laid_as(kept: &Kept, esp: &Path, root: &Path, credential: &[u8]) {
    let sealed = esp.join(kept.sealed);
    std::fs::create_dir_all(sealed.parent().expect("a directory")).expect("made");
    std::fs::write(&sealed, credential).expect("written");
    let policy = root.join(atomos_init::policy::TO);
    std::fs::create_dir_all(&policy).expect("made");
    std::fs::write(policy.join(atomos_init::policy::FILES[1]), POLICY_KEY).expect("written");
}

#[test]
fn a_staged_passphrase_is_handed_on_and_said_staged_and_a_full_one_is_not() {
    let staged = VAULT.staged.expect("the vault is staged");
    // Staged: handed on as it was read, and said so for the keyring.
    let (esp, root) = (directory(), directory());
    let credential = STAGED;
    laid_as(&VAULT, esp.path(), root.path(), credential);
    assert_eq!(
        hand(esp.path(), root.path(), &VAULT).expect("handed"),
        Handed::Handed(Form::Staged)
    );
    assert_eq!(
        std::fs::read(root.path().join(VAULT.handed)).expect("there"),
        credential
    );
    assert_eq!(mode(&root.path().join(VAULT.handed)), 0o400);
    assert_eq!(
        std::fs::read_to_string(root.path().join(staged)).expect("said"),
        "the vault's passphrase handed on is the one staged, which this start seals again in \
         full\n"
    );
    assert_eq!(mode(&root.path().join(staged)), 0o444);
    // In full: handed on, and not said staged.
    let (esp, root) = (directory(), directory());
    laid_as(&VAULT, esp.path(), root.path(), SEALED_SO);
    assert_eq!(
        hand(esp.path(), root.path(), &VAULT).expect("handed"),
        Handed::Handed(Form::Full)
    );
    assert!(root.path().join(VAULT.handed).exists());
    assert!(!root.path().join(staged).exists());
    // None on the ESP: said, in the vault's own words.
    let (esp, root) = (directory(), directory());
    assert_eq!(
        hand(esp.path(), root.path(), &VAULT).expect("nothing"),
        Handed::Nothing
    );
    assert_eq!(
        std::fs::read_to_string(root.path().join(VAULT.none)).expect("said"),
        "the ESP keeps no sealed vault's passphrase\n"
    );
}

#[test]
fn a_staged_passphrase_not_said_staged_is_not_handed_on_either() {
    // The mark's place a directory: the copy handed on is taken back, so that
    // no staged seal is taken for the full one and never sealed again.
    let staged = VAULT.staged.expect("the vault is staged");
    let (esp, root) = (directory(), directory());
    laid_as(&VAULT, esp.path(), root.path(), STAGED);
    std::fs::create_dir_all(root.path().join(staged).join("in-the-way")).expect("made");
    let said = atomos_error::said(&hand(esp.path(), root.path(), &VAULT).expect_err("unsaid"));
    assert!(
        said.starts_with(&format!("writing {}", root.path().join(staged).display())),
        "{said}"
    );
    assert!(!root.path().join(VAULT.handed).exists());
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Whatever the ESP holds, the check ends in an answer, never a panic --
    /// which in PID 1 is a machine that stops before it can say why -- and
    /// accepts only what begins as the sealing atomos writes does.
    #[test]
    fn whatever_the_esp_holds_is_answered_and_never_panics(
        bytes in proptest::collection::vec(any::<u8>(), 0..2048),
    ) {
        let _ = check(&bytes, POLICY_KEY, &HOST_KEY);
        let as_base64 = check(&encoded(&bytes), POLICY_KEY, &HOST_KEY);
        if as_base64.is_ok() {
            prop_assert_eq!(&bytes[..16], &base64(SEALED_SO).expect("base64")[..16]);
        }
    }

    /// A byte of the fixture's headers changed -- anywhere in a field the
    /// check reads -- is refused.
    #[test]
    fn a_byte_changed_in_a_field_read_is_refused(
        at in prop_oneof![
            0..16usize,
            TPM_HEADER..TPM_HEADER + 10,
            KEY_HEADER..KEY_HEADER + 8,
            KEY_HEADER + 12..KEY_HEADER + 12 + POLICY_KEY.len(),
        ],
        by in 1..=255u8,
    ) {
        let credential = changed(|credential| credential[at] ^= by);
        prop_assert!(check(&credential, POLICY_KEY, &HOST_KEY).is_err());
    }

    /// A byte changed in a field the check reads of the vault's seal, in
    /// full or staged as systemd sealed each, is refused -- or taken in the
    /// form whose PCRs it then names by value and no other: staged only for
    /// PCR 7 alone, in full only for PCR 7 and PCR 12 (decision 0258).
    #[test]
    fn a_byte_changed_in_the_vault_s_seal_is_refused_or_taken_by_the_pcrs_it_names(
        staged in any::<bool>(),
        field in 0..4usize,
        within in 0..1024usize,
        by in 1..=255u8,
    ) {
        let mut credential = base64(if staged { STAGED } else { SEALED_SO }).expect("base64");
        let key = key_header_in(&credential);
        let at = match field {
            0 => within % 16,
            1 => TPM_HEADER + within % 10,
            2 => key + within % 8,
            _ => key + 12 + within % POLICY_KEY.len(),
        };
        credential[at] ^= by;
        let mut bound = [0u8; 8];
        bound.copy_from_slice(&credential[TPM_HEADER..TPM_HEADER + 8]);
        let bound = u64::from_le_bytes(bound);
        let taken = check(&encoded(&credential), POLICY_KEY, &VAULT);
        if let Ok(form) = taken {
            prop_assert!((TPM_HEADER..TPM_HEADER + 8).contains(&at), "{at}");
            prop_assert_eq!(
                bound,
                if form == Form::Staged { 1 << 7 } else { (1 << 7) | (1 << 12) }
            );
        }
    }
}

/// Where the public key's header is in `credential`, decoded: twelve bytes
/// before the key it holds, wherever the TPM's object of a sealing ends.
fn key_header_in(credential: &[u8]) -> usize {
    credential
        .windows(POLICY_KEY.len())
        .position(|window| window == POLICY_KEY)
        .expect("the key is there")
        - 12
}

#[test]
fn the_fixtures_header_of_the_public_key_is_where_it_is_said_to_be() {
    assert_eq!(
        key_header_in(&base64(SEALED_SO).expect("base64")),
        KEY_HEADER
    );
    assert!(key_header_in(&base64(STAGED).expect("base64")) > TPM_HEADER);
}

/// A machine's ID, as the ESP keeps it.
const OURS: &str = "0123456789abcdef0123456789abcdef";

/// The most a test reads of a file on a volume it made itself: FAT's
/// largest, as the test knows every file there.
const WHOLE: u32 = u32::MAX;

/// An ESP of a gibibyte, alone in its file as a partition's device is,
/// keeping `files`.
fn an_esp_keeping(files: &[(&str, &[u8])]) -> (tempfile::TempDir, std::path::PathBuf) {
    use std::os::unix::fs::FileExt as _;
    const BYTES: u64 = 1 << 30;
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("esp.raw");
    let file = std::fs::File::create_new(&path).expect("made");
    file.set_len(BYTES).expect("sized");
    let files: Vec<atomos_image::fat::File<'_>> = files
        .iter()
        .map(|(path, contents)| atomos_image::fat::File { path, contents })
        .collect();
    let volume = atomos_image::fat::write(
        &files,
        (0, u32::try_from(BYTES / 512).expect("sectors")),
        atomos_image::sector::Size::Bytes512,
    )
    .expect("a volume");
    for piece in &volume.pieces {
        file.write_all_at(&piece.bytes, piece.at).expect("written");
    }
    (directory, path)
}

/// What the ESP at `path` keeps at `name`.
fn kept_at(path: &Path, name: &str) -> Option<Vec<u8>> {
    let file = std::fs::File::open(path).expect("opened");
    let bytes = file.metadata().expect("sized").len();
    atomos_init::esp::shared::Shared::open(&file, 0, bytes)
        .expect("FAT32")
        .file(name, WHOLE)
        .expect("read")
}

#[test]
fn the_full_seal_replaces_the_staged_one_on_every_esp_of_the_boot_set_and_on_no_other() {
    use atomos_init::esp::ID_FILE;
    let id = format!("{OURS}\n");
    // An ESP of the boot set keeping the seal Setup staged: given the full
    // one, in its place, and read back from the disk.
    let (_kept, staged) = an_esp_keeping(&[(ID_FILE, id.as_bytes()), (VAULT.sealed, STAGED)]);
    assert_eq!(
        spread_onto(&staged, &VAULT, (OURS, SEALED_SO)).expect("put"),
        Spread::Replaced
    );
    assert_eq!(kept_at(&staged, VAULT.sealed).as_deref(), Some(SEALED_SO));
    assert_eq!(kept_at(&staged, ID_FILE).as_deref(), Some(id.as_bytes()));
    // Once there, nothing is written again.
    assert_eq!(
        spread_onto(&staged, &VAULT, (OURS, SEALED_SO)).expect("read"),
        Spread::Alike
    );
    // One of the boot set keeping none -- a disk added to the set -- is
    // given it as well.
    let (_kept, none) = an_esp_keeping(&[(ID_FILE, id.as_bytes())]);
    assert_eq!(
        spread_onto(&none, &VAULT, (OURS, SEALED_SO)).expect("put"),
        Spread::Replaced
    );
    assert_eq!(kept_at(&none, VAULT.sealed).as_deref(), Some(SEALED_SO));
    // Another machine's ESP, and another system's, keeping no ID or one that
    // is no machine ID, are left as they are.
    for theirs in [
        &[
            (ID_FILE, &b"fedcba9876543210fedcba9876543210\n"[..]),
            (VAULT.sealed, STAGED),
        ][..],
        &[(ID_FILE, &b"not an id\n"[..])][..],
        &[("EFI/BOOT/BOOTX64.EFI", &b"another system's loader"[..])][..],
    ] {
        let (_kept, other) = an_esp_keeping(theirs);
        let before = front(&other);
        assert_eq!(
            spread_onto(&other, &VAULT, (OURS, SEALED_SO)).expect("read"),
            Spread::Another
        );
        assert!(front(&other) == before, "{theirs:?}");
    }
}

#[test]
fn an_esp_that_cannot_be_opened_or_is_no_fat32_is_said_and_left() {
    let directory = directory();
    let missing = directory.path().join("missing");
    assert!(matches!(
        spread_onto(&missing, &VAULT, (OURS, SEALED_SO)),
        Err(atomos_init::esp::shared::Error::Io(_))
    ));
    let zeros = directory.path().join("zeros");
    std::fs::write(&zeros, vec![0u8; 1 << 16]).expect("written");
    assert!(matches!(
        spread_onto(&zeros, &VAULT, (OURS, SEALED_SO)),
        Err(atomos_init::esp::shared::Error::NotFat32)
    ));
}

/// What becomes of a file's chain in [`entry_changed`].
#[derive(Clone, Copy)]
enum Chain {
    /// As the writer left it.
    Kept,
    /// Its first cluster's entry in the table naming that cluster again.
    Looped,
    /// None: the entry's first cluster nought, as only an empty file's is.
    Cut,
}

/// The directory entry of the eleven characters `name` on the ESP at
/// `path` made to say `size` bytes, its chain made `chain`.
fn entry_changed(path: &Path, name: &[u8; 11], size: u32, chain: Chain) {
    use std::os::unix::fs::FileExt as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .expect("opened");
    let mut head = vec![0u8; 64 << 20];
    file.read_exact_at(&mut head, 0).expect("read");
    let at = head
        .as_chunks::<32>()
        .0
        .iter()
        .position(|entry| &entry[..11] == name)
        .expect("the entry is there")
        * 32;
    head[at + 28..at + 32].copy_from_slice(&size.to_le_bytes());
    file.write_all_at(&head[at + 28..at + 32], at as u64 + 28)
        .expect("written");
    let first = u32::from(u16::from_le_bytes([head[at + 20], head[at + 21]])) << 16
        | u32::from(u16::from_le_bytes([head[at + 26], head[at + 27]]));
    let table_at = u64::from(u16::from_le_bytes([head[14], head[15]])) * 512;
    match chain {
        Chain::Kept => {}
        Chain::Looped => file
            .write_all_at(&first.to_le_bytes(), table_at + u64::from(first) * 4)
            .expect("written"),
        Chain::Cut => {
            for field in [at + 20, at + 26] {
                file.write_all_at(&[0, 0], field as u64).expect("written");
            }
        }
    }
}

/// The front of the ESP at `path`: its tables and its directories, which
/// every file put on it changes.
fn front(path: &Path) -> Vec<u8> {
    use std::os::unix::fs::FileExt as _;
    let mut front = vec![0u8; 64 << 20];
    std::fs::File::open(path)
        .expect("opened")
        .read_exact_at(&mut front, 0)
        .expect("read");
    front
}

#[test]
fn another_esp_s_id_and_seal_are_read_no_further_than_their_bounds() {
    // Boundary values of the two bounds PID 1 reads another ESP with
    // (decision 0258), held to FAT's specification -- a file is as large
    // as its directory entry's 32-bit size says, its clusters the first of
    // its chain that size takes -- and to the bounds named beside each
    // file's format: a machine ID's 32 characters and newline, and the
    // largest sealed key. Each case is one a read without the bound
    // answers otherwise.
    use atomos_init::esp::{ID_FILE, ID_LONGEST};
    // Written in capitals, so that atomos's writer gives each its
    // eight-and-three name alone, the entry found by; read in whichever
    // case, as FAT finds a name.
    const ID_PATH: &str = "EFI/ATOMOS/MACHINE.ID";
    const SEAL_PATH: &str = "EFI/ATOMOS/VAULT/VAULT.TPM";
    const ID_ENTRY: &[u8; 11] = b"MACHINE ID ";
    const SEAL_ENTRY: &[u8; 11] = b"VAULT   TPM";
    assert!(ID_PATH.eq_ignore_ascii_case(ID_FILE) && SEAL_PATH.eq_ignore_ascii_case(VAULT.sealed));
    let id = format!("{OURS}\n");
    assert_eq!(id.len(), ID_LONGEST as usize, "the bound is the format's");
    let spread = |seal: &[u8], changed: &dyn Fn(&Path), full: &[u8]| {
        let (kept, esp) = an_esp_keeping(&[(ID_PATH, id.as_bytes()), (SEAL_PATH, seal)]);
        changed(&esp);
        let before = front(&esp);
        let spread = spread_onto(&esp, &VAULT, (OURS, full));
        let unchanged = front(&esp) == before;
        (kept, esp, spread, unchanged)
    };
    let nothing = |_: &Path| {};
    // An ID whose entry says a byte above its bound, or four gibibytes,
    // over no chain or its one cluster: refused unread -- where a read
    // without the bound finds a chain shorter than its file -- and the ESP
    // another's, left as it was.
    for (size, chain) in [(ID_LONGEST + 1, Chain::Cut), (u32::MAX, Chain::Kept)] {
        let (_kept, _esp, result, unchanged) = spread(
            STAGED,
            &|esp| entry_changed(esp, ID_ENTRY, size, chain),
            SEALED_SO,
        );
        assert_eq!(result.expect("read"), Spread::Another, "{size}");
        assert!(unchanged, "{size}");
    }
    // At its bound over no chain to hold it: read, and damaged -- said,
    // and the ESP left.
    let (_kept, _esp, result, unchanged) = spread(
        STAGED,
        &|esp| entry_changed(esp, ID_ENTRY, ID_LONGEST, Chain::Cut),
        SEALED_SO,
    );
    let error = result.expect_err("no chain");
    assert!(
        error.to_string().contains("longer than its chain"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(unchanged);
    // Its cluster naming itself as the next lies past what its size takes,
    // and is never walked: the ESP is this machine's.
    let (_kept, esp, result, _) = spread(
        STAGED,
        &|esp| entry_changed(esp, ID_ENTRY, ID_LONGEST, Chain::Looped),
        SEALED_SO,
    );
    assert_eq!(result.expect("put"), Spread::Replaced);
    assert_eq!(kept_at(&esp, VAULT.sealed).as_deref(), Some(SEALED_SO));
    // A seal at its bound is read whole, and the one there already is left;
    // a byte above it, the same seal is no sealed key -- unread, and put
    // there again.
    for (bytes, then) in [
        (LARGEST as usize, Spread::Alike),
        (LARGEST as usize + 1, Spread::Replaced),
    ] {
        let seal = vec![0x5A; bytes];
        let (_kept, esp, result, unchanged) = spread(&seal, &nothing, &seal);
        assert_eq!(result.expect("spread"), then, "{bytes}");
        assert_eq!(unchanged, then == Spread::Alike, "{bytes}");
        assert_eq!(kept_at(&esp, VAULT.sealed), Some(seal), "{bytes}");
    }
    // One whose entry says four gibibytes over a short chain: unread, and
    // replaced.
    let (_kept, esp, result, _) = spread(
        STAGED,
        &|esp| entry_changed(esp, SEAL_ENTRY, u32::MAX, Chain::Kept),
        SEALED_SO,
    );
    assert_eq!(result.expect("put"), Spread::Replaced);
    assert_eq!(kept_at(&esp, VAULT.sealed).as_deref(), Some(SEALED_SO));
    // A seal within its bound whose chain comes back on itself among the
    // clusters its size takes is damaged: said, and the ESP left.
    let largest = vec![0x5A; LARGEST as usize];
    let (_kept, _esp, result, unchanged) = spread(
        &largest,
        &|esp| entry_changed(esp, SEAL_ENTRY, LARGEST, Chain::Looped),
        SEALED_SO,
    );
    let error = result.expect_err("a loop");
    assert!(
        error.to_string().contains("comes back on itself"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(unchanged);
}

/// The conditions of a sealed credential's headers, for
/// [`a_secret_is_taken_only_sealed_as_atomos_seals_it_and_the_vault_s_also_as_setup_stages_it`].
const SEALED_CONDITIONS: [Condition<'static>; 6] = [
    Condition {
        name: "secret",
        levels: &["SSH host key", "vault"],
    },
    Condition {
        name: "sealing",
        levels: &[
            "tpm2-with-public-key",
            "null",
            "host",
            "tpm2",
            "host+tpm2-with-public-key",
            "an ID systemd may add",
        ],
    },
    Condition {
        name: "bound",
        levels: &["7+12", "7", "12", "7+11+12"],
    },
    Condition {
        name: "bank",
        levels: &["SHA-256", "SHA-1"],
    },
    Condition {
        name: "policed",
        levels: &["11", "none", "11+14"],
    },
    Condition {
        name: "key",
        levels: &["the image's", "another"],
    },
];

/// What PID 1's check answers the credential `rule` names: each sealing as
/// systemd 257 made it (`sealings`, in [`SEALED_CONDITIONS`]' order), the
/// headers of the one atomos seals by changed as the rule says, held to the
/// image's key or `other_key`; a refusal by the header it names.
fn sealed_as(rule: &[usize], sealings: &[Vec<u8>], other_key: &[u8]) -> Result<Form, &'static str> {
    /// The PCR masks a header may bind or police.
    const BINDINGS: [u64; 4] = [BOUND, 1 << 7, 1 << 12, (1 << 7) | (1 << 11) | (1 << 12)];
    const POLICIES: [u64; 3] = [POLICED, 0, (1 << 11) | (1 << 14)];
    let kept = [&HOST_KEY, &VAULT][rule[0]];
    let mut credential = sealings[rule[1]].clone();
    if rule[1] == 5 {
        // The sealing's ID, one bit changed: none systemd 257 has.
        credential[0] ^= 1;
    }
    // The TPM's and the public key's headers, where the credential sealed
    // as atomos seals has them; the other sealings are refused by their ID
    // before any of it is read.
    if rule[1] == 0 || rule[1] == 5 {
        credential[TPM_HEADER..TPM_HEADER + 8].copy_from_slice(&BINDINGS[rule[2]].to_le_bytes());
        let bank: u16 = [SHA256, 0x0004][rule[3]];
        credential[TPM_HEADER + 8..TPM_HEADER + 10].copy_from_slice(&bank.to_le_bytes());
        credential[KEY_HEADER..KEY_HEADER + 8].copy_from_slice(&POLICIES[rule[4]].to_le_bytes());
    }
    let key = [POLICY_KEY, other_key][rule[5]];
    check(&encoded(&credential), key, kept).map_err(|refused| match refused {
        Refusal::Sealed(_) => "sealed",
        Refusal::Bound(_) => "bound",
        Refusal::Bank(_) => "bank",
        Refusal::Policed(_) => "policed",
        Refusal::OtherKey => "key",
        _ => "other",
    })
}

/// What REQ-BOOT-95 and REQ-VAULT-118 answer the credential `rule` names --
/// `tpm2-with-public-key`, PCR 7 and 12 by SHA-256 value, the policy for
/// PCR 11, the image's key byte for byte -- and REQ-VAULT-302: the vault's
/// sealed to PCR 7 alone, staged; anything else refused and said, by any
/// header that departs. A credential sealed otherwise has none of the
/// other headers to depart.
fn sealed_as_specified(rule: &[usize]) -> Result<Form, BTreeSet<&'static str>> {
    if rule[1] != 0 {
        return Err(BTreeSet::from(["sealed"]));
    }
    let mut departs = BTreeSet::new();
    let form = match (rule[0], rule[2]) {
        (_, 0) => Some(Form::Full),
        (1, 1) => Some(Form::Staged),
        _ => None,
    };
    if form.is_none() {
        departs.insert("bound");
    }
    if rule[3] != 0 {
        departs.insert("bank");
    }
    if rule[4] != 0 {
        departs.insert("policed");
    }
    if rule[5] != 0 {
        departs.insert("key");
    }
    match form {
        Some(form) if departs.is_empty() => Ok(form),
        _ => Err(departs),
    }
}

/// Verifies: REQ-BOOT-95, REQ-VAULT-118, REQ-VAULT-302. Technique: decision-table, exhaustive. Oracle: specification.
/// Every combination of what a credential's unencrypted headers say -- each
/// way systemd 257 seals one and an ID it may add, the PCRs bound by value,
/// their bank, the PCRs the signed policy is for and the public key -- for
/// the SSH host key and for the vault's passphrase: taken in full where it
/// is sealed exactly as atomos seals it, staged where it is the vault's
/// sealed to PCR 7 alone as atomos Setup stages it, and every other
/// refused, said by a header that departs.
/// A credential sealed otherwise, planted on the unsigned ESP, is the
/// class that was opened before PID 1 read the headers.
#[test]
fn a_secret_is_taken_only_sealed_as_atomos_seals_it_and_the_vault_s_also_as_setup_stages_it() {
    // Each sealing as systemd 257 made it; the last, the one atomos seals
    // by, its ID changed by `sealed_as`.
    let sealings: Vec<Vec<u8>> = [
        SEALED_SO,
        NULL,
        HOST,
        TPM2,
        HOST_AND_TPM2_WITH_PUBLIC_KEY,
        SEALED_SO,
    ]
    .iter()
    .map(|sealed| base64(sealed).expect("base64"))
    .collect();
    let other_key = String::from_utf8(POLICY_KEY.to_vec())
        .expect("PEM")
        .replacen('A', "B", 1);
    let judged = judge_by(
        &SEALED_CONDITIONS,
        |rule| sealed_as(rule, &sealings, other_key.as_bytes()),
        sealed_as_specified,
        |answered, expected| match (answered, expected) {
            (Ok(form), Ok(expected)) => form == expected,
            (Err(header), Err(departing)) => departing.contains(header),
            _ => false,
        },
    )
    .unwrap_or_else(|disagreement| panic!("{}", atomos_error::said(&disagreement)));
    assert_eq!(judged.rules(), 576);
    // Every condition turns a pair of rules, in the code's answer and
    // the specification's outcome both.
    if let Err(undecided) = judged.pairs() {
        panic!("{}", atomos_error::said(&undecided));
    }
}
