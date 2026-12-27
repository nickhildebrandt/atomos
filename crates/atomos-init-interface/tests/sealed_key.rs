// SPDX-License-Identifier: Apache-2.0

//! The form of a secret a machine keeps sealed on its ESP -- the SSH host
//! key, the vault's passphrase -- as atomos seals it (decisions 0065,
//! 0258): held to credentials systemd 257 sealed itself, every way it seals
//! one (`atomos_testkit::credentials`); and PID 1's own reader of base64
//! held to the one base64 of atomos (`atomos_cryptography::base64`, Q-205).

use atomos_init_interface::sealed_key::{
    BOUND, Form, HOST_KEY, POLICED, Pcrs, Refusal, SHA256, Sealing, VAULT, base64, check,
};
use atomos_testkit::credentials::{
    HOST, HOST_AND_TPM2_WITH_PUBLIC_KEY, NULL, POLICY_KEY, SEALED as SEALED_SO, STAGED, TPM2,
};
use proptest::prelude::*;

/// Where the fixture sealed as atomos seals holds each field this reads,
/// decoded: the TPM's header after the credential's, of 32 bytes and an IV
/// of 12 padded to 48; the public key's after the TPM's 20 bytes, its
/// object of 240 and its policy of 32, padded to 344.
const TPM_HEADER: usize = 48;
const KEY_HEADER: usize = 344;

/// `bytes` in standard base64, padded, as `systemd-creds` writes it: by the
/// one base64 of atomos.
fn encoded(bytes: &[u8]) -> Vec<u8> {
    atomos_cryptography::base64::encode(bytes).into_bytes()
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

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Requirement: Q-205 and decision 0074 -- PID 1's own reader of base64,
    /// a needed difference from the one base64 (PID 1 links no OpenSSL),
    /// reads what the one base64 writes as the bytes written. Technique:
    /// differential, over any bytes. Oracle: `atomos_cryptography::base64`.
    #[test]
    fn what_the_one_base64_writes_is_read_as_the_bytes_written(
        bytes in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        let written = atomos_cryptography::base64::encode(&bytes);
        prop_assert_eq!(base64(written.as_bytes()), Some(bytes));
    }

    /// Requirement: Q-205 -- what PID 1's reader takes of a text without
    /// white space, the one base64 reads to the same bytes: PID 1 reads no
    /// looser than atomos writes. Technique: differential, over texts of
    /// base64's alphabet, its padding and a stray character. Oracle:
    /// `atomos_cryptography::base64::decode`.
    #[test]
    fn what_pid_1_reads_the_one_base64_reads_alike(
        text in "[A-Za-z0-9+/=*]{0,64}",
    ) {
        if let Some(read) = base64(text.as_bytes()) {
            prop_assert_eq!(atomos_cryptography::base64::decode(&text).ok(), Some(read));
        }
    }
}
