// SPDX-License-Identifier: Apache-2.0

//! The SSH host key a machine keeps sealed on its ESP, held by PID 1 to how
//! atomos seals it before anything opens it (decision 0065): held to
//! credentials systemd 257 sealed itself, every way it seals one
//! (`atomos_testkit::credentials`).

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use atomos_init::sealed_key::{
    BOUND, HOST_KEY, Handed, LARGEST, POLICED, Pcrs, Refusal, SHA256, Sealing, base64, check, hand,
};
use atomos_testkit::credentials::{
    HOST, HOST_AND_TPM2_WITH_PUBLIC_KEY, NULL, POLICY_KEY, SEALED as SEALED_SO, TPM2,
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
    assert_eq!(check(SEALED_SO, POLICY_KEY), Ok(()));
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
        let refused = check(credential, POLICY_KEY).expect_err(said);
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
    let refused = check(&other, POLICY_KEY).expect_err("another ID");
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
        check(SEALED_SO, other_key.as_bytes()),
        Err(Refusal::OtherKey)
    );
    assert_eq!(check(SEALED_SO, b""), Err(Refusal::OtherKey));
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
    let refused = check(&unbound, POLICY_KEY).expect_err("PCR 7 alone");
    assert_eq!(refused, Refusal::Bound(Pcrs(1 << 7)));
    assert_eq!(
        refused.to_string(),
        "it is bound to PCR 7 by value, not to PCR 7+12"
    );
    // The PCRs read in SHA-1.
    let sha1 = changed(|credential| {
        credential[TPM_HEADER + 8..TPM_HEADER + 10].copy_from_slice(&4u16.to_le_bytes());
    });
    let refused = check(&sha1, POLICY_KEY).expect_err("SHA-1");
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
        let refused = check(&unpoliced, POLICY_KEY).expect_err(said);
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
    assert_eq!(check(&aligned, POLICY_KEY), Ok(()));
    // And an IV of 20 reads the TPM's header 8 bytes late: refused.
    let late = changed(|credential| {
        credential[24..28].copy_from_slice(&20u32.to_le_bytes());
    });
    assert!(check(&late, POLICY_KEY).is_err());
}

#[test]
fn a_credential_cut_short_or_no_base64_is_refused_and_never_read_past_its_end() {
    let decoded = base64(SEALED_SO).expect("base64");
    // Every cut through the headers, up to the key's last byte.
    for length in 0..KEY_HEADER + 12 + POLICY_KEY.len() {
        assert_eq!(
            check(&encoded(&decoded[..length]), POLICY_KEY),
            Err(Refusal::Short),
            "{length}"
        );
    }
    // A size that runs past what any memory holds.
    let huge = changed(|credential| {
        credential[TPM_HEADER + 12..TPM_HEADER + 16].copy_from_slice(&u32::MAX.to_le_bytes());
    });
    assert_eq!(check(&huge, POLICY_KEY), Err(Refusal::Short));
    for text in [&b"not base64!"[..], b"QUJD=RA==", b"QUJDR", b"QUI=="] {
        assert_eq!(check(text, POLICY_KEY), Err(Refusal::NotBase64), "{text:?}");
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
        Handed::Handed
    );
    let handed = root.path().join(HOST_KEY.handed);
    assert_eq!(std::fs::read(&handed).expect("there"), SEALED_SO);
    assert_eq!(mode(&handed), 0o400);
    assert!(!root.path().join(HOST_KEY.refused).exists());
    // Where PID 1 lays it and the unit that opens it looks.
    assert_eq!(HOST_KEY.handed, "run/atomos-init/ssh-host-key.tpm");
    assert_eq!(HOST_KEY.refused, "run/atomos-init/ssh-host-key-refused");
    assert_eq!(HOST_KEY.sealed, "EFI/ATOMOS/ssh/host.tpm");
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
fn an_esp_with_the_installation_s_mark_and_no_key_is_one_to_make_a_key_and_says_so() {
    // The installation's first start: no sealed key, the mark laid with
    // the disk. What the units that make and seal a key run on, and what
    // the claim takes a key made at this boot for.
    let (esp, root) = (directory(), directory());
    let mark = esp.path().join(HOST_KEY.mark);
    std::fs::create_dir_all(mark.parent().expect("a directory")).expect("made");
    std::fs::write(&mark, b"").expect("laid");
    assert_eq!(
        hand(esp.path(), root.path(), &HOST_KEY).expect("to make"),
        Handed::ToMake
    );
    let to_make = root.path().join(HOST_KEY.to_make);
    assert_eq!(
        std::fs::read_to_string(&to_make).expect("there"),
        "the ESP keeps no sealed SSH host key, and the installation's mark says one is to be made\n"
    );
    assert_eq!(mode(&to_make), 0o444);
    assert!(!root.path().join(HOST_KEY.handed).exists());
    assert!(!root.path().join(HOST_KEY.refused).exists());
    // PID 1 never takes the mark away: the sealing does, once the key is
    // put.
    assert!(mark.exists());
    assert_eq!(HOST_KEY.to_make, "run/atomos-init/ssh-host-key-to-make");
    assert_eq!(HOST_KEY.mark, "EFI/ATOMOS/ssh/host.new");
    assert_eq!(
        Path::new(HOST_KEY.mark).parent(),
        Path::new(HOST_KEY.sealed).parent()
    );
}

#[test]
fn an_esp_that_lost_its_key_and_has_no_mark_leaves_nothing_and_no_key_is_made() {
    // Verifies: the owner's requirement of 2026-12-30 -- no start makes a
    // new host key where one was ever kept: an ESP without a sealed key and
    // without the installation's mark -- the key and record lost, deleted,
    // or an ESP made anew by hand -- leaves nothing the units that make a
    // key run on. Technique: partition over what the ESP keeps (nothing, a
    // record alone). Oracle: the new root empty; the breaker, the mark
    // laid, leaves the line.
    for record in [false, true] {
        let (esp, root) = (directory(), directory());
        if record {
            let at = esp.path().join(atomos_init::host_identity::RECORD);
            std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
            std::fs::write(&at, b"a record left alone\n").expect("written");
        }
        assert_eq!(
            hand(esp.path(), root.path(), &HOST_KEY).expect("missing"),
            Handed::Missing
        );
        assert_eq!(
            std::fs::read_dir(root.path()).expect("read").count(),
            0,
            "nothing left"
        );
    }
    // The breaker: the same ESP with the mark laid is one to make a key.
    let (esp, root) = (directory(), directory());
    let mark = esp.path().join(HOST_KEY.mark);
    std::fs::create_dir_all(mark.parent().expect("a directory")).expect("made");
    std::fs::write(&mark, b"").expect("laid");
    assert_eq!(
        hand(esp.path(), root.path(), &HOST_KEY).expect("to make"),
        Handed::ToMake
    );
}

#[test]
fn the_installation_s_mark_is_taken_away_once_and_said_where_it_cannot_be() {
    // A sealing cut between its key put and its mark taken away leaves
    // both; PID 1 takes the mark away at the next start that hands the key
    // on, so that no later loss of the key reads as a first start.
    let esp = directory();
    let mark = esp.path().join(HOST_KEY.mark);
    std::fs::create_dir_all(mark.parent().expect("a directory")).expect("made");
    std::fs::write(&mark, b"").expect("laid");
    assert!(atomos_init::sealed_key::settled(esp.path(), &HOST_KEY).expect("taken"));
    assert!(!mark.exists());
    // None there: nothing to take, no failure.
    assert!(!atomos_init::sealed_key::settled(esp.path(), &HOST_KEY).expect("none"));
    assert!(!atomos_init::sealed_key::unmarked(&mark).expect("none"));
    // A directory in its place that holds a file cannot be taken away:
    // said, and left.
    std::fs::create_dir(&mark).expect("made");
    std::fs::write(mark.join("x"), b"").expect("written");
    assert!(atomos_init::sealed_key::unmarked(&mark).is_err());
    assert!(mark.exists());
}

/// Verifies: REQ-FILE-4. Technique: fault injection -- the directory's
/// sync after the mark is taken away fails, through the one directory
/// sync's seam (`fault-injection`). Oracle: specification (CONTRIBUTING.md
/// §5d rule 52): the removal goes through the kept place's handle, whose
/// one directory sync is the one that ran -- counted once, and its failure
/// said, never a removal said done whose name a cut power may bring back.
#[test]
fn the_installation_s_mark_is_taken_away_by_the_one_directory_sync() {
    use atomos_syscall_process::replacement::injected;
    let esp = directory();
    let mark = esp.path().join(HOST_KEY.mark);
    std::fs::create_dir_all(mark.parent().expect("a directory")).expect("made");
    std::fs::write(&mark, b"").expect("laid");
    let counted = injected::syncs_counted();
    assert!(atomos_init::sealed_key::unmarked(&mark).expect("taken"));
    assert_eq!(
        counted.taken(),
        1,
        "the directory synced once, by the one sync"
    );
    drop(counted);
    std::fs::write(&mark, b"").expect("laid again");
    let failing = injected::syncs_failing(0, 1);
    let said = atomos_init::sealed_key::unmarked(&mark).expect_err("the sync failed");
    drop(failing);
    assert_eq!(
        atomos_syscall_process::Errno::from_io_error(&said),
        Some(atomos_syscall_process::Errno::IO),
        "{}",
        atomos_error::said(&said)
    );
    // Where its directory is not there, nor is the mark.
    assert!(!atomos_init::sealed_key::unmarked(&esp.path().join("absent/host.new")).expect("none"));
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
    std::fs::create_dir_all(esp.path().join("EFI/ATOMOS")).expect("made");
    std::fs::write(esp.path().join("EFI/ATOMOS/ssh"), b"a file").expect("written");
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

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Whatever the ESP holds, the check ends in an answer, never a panic --
    /// which in PID 1 is a machine that stops before it can say why -- and
    /// accepts only what begins as the sealing atomos writes does.
    #[test]
    fn whatever_the_esp_holds_is_answered_and_never_panics(
        bytes in proptest::collection::vec(any::<u8>(), 0..2048),
    ) {
        let _ = check(&bytes, POLICY_KEY);
        let as_base64 = check(&encoded(&bytes), POLICY_KEY);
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
        prop_assert!(check(&credential, POLICY_KEY).is_err());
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
}

/// The conditions of a sealed credential's headers, for
/// [`a_host_key_is_taken_only_sealed_as_atomos_seals_it`].
const SEALED_CONDITIONS: [Condition<'static>; 5] = [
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
fn sealed_as(rule: &[usize], sealings: &[Vec<u8>], other_key: &[u8]) -> Result<(), &'static str> {
    /// The PCR masks a header may bind or police.
    const BINDINGS: [u64; 4] = [BOUND, 1 << 7, 1 << 12, (1 << 7) | (1 << 11) | (1 << 12)];
    const POLICIES: [u64; 3] = [POLICED, 0, (1 << 11) | (1 << 14)];
    let mut credential = sealings[rule[0]].clone();
    if rule[0] == 5 {
        // The sealing's ID, one bit changed: none systemd 257 has.
        credential[0] ^= 1;
    }
    // The TPM's and the public key's headers, where the credential sealed
    // as atomos seals has them; the other sealings are refused by their ID
    // before any of it is read.
    if rule[0] == 0 || rule[0] == 5 {
        credential[TPM_HEADER..TPM_HEADER + 8].copy_from_slice(&BINDINGS[rule[1]].to_le_bytes());
        let bank: u16 = [SHA256, 0x0004][rule[2]];
        credential[TPM_HEADER + 8..TPM_HEADER + 10].copy_from_slice(&bank.to_le_bytes());
        credential[KEY_HEADER..KEY_HEADER + 8].copy_from_slice(&POLICIES[rule[3]].to_le_bytes());
    }
    let key = [POLICY_KEY, other_key][rule[4]];
    check(&encoded(&credential), key).map_err(|refused| match refused {
        Refusal::Sealed(_) => "sealed",
        Refusal::Bound(_) => "bound",
        Refusal::Bank(_) => "bank",
        Refusal::Policed(_) => "policed",
        Refusal::OtherKey => "key",
        _ => "other",
    })
}

/// What REQ-BOOT-95 and REQ-VAULT-118 answer the credential `rule` names:
/// taken where it is `tpm2-with-public-key`, PCR 7 and 12 by SHA-256 value,
/// the policy for PCR 11, the image's key byte for byte; anything else
/// refused and said, by any header that departs. A credential sealed
/// otherwise has none of the other headers to depart.
fn sealed_as_specified(rule: &[usize]) -> Result<(), BTreeSet<&'static str>> {
    if rule[0] != 0 {
        return Err(BTreeSet::from(["sealed"]));
    }
    let departs: BTreeSet<&'static str> = [
        (rule[1] != 0, "bound"),
        (rule[2] != 0, "bank"),
        (rule[3] != 0, "policed"),
        (rule[4] != 0, "key"),
    ]
    .into_iter()
    .filter_map(|(departs, header)| departs.then_some(header))
    .collect();
    if departs.is_empty() {
        Ok(())
    } else {
        Err(departs)
    }
}

/// Verifies: REQ-BOOT-95, REQ-VAULT-118. Technique: decision-table, exhaustive. Oracle: specification.
/// Every combination of what a credential's unencrypted headers say -- each
/// way systemd 257 seals one and an ID it may add, the PCRs bound by value,
/// their bank, the PCRs the signed policy is for and the public key -- for
/// the SSH host key: taken where it is sealed exactly as atomos seals it,
/// and every other refused, said by a header that departs.
/// A credential sealed otherwise, planted on the unsigned ESP, is the
/// class that was opened before PID 1 read the headers.
#[test]
fn a_host_key_is_taken_only_sealed_as_atomos_seals_it() {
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
            (Ok(()), Ok(())) => true,
            (Err(header), Err(departing)) => departing.contains(header),
            _ => false,
        },
    )
    .unwrap_or_else(|disagreement| panic!("{}", atomos_error::said(&disagreement)));
    assert_eq!(judged.rules(), 288);
    // Every condition turns a pair of rules, in the code's answer and
    // the specification's outcome both.
    if let Err(undecided) = judged.pairs() {
        panic!("{}", atomos_error::said(&undecided));
    }
}
