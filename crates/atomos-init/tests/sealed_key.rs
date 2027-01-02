// SPDX-License-Identifier: Apache-2.0

//! The SSH host key a machine keeps sealed on its ESP, handed on by PID 1
//! where it is sealed as atomos seals it, refused and said where it is not
//! (decision 0065), and the installation's mark of a key to make: held to
//! credentials systemd 257 sealed itself (`atomos_testkit::credentials`).
//! Its form is the interface's, and held there.

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use atomos_init::sealed_key::{Handed, hand};
use atomos_init_interface::policy;
use atomos_init_interface::sealed_key::{HOST_KEY, LARGEST, Refusal, Sealing};
use atomos_testkit::credentials::{HOST, NULL, POLICY_KEY, SEALED as SEALED_SO};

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
        let handed = root.join(policy::TO);
        std::fs::create_dir_all(&handed).expect("made");
        std::fs::write(handed.join(atomos_image_names::policy::KEY), key).expect("written");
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
        .join(policy::TO)
        .join(atomos_image_names::policy::KEY);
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
