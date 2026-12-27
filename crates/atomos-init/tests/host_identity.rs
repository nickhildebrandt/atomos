// SPDX-License-Identifier: Apache-2.0

//! The machine's SSH identity as a start finds it where its TPM keeps the
//! host key (roadmap M4.276): the record beside the sealed key, read
//! strictly and within bounds, the kept key's public half, why a sealed key
//! did not open -- the first cause that holds, in one order -- with the next
//! step its cause names, and a key gone from the ESP, which no start makes
//! anew.

use std::path::Path;

use atomos_init::host_identity::{
    Cause, LARGEST, Malformed, Missing, Places, RECORD, RECORDED, Record, Unleft, Unopened, kept,
    leave,
};
use atomos_init_interface::sealed_key::Refusal;
use proptest::prelude::*;

/// PCR 12 as the kernel says it at an atomos boot.
const NOUGHTS: &str = "0000000000000000000000000000000000000000000000000000000000000000\n";

/// An Ed25519 key's blob, its key `seed` repeated: the type, then the key,
/// each as an SSH string.
fn blob(seed: u8) -> Vec<u8> {
    let mut blob = vec![0, 0, 0, 11];
    blob.extend_from_slice(b"ssh-ed25519");
    blob.extend_from_slice(&[0, 0, 0, 32]);
    blob.extend_from_slice(&[seed; 32]);
    blob
}

/// `bytes` in standard base64, as OpenSSH writes a key: a key blob of 51
/// bytes needs no padding.
fn in_base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    assert_eq!(bytes.len() % 3, 0, "no padding written");
    bytes
        .chunks(3)
        .flat_map(|group| {
            let value = u32::from_be_bytes([0, group[0], group[1], group[2]]);
            [18, 12, 6, 0].map(|shift| char::from(DIGITS[((value >> shift) & 0x3f) as usize]))
        })
        .collect()
}

/// The public half of that key as the record says it: no comment.
fn key(seed: u8) -> String {
    format!("ssh-ed25519 {}", in_base64(&blob(seed)))
}

/// A record of the key `seed`, sealed to PCR 7 `pcr_7` under the storage
/// root key `storage_key`.
fn record(seed: u8, pcr_7: [u8; 32], storage_key: Option<&[u8]>) -> Record {
    Record {
        key: key(seed),
        pcr_7,
        storage_key: storage_key.map(<[u8]>::to_vec),
    }
}

#[test]
fn a_key_is_written_as_openssh_writes_it() {
    // Oracle: Python's `base64` over seed 1's blob, run when this test was
    // written -- the key's line as `ssh-keygen` writes it, its comment
    // aside.
    assert_eq!(
        key(1),
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB"
    );
}

#[test]
fn a_record_is_read_as_it_is_written_and_nothing_looser() {
    // Technique: round trip, then error guessing over each line. Oracle:
    // the form as `Record::to_text` writes it.
    let whole = record(3, [0xab; 32], Some(b"\x00\x23 a storage key"));
    let text = whole.to_text();
    assert_eq!(
        text,
        format!(
            "atomos-ssh-host-key-sealed\nkey {}\npcr-7 {}\nstorage-key {}\n",
            key(3),
            "ab".repeat(32),
            atomos_hexadecimal::encode(b"\x00\x23 a storage key")
        )
    );
    assert_eq!(Record::read(text.as_bytes()), Ok(whole.clone()));
    let without = record(3, [0xab; 32], None);
    assert_eq!(Record::read(without.to_text().as_bytes()), Ok(without));
    let line = |line, expected| Err(Malformed::Line { line, expected });
    let pcr = "ab".repeat(32);
    for (text, refused) in [
        (String::new(), line(1, "text whose every line ends")),
        (
            text.trim_end().to_owned(),
            line(1, "text whose every line ends"),
        ),
        (
            "atomos-something-else\n".to_owned(),
            line(1, "atomos-ssh-host-key-sealed"),
        ),
        ("atomos-ssh-host-key-sealed\n".to_owned(), line(2, "key")),
        (
            format!("atomos-ssh-host-key-sealed\nkey {}\n", key(3)),
            line(3, "pcr-7"),
        ),
        (
            format!(
                "atomos-ssh-host-key-sealed\nkey {}\npcr-7 {}\n",
                key(3),
                pcr.to_uppercase()
            ),
            line(3, "pcr-7 and 32 bytes in hexadecimal"),
        ),
        (
            format!(
                "atomos-ssh-host-key-sealed\nkey {}\npcr-7 {}\n",
                key(3),
                &pcr[..62]
            ),
            line(3, "pcr-7 and 32 bytes in hexadecimal"),
        ),
        (
            format!(
                "atomos-ssh-host-key-sealed\nkey {}\npcr-7 {pcr}\nstorage-key \n",
                key(3)
            ),
            line(4, "storage-key and bytes in hexadecimal"),
        ),
        (
            format!(
                "atomos-ssh-host-key-sealed\nkey {}\npcr-7 {pcr}\nstorage key 00\n",
                key(3)
            ),
            line(4, "storage-key"),
        ),
        (format!("{text}one more\n"), line(5, "the record's end")),
        (
            format!("atomos-ssh-host-key-sealed\nkey ssh-ed25519\npcr-7 {pcr}\n"),
            Err(Malformed::Key),
        ),
        (
            format!(
                "atomos-ssh-host-key-sealed\nkey ssh-rsa {}\npcr-7 {pcr}\n",
                in_base64(&blob(3))
            ),
            Err(Malformed::Key),
        ),
        (
            format!(
                "atomos-ssh-host-key-sealed\nkey {} root@made\npcr-7 {pcr}\n",
                key(3)
            ),
            Err(Malformed::Key),
        ),
        (
            format!("atomos-ssh-host-key-sealed\nkey ssh-ed25519 AAAA====\npcr-7 {pcr}\n"),
            Err(Malformed::Key),
        ),
    ] {
        assert_eq!(Record::read(text.as_bytes()), refused, "{text:?}");
    }
    // Not text at all.
    assert_eq!(
        Record::read(b"\xff\xfe\n"),
        line(1, "text whose every line ends")
    );
    // Said, each by the line the form has there.
    assert_eq!(
        Malformed::Line {
            line: 3,
            expected: "pcr-7"
        }
        .to_string(),
        "its line 3 is not pcr-7"
    );
}

#[test]
fn a_key_with_a_terminal_s_control_in_it_is_no_key() {
    // Verifies: PID 1 says the record's key on the console, and the record
    // lies on the unsigned ESP: a key with a tab or a carriage return inside
    // its base64 -- which the decoder alone skips -- or an escape in a type
    // its blob names too is refused, so that no record puts a terminal's
    // controls on the console. Technique: error guessing. Oracle: OpenSSH's
    // public key line, printable ASCII alone.
    let pcr = "ab".repeat(32);
    let line = |key: String| format!("atomos-ssh-host-key-sealed\nkey {key}\npcr-7 {pcr}\n");
    let whole = key(3);
    let (front, back) = whole.split_at(20);
    for key in [
        format!("{front}\r{back}"),
        format!("{front}\t{back}"),
        format!(
            "\u{1b}[2J {}",
            in_base64(&[0, 0, 0, 4, 0x1b, b'[', b'2', b'J', 0, 0, 0, 0])
        ),
    ] {
        assert_eq!(
            Record::read(line(key.clone()).as_bytes()),
            Err(Malformed::Key),
            "{key:?}"
        );
    }
    // The breaker: the same key whole is one.
    assert!(Record::read(line(whole.clone()).as_bytes()).is_ok());
}

#[test]
fn a_record_on_the_esp_is_read_within_its_bound() {
    let directory = tempfile::Builder::new()
        .prefix("atomos-init-record-")
        .tempdir()
        .expect("a directory of the test's own");
    let esp = directory.path();
    // None there: nothing, said by nobody.
    assert_eq!(kept(esp), Ok(None));
    let at = esp.join(RECORD);
    std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
    let whole = record(4, [0x11; 32], Some(b"srk"));
    std::fs::write(&at, whole.to_text()).expect("written");
    assert_eq!(kept(esp), Ok(Some(whole)));
    // Larger than any record: refused before it is read whole.
    std::fs::write(&at, vec![b'a'; LARGEST as usize + 1]).expect("written");
    assert_eq!(kept(esp), Err(Malformed::Large));
    assert_eq!(
        Malformed::Large.to_string(),
        "it is larger than 16384 bytes, which no record is"
    );
    // Where its directory is a file, it cannot even be opened: said, and
    // no record taken for none.
    let walled = tempfile::Builder::new()
        .prefix("atomos-init-record-")
        .tempdir()
        .expect("a directory of the test's own");
    let ssh = walled.path().join(RECORD);
    let ssh = ssh.parent().expect("a directory");
    std::fs::create_dir_all(ssh.parent().expect("a directory")).expect("made");
    std::fs::write(ssh, b"").expect("a file in the directory's place");
    assert!(
        matches!(kept(walled.path()), Err(Malformed::Unread { .. })),
        "{:?}",
        kept(walled.path())
    );
    // A directory in its place does not read.
    std::fs::remove_file(&at).expect("removed");
    std::fs::create_dir(&at).expect("made");
    assert!(
        matches!(kept(esp), Err(Malformed::Unread { .. })),
        "{:?}",
        kept(esp)
    );
}

#[test]
fn what_pid_1_left_of_the_record_is_read_back_whole() {
    let directory = tempfile::Builder::new()
        .prefix("atomos-init-recorded-")
        .tempdir()
        .expect("a directory of the test's own");
    let root = directory.path();
    let recorded = record(5, [0x22; 32], None);
    leave(root, &recorded).expect("left");
    let path = root.join(RECORDED);
    let text = std::fs::read(&path).expect("read");
    assert_eq!(text, recorded.to_text().into_bytes());
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&path)
            .expect("there")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o444);
    }
    // Where it cannot be written -- its directory a file -- said, and
    // nothing half written left.
    let blocked = root.join("blocked");
    std::fs::write(&blocked, b"").expect("written");
    let failure = leave(&blocked, &recorded).expect_err("not left");
    let said = atomos_error::said(&failure);
    assert!(
        said.starts_with(
            "what the record beside the sealed SSH host key says could not be left at "
        ) && said.contains("so where it does not open its public half is not said: "),
        "{said}"
    );
}

/// A machine's places for [`Unopened::read`] in a directory of the test's
/// own: PCR 12 noughts, PCR 7 `pcr_7`, the storage root key `storage_key`
/// where systemd left one, and PID 1's copy of the record `recorded` where
/// it left one.
fn machine(
    pcr_7: [u8; 32],
    storage_key: Option<&[u8]>,
    recorded: Option<&Record>,
) -> (tempfile::TempDir, Places) {
    let directory = tempfile::Builder::new()
        .prefix("atomos-init-unopened-")
        .tempdir()
        .expect("a directory of the test's own");
    let at = |name: &str| directory.path().join(name);
    let places = Places {
        pcr_7: at("pcr-7"),
        pcr_12: at("pcr-12"),
        storage_key: at("srk"),
        recorded: at("recorded"),
    };
    std::fs::write(&places.pcr_12, NOUGHTS).expect("written");
    std::fs::write(
        &places.pcr_7,
        format!("{}\n", atomos_hexadecimal::encode_upper(pcr_7)),
    )
    .expect("written");
    if let Some(storage_key) = storage_key {
        std::fs::write(&places.storage_key, storage_key).expect("written");
    }
    if let Some(recorded) = recorded {
        std::fs::write(&places.recorded, recorded.to_text()).expect("written");
    }
    (directory, places)
}

#[test]
fn why_a_key_did_not_open_is_the_first_cause_that_holds() {
    // Technique: decision table, each cause with every later one holding
    // too, so that the order is what is tested. Oracle: decision 0065's
    // seal -- TPM, storage root key, PCR 7 and PCR 12 -- and roadmap
    // M4.276.
    let sealed = [0x33; 32];
    let recorded = record(6, sealed, Some(b"srk-sealed"));
    let key = Some(recorded.key.clone());
    // All as it was sealed: none of them.
    let (_kept, places) = machine(sealed, Some(b"srk-sealed"), Some(&recorded));
    assert_eq!(
        Unopened::read(&places),
        Unopened {
            cause: Cause::Unshown,
            key: key.clone()
        }
    );
    // PCR 12 not noughts.
    std::fs::write(&places.pcr_12, "00ff\n").expect("written");
    assert_eq!(
        Unopened::read(&places).cause,
        Cause::Configured {
            value: "00ff".to_owned()
        }
    );
    // And PCR 7 another: Secure Boot's state first.
    std::fs::write(&places.pcr_7, "44".repeat(32)).expect("written");
    assert_eq!(
        Unopened::read(&places).cause,
        Cause::SecureBoot {
            sealed,
            now: [0x44; 32]
        }
    );
    // And another storage root key: another TPM first.
    std::fs::write(&places.storage_key, b"srk-other").expect("written");
    assert_eq!(Unopened::read(&places).cause, Cause::OtherTpm);
    // And no TPM at all: that first of all.
    std::fs::remove_file(&places.pcr_12).expect("removed");
    assert_eq!(
        Unopened::read(&places),
        Unopened {
            cause: Cause::NoTpm,
            key
        }
    );
}

#[test]
fn what_the_machine_cannot_compare_is_no_cause() {
    // No record left by PID 1, a storage root key on either side only, a
    // PCR 7 that does not read: none of them is taken for a change.
    let sealed = [0x55; 32];
    let (_none, places) = machine([0x66; 32], Some(b"srk"), None);
    assert_eq!(
        Unopened::read(&places),
        Unopened {
            cause: Cause::Unshown,
            key: None
        }
    );
    let without_a_key = record(7, sealed, None);
    let (_one, places) = machine(sealed, Some(b"srk-now"), Some(&without_a_key));
    assert_eq!(Unopened::read(&places).cause, Cause::Unshown);
    let with_a_key = record(7, sealed, Some(b"srk"));
    let (_other, places) = machine(sealed, None, Some(&with_a_key));
    assert_eq!(Unopened::read(&places).cause, Cause::Unshown);
    std::fs::write(&places.pcr_7, "not a digest\n").expect("written");
    assert_eq!(Unopened::read(&places).cause, Cause::Unshown);
    // A PCR 12 there that does not read is no TPM gone, and no noughts.
    std::fs::remove_file(&places.pcr_12).expect("removed");
    std::fs::create_dir(&places.pcr_12).expect("made");
    assert_eq!(Unopened::read(&places).cause, Cause::Unshown);
    // A copy of the record that does not read: no key said.
    std::fs::write(&places.recorded, b"no record\n").expect("written");
    assert_eq!(Unopened::read(&places).key, None);
}

#[test]
fn the_finding_says_why_the_kept_key_and_the_one_next_step() {
    // Oracle: the brief's finding -- the cause, the kept key, no SSH, and
    // the one next step -- for every cause; the key as its public half,
    // whose fingerprint any client works out (the coordinator's note of
    // 2026-12-30: nothing hashed at a start).
    let kept_key = key(9);
    let causes = [
        Cause::NoTpm,
        Cause::Refused(Refusal::Large),
        Cause::OtherTpm,
        Cause::SecureBoot {
            sealed: [1; 32],
            now: [2; 32],
        },
        Cause::Configured {
            value: "ff".to_owned(),
        },
        Cause::Unshown,
    ];
    let mut steps = std::collections::BTreeSet::new();
    for cause in causes {
        let finding = Unopened {
            cause: cause.clone(),
            key: Some(kept_key.clone()),
        }
        .to_string();
        assert!(
            finding.starts_with(&format!(
                "the SSH host key sealed on the ESP did not open at this start, and is kept: \
                 {cause}. This start offers no SSH, and no key is made in its place. The kept key \
                 is {kept_key}. "
            )),
            "{finding}"
        );
        assert!(finding.ends_with(&cause.next_step()), "{finding}");
        steps.insert(cause.next_step());
    }
    // A step of its own for each cause.
    assert_eq!(steps.len(), 6);
    assert_eq!(
        Cause::SecureBoot {
            sealed: [1; 32],
            now: [2; 32]
        }
        .to_string(),
        format!(
            "PCR 7 holds {}, not {} as when it was sealed: Secure Boot's state changed -- its \
             keys, db or dbx",
            "02".repeat(32),
            "01".repeat(32)
        )
    );
    assert_eq!(
        Cause::Refused(Refusal::Large).to_string(),
        "PID 1 refused it before it was opened, as it is larger than 65536 bytes, which no \
         sealed key is"
    );
    let unrecorded = Unopened {
        cause: Cause::Unshown,
        key: None,
    }
    .to_string();
    assert!(
        unrecorded.contains("No record PID 1 read beside it says which key is kept. "),
        "{unrecorded}"
    );
    assert_eq!(
        Unleft("the kernel's words".to_owned()).to_string(),
        "what PID 1 found of the SSH host key sealed on the ESP could not be left for the units \
         that open or make one (the kernel's words): this start offers no SSH, and no key is \
         made. Start the machine again: the start that opens the key serves it again."
    );
}

#[test]
fn the_next_step_follows_from_the_cause_and_names_installing_anew_where_nothing_comes_back() {
    // Oracle: the coordinator's ruling of 2026-12-29 (2 (a), with
    // acts-r5's): the step follows from the cause, a restart alone only
    // where the next start can open the key.
    // Where the state may never come back -- a TPM gone or cleared, a db,
    // dbx or firmware update, a refusal no start can read, a file damaged
    // with no copy -- the step says the machine makes no other key by
    // itself and what installing anew does; never rolling dbx back. Where it
    // comes back by a restart alone, the step says no more.
    let anew = "the machine makes no other key by itself: installing it anew, the owner's act, \
                is what makes one, sealed at its first start and admitted to the project (atomos \
                ssh admit).";
    for cause in [
        Cause::NoTpm,
        Cause::Refused(Refusal::Large),
        Cause::OtherTpm,
        Cause::SecureBoot {
            sealed: [1; 32],
            now: [2; 32],
        },
        Cause::Unshown,
    ] {
        assert!(cause.next_step().ends_with(anew), "{cause:?}");
    }
    let secure_boot = Cause::SecureBoot {
        sealed: [1; 32],
        now: [2; 32],
    }
    .next_step();
    assert!(secure_boot.contains("never roll dbx back"), "{secure_boot}");
    assert!(
        !Cause::Configured {
            value: "ff".to_owned()
        }
        .next_step()
        .contains("anew")
    );
    // A refusal putting the file back does not end -- the image's policy
    // key another, or none -- and one of the ESP not read, each has its own
    // step; the file's own damage or forgery another.
    let policy = Cause::Refused(Refusal::OtherKey).next_step();
    assert!(
        policy.starts_with(
            "The image this start runs holds the key to another PCR policy than the sealed key \
             was sealed to, or none: start the version that sealed it"
        ) && policy.ends_with(anew),
        "{policy}"
    );
    for refusal in [
        Refusal::NoPolicy,
        Refusal::PolicyUnread {
            why: "gone".to_owned(),
        },
    ] {
        assert_eq!(Cause::Refused(refusal).next_step(), policy);
    }
    let unread = Cause::Refused(Refusal::Unread {
        why: "EIO".to_owned(),
    })
    .next_step();
    assert!(
        unread.starts_with("The ESP could not be read: look at the disk")
            && !unread.contains("anew"),
        "{unread}"
    );
    let damaged = Cause::Refused(Refusal::Large).next_step();
    assert_eq!(damaged, Missing::next_step());
    assert!(damaged.starts_with("Where a copy of the sealed key this machine wrote"));
    for refusal in [Refusal::NotBase64, Refusal::Short, Refusal::Bank(4)] {
        assert_eq!(Cause::Refused(refusal).next_step(), damaged);
    }
    assert_eq!(
        [policy, unread, damaged]
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        3
    );
}

#[test]
fn a_key_gone_from_the_esp_is_said_with_the_key_the_record_names_and_none_is_made() {
    // Oracle: the owner's requirement of 2026-12-30 -- a machine's SSH
    // identity never changes by itself: where the sealed key is gone and
    // no installation's mark says one is to be made, the finding says no
    // key is made, which key the machine had where its record says it, and
    // the way back -- the machine's own key put back -- before installing
    // anew.
    let named = Missing { key: Some(key(4)) }.to_string();
    assert_eq!(
        named,
        format!(
            "no sealed SSH host key is on the ESP, and no installation's mark says one is to be \
             made at this start: no key is made, as one made would be another identity, and this \
             start offers no SSH. The record beside its place names {}, which the machine had. \
             Where a copy of the sealed key this machine wrote at EFI/ATOMOS/ssh/host.tpm on its \
             ESP is kept, put it back and start the machine again: a start that opens it serves \
             it again; atomos keeps none. Where none is kept, the machine makes no other key by \
             itself: installing it anew, the owner's act, is what makes one, sealed at its first \
             start and admitted to the project (atomos ssh admit).",
            key(4)
        )
    );
    let unnamed = Missing { key: None }.to_string();
    assert!(
        unnamed.contains(
            "No record on the ESP says which key the machine had: the ESP lost both, was not \
             mounted, or this machine was never installed onto it. Where a copy"
        ),
        "{unnamed}"
    );
}

#[test]
fn the_record_s_places_are_the_esp_s_and_pid_1_s() {
    assert_eq!(RECORD, "EFI/ATOMOS/ssh/host.rec");
    assert_eq!(
        Path::new(RECORD).parent(),
        Path::new(atomos_init_interface::sealed_key::HOST_KEY.sealed).parent()
    );
    assert_eq!(RECORDED, "run/atomos-init/ssh-host-key-recorded");
}

proptest! {
    // Each case writes and reads a few lines of text in memory: 256 cover the fields' lengths and bytes many times over in
    // well under a second.
    #![proptest_config(atomos_testkit::properties::with_cases(256))]

    /// Any record reads back as it was written.
    #[test]
    fn any_record_reads_back_as_it_was_written(
        seed in any::<u8>(),
        pcr_7 in any::<[u8; 32]>(),
        storage_key in proptest::option::of(proptest::collection::vec(any::<u8>(), 1..300)),
    ) {
        let whole = record(seed, pcr_7, storage_key.as_deref());
        prop_assert_eq!(Record::read(whole.to_text().as_bytes()), Ok(whole));
    }

    /// Any bytes are a record or a refusal, never a panic: PID 1 reads them
    /// from the unsigned ESP.
    #[test]
    fn any_bytes_are_read_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = Record::read(&bytes);
    }
}
