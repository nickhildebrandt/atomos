// SPDX-License-Identifier: Apache-2.0

//! What the device vault keeps, held to where it is kept and to its anchor
//! in the TPM (decision 0033; decision 0019 as amended 2026-12-31): a keep
//! that is not written is not held, and says where; a copy behind its
//! anchor, or under an anchor that does not read, is refused, said by a
//! message of its own and never repaired, and taken again only by the act
//! that names its cause.

mod made;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use atomos_cryptography::password::Cost;
use atomos_journal::Priority;
use atomos_journal::message::keyring::{
    KEYRING_DEVICE_VAULT_BEHIND, KEYRING_DEVICE_VAULT_KEPT_ANEW, KEYRING_DEVICE_VAULT_UNANCHORED,
};
use atomos_keyring::device_vault::{self, Failure, Kept, Place, Refusal};
use atomos_ledger::anchor::{Asked, Reading};
use atomos_secret::{Buffer, SecretBox};
use atomos_syscall_process::replacement::injected;
use atomos_testkit::read_only::ReadOnly;
use atomos_tpm::anchor::{Anchor, Anew, Chip, Holder, Unanchored};
use atomos_vault::Vault;

use crate::made::{BEGUN_AT, Beside, anchor_at, kept_apart, kept_open, opened_or_made};

#[test]
fn what_is_not_kept_is_not_held_and_says_where() {
    let temporary = atomos_testkit::shallow::directory("keyring-not-kept").expect("a directory");
    let at = temporary.path();
    let file = at.join(device_vault::FILE);
    let vault =
        Vault::create(&SecretBox::new("a passphrase".into()), Cost::FLOOR).expect("a vault");
    let secret = Buffer::from(&b"a secret"[..]);
    let open = |place: Place, marks: Option<std::path::PathBuf>| {
        opened_or_made(
            place,
            vault.device_vault_key().expect("a key"),
            &vault,
            marks,
        )
        .map(|(kept, _)| kept)
    };

    // A name no entry can have, in memory and in a file: refused, naming
    // where it would have been kept.
    let mut in_memory = open(Place::Memory, None).expect("in memory");
    assert_eq!(in_memory.place(), Some(&Place::Memory));
    let refused = in_memory
        .keep(&[("no/name", &secret)])
        .expect_err("no name");
    assert!(
        matches!(&refused, device_vault::Failure::Vault { path, .. } if path.as_os_str() == "memory"),
        "{}",
        atomos_error::said(&refused)
    );
    // Its anchor kept apart from its directory, as a TPM's counter is: the
    // directory taken away below leaves it.
    let chip = atomos_testkit::shallow::directory("keyring-not-kept-anchor").expect("a directory");
    let mut in_file = kept_apart(
        Place::File(file.clone()),
        vault.device_vault_key().expect("a key"),
        &vault,
        &chip.path().join("anchor"),
    )
    .expect("opened");
    in_file.make().expect("made");
    assert_eq!(in_file.place(), Some(&Place::File(file.clone())));
    let refused = in_file.keep(&[("no/name", &secret)]).expect_err("no name");
    assert!(
        matches!(&refused, device_vault::Failure::Vault { path, .. } if *path == file),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(in_file.is_empty() && in_memory.is_empty());
    // What it shows of itself is where it is, never what it holds.
    in_memory.keep(&[("token", &secret)]).expect("kept");
    let shown = format!("{in_memory:?}");
    assert!(shown.starts_with("Kept { place: Memory"), "{shown}");
    assert!(!shown.contains("a secret"), "{shown}");

    // Its file gone from under it: not written, so not held in memory either.
    std::fs::remove_dir_all(at).expect("gone");
    let refused = in_file
        .keep(&[("token", &secret)])
        .expect_err("not written");
    assert!(
        matches!(&refused, device_vault::Failure::File { path, .. } if *path == file),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(!in_file.holds("token"));
    // Nowhere to make it -- neither the file nor its directory there:
    // refused, naming the file, and nothing made. Its anchor, apart as a
    // TPM's is, begins: the copy it would anchor is what is not written.
    let refused = kept_apart(
        Place::File(file.clone()),
        vault.device_vault_key().expect("a key"),
        &vault,
        &chip.path().join("unmade"),
    )
    .and_then(|mut unmade| unmade.make())
    .expect_err("no directory");
    assert!(
        matches!(&refused, device_vault::Failure::File { path, .. } if *path == file),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(!at.exists());

    // A file it cannot read, and marks it cannot make: refused, not made
    // afresh over it -- nothing is written, beside it either: a device_vault
    // vault is made only where its file is not there at all (boundary).
    std::fs::create_dir_all(&file).expect("a directory where the file is");
    let refused = open(Place::File(file.clone()), None).expect_err("unreadable");
    assert!(
        matches!(&refused, device_vault::Failure::File { path, .. } if *path == file),
        "{}",
        atomos_error::said(&refused)
    );
    let listed: Vec<_> = std::fs::read_dir(at)
        .expect("listed")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    assert_eq!(listed, [device_vault::FILE]);
    let marks = at.join("marks");
    let mut marked = open(Place::Memory, Some(marks.clone())).expect("in memory");
    // The marks' directory made as it opened, a file in its place since.
    std::fs::remove_dir(&marks).expect("the marks' directory, empty");
    std::fs::write(&marks, b"").expect("a file where the marks are");
    let refused = marked.keep(&[("token", &secret)]).expect_err("no marks");
    assert!(
        matches!(&refused, device_vault::Failure::Unmarked { name, path, .. }
            if name == "token" && *path == marks.join("token")),
        "{}",
        atomos_error::said(&refused)
    );
    // Kept all the same, as it says: only its mark is missing.
    assert!(
        refused
            .to_string()
            .starts_with("token is kept, and its mark at ")
    );
    assert!(marked.holds("token"));
}

/// A device vault's anchor whose begins and raises the TPM refuses while
/// `refuses` holds: its reads, and else its acts, as [`Beside`]'s.
struct Unraising {
    beside: Beside,
    refuses: Arc<AtomicBool>,
}

impl Holder for Unraising {
    fn read(&mut self) -> Result<Reading, atomos_tpm::Error> {
        self.beside.read()
    }

    fn asked(&mut self, asked: Asked) -> Result<(), Unanchored> {
        if self.refuses.load(Ordering::SeqCst) {
            return Err(Unanchored::Unbegun(Anchor::DEVICE_VAULT));
        }
        self.beside.asked(asked)
    }
}

/// Verifies: REQ-VAULT-363. Technique: state transition, fault-injection
/// -- a whole older copy put back, its anchor unreadable, a raise refused,
/// the recovery's cause. Oracle: specification (decision 0019 as amended
/// 2026-12-31): behind or unanchored, refused, said by a message of its own
/// and never repaired; a copy whose raise was refused kept, and the raise
/// done before the next copy, which is refused while it cannot be; a
/// counter moved past an open copy refuses it from then on; taken again
/// only by the act that names its cause, and left as it is where that act
/// cannot read the anchor or write the copy.
#[test]
fn a_device_vault_behind_its_anchor_is_refused_and_taken_again_by_the_recovery_s_cause_alone() {
    let temporary = atomos_testkit::shallow::directory("keyring-behind").expect("a directory");
    let at = temporary.path();
    let file = at.join(device_vault::FILE);
    let anchor = anchor_at(&file);
    let vault =
        Vault::create(&SecretBox::new("a passphrase".into()), Cost::FLOOR).expect("a vault");
    let key = || vault.device_vault_key().expect("a key");
    let host_key = Buffer::from(&b"the host key"[..]);
    let (mut kept, _) =
        opened_or_made(Place::File(file.clone()), key(), &vault, None).expect("made");
    // Begun before the first copy, which carries one above the begin, and
    // raised to it.
    assert_eq!(
        std::fs::read_to_string(&anchor).expect("begun"),
        format!("counted {}", BEGUN_AT + 1)
    );
    let first = std::fs::read(&file).expect("the first copy");
    kept.keep(&[("ssh_host_ed25519_key", &host_key)])
        .expect("kept");
    assert_eq!(
        std::fs::read_to_string(&anchor).expect("raised"),
        format!("counted {}", BEGUN_AT + 2)
    );
    drop(kept);

    // A raise the TPM refuses: the copy is kept all the same, and said so;
    // the raise owed is done before the next copy, which is refused, and
    // nothing written, while the TPM refuses it.
    let refusing = Arc::new(AtomicBool::new(true));
    let mut unraised = Kept::open(
        Place::File(file.clone()),
        key(),
        &vault,
        None,
        Box::new(Unraising {
            beside: Beside { at: anchor.clone() },
            refuses: Arc::clone(&refusing),
        }),
    )
    .expect("opened");
    let token = Buffer::from(&b"a token"[..]);
    let failure = unraised.keep(&[("token", &token)]).expect_err("not raised");
    assert!(failure.is_kept(), "{}", atomos_error::said(&failure));
    let written = std::fs::read(&file).expect("the copy");
    let refused = unraised.keep(&[("later", &token)]);
    assert!(
        matches!(refused, Err(Failure::Refused(Refusal::Unanchored { .. }))),
        "{refused:?}"
    );
    assert_eq!(std::fs::read(&file).expect("left"), written);
    refusing.store(false, Ordering::SeqCst);
    unraised.keep(&[("later", &token)]).expect("kept");
    drop(unraised);
    let again = kept_open(Place::File(file.clone()), key(), &vault, None).expect("opened");
    assert!(again.holds("token") && again.holds("later") && again.refusal().is_none());
    assert_eq!(
        std::fs::read_to_string(&anchor).expect("raised"),
        format!("counted {}", BEGUN_AT + 4)
    );
    drop(again);
    let current = std::fs::read(&file).expect("the current copy");

    // The first copy put back: behind, said as its own message, left as it
    // is; nothing kept in it.
    std::fs::write(&file, &first).expect("put back");
    let mut refused = kept_open(Place::File(file.clone()), key(), &vault, None).expect("opened");
    let refusal = refused.refusal().expect("refused").clone();
    assert!(matches!(refusal, Refusal::Behind { .. }), "{refusal:?}");
    assert_eq!(refusal.message().id, KEYRING_DEVICE_VAULT_BEHIND.id);
    // Its way back, the recovery; a new installation on the same TPM
    // refused until installing renews the anchors; no act gives the device
    // vault up (D-20261231-1910-2; the coordinator's ruling 2 on review2).
    for said in [
        refusal.to_string().as_str(),
        KEYRING_DEVICE_VAULT_BEHIND.logged().expect("logged").remedy,
    ] {
        the_way_back(said);
    }
    assert!(refused.keep(&[("token", &host_key)]).is_err());
    assert_eq!(std::fs::read(&file).expect("left"), first, "never repaired");

    // An anchor that does not read: unanchored, its own message.
    std::fs::write(&anchor, "garbled").expect("garbled");
    let mut unread = kept_open(Place::File(file.clone()), key(), &vault, None).expect("opened");
    let refusal = unread.refusal().expect("refused").clone();
    assert!(matches!(refusal, Refusal::Unanchored { .. }), "{refusal:?}");
    assert_eq!(refusal.message().id, KEYRING_DEVICE_VAULT_UNANCHORED.id);
    let cause = Anew::Recovered {
        chip: Chip::Known,
        by: "SHA256:administrator".to_owned(),
    };
    assert!(matches!(unread.anew(&cause), Err(Failure::Refused(_))));

    // The anchor read again; the copy put back taken again by the
    // recovery's cause, said, and held to the anchor from then on.
    std::fs::write(&anchor, format!("counted {}", BEGUN_AT + 4)).expect("as it was");
    let said = refused.anew(&cause).expect("kept anew");
    assert_eq!(
        said.iter()
            .map(|(priority, message, _)| (*priority, message.id))
            .collect::<Vec<_>>(),
        [(Priority::Warning, KEYRING_DEVICE_VAULT_KEPT_ANEW.id)]
    );
    assert!(refused.refusal().is_none() && !refused.holds("token"));
    refused.keep(&[("token", &host_key)]).expect("kept");
    assert_eq!(refused.anew(&cause).expect("open already"), []);
    drop(refused);
    assert_ne!(std::fs::read(&file).expect("kept anew"), current);
    let opened = kept_open(Place::File(file), key(), &vault, None).expect("opened");
    assert!(opened.holds("token") && opened.refusal().is_none());
}

/// Verifies: REQ-VAULT-363. Technique: state transition, fault-injection
/// -- an anchor that does not read at the making and at a keep, a counter
/// moved past an open copy, the recovery's act unable to read the anchor
/// or write the copy. Oracle: specification (decision 0019 as amended
/// 2026-12-31): nothing made or kept without its anchor; a copy behind is
/// refused from then on, and left behind where the act that names its
/// cause cannot read the anchor or write the copy.
#[test]
fn an_open_device_vault_is_refused_once_its_anchor_moves_past_or_does_not_read() {
    let temporary = atomos_testkit::shallow::directory("keyring-moved").expect("a directory");
    let at = temporary.path();
    let file = at.join(device_vault::FILE);
    let anchor = anchor_at(&file);
    let vault =
        Vault::create(&SecretBox::new("a passphrase".into()), Cost::FLOOR).expect("a vault");
    let key = || vault.device_vault_key().expect("a key");
    let host_key = Buffer::from(&b"the host key"[..]);
    let cause = Anew::Recovered {
        chip: Chip::Known,
        by: "SHA256:administrator".to_owned(),
    };
    // An anchor that does not read: nothing made.
    std::fs::write(&anchor, "garbled").expect("garbled");
    let refused = opened_or_made(Place::File(file.clone()), key(), &vault, None).map(drop);
    assert!(
        matches!(refused, Err(Failure::Refused(Refusal::Unanchored { .. }))),
        "{refused:?}"
    );
    // The way back it names is the recovery, which no start does, and no
    // act that lays an index again: there is none.
    let said = refused
        .map_err(|failure| atomos_error::said(&failure))
        .expect_err("refused");
    for remedy in [
        said.as_str(),
        KEYRING_DEVICE_VAULT_UNANCHORED
            .logged()
            .expect("logged")
            .remedy,
    ] {
        assert!(
            remedy.contains("waits on the recovery's blocks") && !remedy.contains("laid anew"),
            "{remedy}"
        );
        the_way_back(remedy);
    }
    assert!(!file.exists());
    std::fs::remove_file(&anchor).expect("taken away");
    let (mut opened, _) =
        opened_or_made(Place::File(file.clone()), key(), &vault, None).expect("made");
    opened.keep(&[("token", &host_key)]).expect("kept");
    // Its anchor unread at a keep: refused, nothing kept.
    let counted = std::fs::read_to_string(&anchor).expect("the anchor");
    std::fs::write(&anchor, "garbled").expect("garbled");
    let refused = opened.keep(&[("later", &host_key)]);
    assert!(
        matches!(refused, Err(Failure::Refused(Refusal::Unanchored { .. }))),
        "{refused:?}"
    );
    std::fs::write(&anchor, counted).expect("as it was");

    // Its counter moved past it while it is open: behind from then on.
    std::fs::write(&anchor, "counted 2000").expect("moved past");
    let refused = opened.keep(&[("token", &host_key)]);
    assert!(
        matches!(refused, Err(Failure::Refused(Refusal::Behind { .. }))),
        "{refused:?}"
    );
    assert!(matches!(opened.refusal(), Some(Refusal::Behind { .. })));
    // The act whose anchor does not read, or whose copy cannot be written
    // -- its directory one it cannot write in --: refused, left behind.
    std::fs::write(&anchor, "garbled").expect("garbled");
    let refused = opened.anew(&cause);
    assert!(
        matches!(refused, Err(Failure::Refused(Refusal::Unanchored { .. }))),
        "{refused:?}"
    );
    std::fs::write(&anchor, "counted 2000").expect("as it was");
    let unwritable = ReadOnly::of([at.to_owned()]).expect("its directory unwritable");
    let refused = opened.anew(&cause);
    drop(unwritable);
    assert!(
        matches!(&refused, Err(failure) if !failure.is_kept()),
        "{refused:?}"
    );
    assert!(matches!(opened.refusal(), Some(Refusal::Behind { .. })));
    opened.anew(&cause).expect("kept anew");
    assert!(opened.holds("token") && opened.refusal().is_none());
}

/// Verifies: REQ-VAULT-363. Technique: fault-injection -- a keep whose
/// directory's sync fails, and the next keep's sync of that directory
/// failing again. Oracle: specification (decision 0019 as amended
/// 2026-12-31; the brief: never refused for a cut alone): the counter is
/// never raised to the count a copy carries while that copy's directory is
/// not on the disk, so that a power cut leaves no copy behind it.
#[test]
fn a_copy_whose_directory_was_not_synced_raises_nothing_until_it_is() {
    let temporary = atomos_testkit::shallow::directory("keyring-unflushed").expect("a directory");
    let file = temporary.path().join(device_vault::FILE);
    let anchor = anchor_at(&file);
    let vault =
        Vault::create(&SecretBox::new("a passphrase".into()), Cost::FLOOR).expect("a vault");
    let key = || vault.device_vault_key().expect("a key");
    let secret = Buffer::from(&b"a secret"[..]);
    let (mut opened, _) =
        opened_or_made(Place::File(file.clone()), key(), &vault, None).expect("made");
    // A keep's syncs counted: its directory's the last of them.
    let counted = injected::syncs_counted();
    opened.keep(&[("token", &secret)]).expect("kept");
    let syncs = counted.taken();
    drop(counted);
    let read = || std::fs::read_to_string(&anchor).expect("the anchor");
    let before = read();
    let count: u64 = before
        .strip_prefix("counted ")
        .and_then(|count| count.parse().ok())
        .unwrap_or_else(|| panic!("{before}"));
    let failing = injected::syncs_failing(syncs - 1, 1);
    let unflushed = opened
        .keep(&[("token", &Buffer::from(&b"another"[..]))])
        .expect_err("its directory not synced");
    drop(failing);
    assert!(
        matches!(&unflushed, Failure::Unflushed { path, .. } if *path == file)
            && unflushed.is_kept(),
        "{unflushed:?}"
    );
    assert_eq!(read(), before, "nothing raised for a copy not on the disk");
    // The next keep syncs that directory first: where it fails again,
    // nothing is raised and nothing kept.
    let failing = injected::syncs_failing(0, 1);
    let refused = opened
        .keep(&[("later", &secret)])
        .expect_err("its directory still not synced");
    drop(failing);
    assert!(
        matches!(&refused, Failure::File { path, .. } if *path == file) && !refused.is_kept(),
        "{refused:?}"
    );
    assert_eq!(
        read(),
        before,
        "nothing raised before the directory is synced"
    );
    assert!(!opened.holds("later"));
    // Synced: the count the copy carries raised, the next copy written and
    // raised to its own.
    opened.keep(&[("later", &secret)]).expect("kept");
    assert!(opened.holds("later"));
    assert_eq!(read(), format!("counted {}", count + 2));
}

/// That `said` names the way back from a refused device vault, the
/// recovery under the administrator's key, says what today's installation
/// does on the same TPM -- refused the same way until installing renews the
/// anchors, which 06-tpmownerauth brings (the coordinator's ruling 2 on
/// review2, decision 1) --, promises no installation as a way back, and
/// names no act that gives the device vault up (D-20261231-1910-2).
fn the_way_back(said: &str) {
    assert!(
        said.contains("recovery under the administrator's key")
            && said.contains("A new installation on this TPM is refused the same way")
            && said.contains("06-tpmownerauth")
            && !said.contains("installed anew")
            && !said.contains("two ways back")
            && !said.contains("gives the device vault up"),
        "{said}"
    );
}

/// Verifies: REQ-VAULT-363. Technique: scenario -- a new installation on
/// the same TPM: the earlier installation's device vault made and kept to,
/// its anchor counted on; then a new vault, no device vault file, and the
/// anchor as the earlier installation left it. Oracle: specification (the
/// coordinator's ruling 2 on review2 of 03-ledgergeneration, decision 1,
/// 2027-01-01): the new installation's making is refused as behind, by the
/// name `keyring-device-vault-behind`, nothing made and the anchor left as
/// it was, until installing renews the anchors under the TPM's owner
/// authorization (REQ-VAULT-374; 06-tpmownerauth turns this test).
#[test]
fn a_new_installation_over_an_anchor_counted_before_is_refused_as_behind() {
    let temporary = atomos_testkit::shallow::directory("keyring-anew").expect("a directory");
    let file = temporary.path().join(device_vault::FILE);
    let anchor = anchor_at(&file);
    let earlier =
        Vault::create(&SecretBox::new("the earlier".into()), Cost::FLOOR).expect("a vault");
    let (mut opened, _) = opened_or_made(
        Place::File(file.clone()),
        earlier.device_vault_key().expect("a key"),
        &earlier,
        None,
    )
    .expect("made");
    opened
        .keep(&[("token", &Buffer::from(&b"the host key"[..]))])
        .expect("kept");
    drop(opened);
    let counted = std::fs::read_to_string(&anchor).expect("the anchor");
    assert!(counted.starts_with("counted "), "{counted}");
    // The new installation: a vault of its own, its pool without the
    // device vault, the TPM's anchor as the earlier one left it.
    std::fs::remove_file(&file).expect("a new pool");
    let anew = Vault::create(&SecretBox::new("the new".into()), Cost::FLOOR).expect("a vault");
    let refused = opened_or_made(
        Place::File(file.clone()),
        anew.device_vault_key().expect("a key"),
        &anew,
        None,
    )
    .map(drop);
    let Err(Failure::Refused(refusal)) = &refused else {
        panic!("{refused:?}");
    };
    assert!(matches!(refusal, Refusal::Behind { .. }), "{refusal:?}");
    assert_eq!(refusal.message().id, KEYRING_DEVICE_VAULT_BEHIND.id);
    the_way_back(&refusal.to_string());
    assert!(!file.exists(), "nothing made");
    assert_eq!(
        std::fs::read_to_string(&anchor).expect("the anchor"),
        counted
    );
}
