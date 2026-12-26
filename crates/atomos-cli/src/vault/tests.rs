// SPDX-License-Identifier: Apache-2.0

//! The vault commands' own tests: what an integration test cannot reach --
//! the guard and its lock, a machine's vault in its compartment and its
//! witness, and the checks a written vault is held to.

#![cfg(test)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_cryptography::password::Cost;
use atomos_secret::{Buffer, SecretBox};
use atomos_testkit::timeout::Timeout;
use atomos_testkit::watched::Openings;
use atomos_vault::administrator::PrivateKey;
use atomos_vault::compartment::{Body, Compartment, Signing};
use atomos_vault::{DeviceVault, Vault, project};

use super::{
    Asking, BuiltWith, Guard, Holder, Kept, MACHINE_PASSPHRASE, MACHINE_VAULT, MACHINE_VAULT_KEPT,
    Reason, anchor_now, beside, carried, command_line_of, create, delete, held_to, key_file_from,
    locked, made_by, made_for, names, of_the_machine, opened, secret_of, shadow, strong, to_change,
    verify, witness, witnessed_as_kept,
};
use crate::command_line::arguments::Unlocking;

/// What `strong` says of `passphrase`: `None` where it is taken.
fn judged(passphrase: &str) -> Option<String> {
    strong(&SecretBox::from(passphrase.to_owned().into_boxed_str()))
        .err()
        .map(|error| atomos_error::said(&*error))
}

#[test]
fn an_administrator_s_passphrase_is_held_to_the_policy_s_standard() {
    assert_eq!(judged("tulips under a violet harbour"), None);
    let said = judged("abc123abc123").expect("refused");
    assert!(
        said.starts_with("that passphrase is too weak for an administrator's key")
            && said.contains("needs at least 15")
            && said.ends_with("; no key was made"),
        "{said}"
    );
    // On the list, and a word of atomos's.
    assert!(
        judged("qwertyuiopasdfghjkl").is_some_and(|said| said.contains("breaches")),
        "a listed password is taken"
    );
    assert!(
        judged("atomos-atomos-2026").is_some_and(|said| said.contains("\"atomos\"")),
        "atomos's own name is taken"
    );
    // Empty, and typed in another form than its normal one.
    assert!(judged("").is_some_and(|said| said.starts_with("an empty passphrase")));
    assert!(
        judged("tulips under a violet \u{FB01}eld").is_some_and(|said| said.contains("OpenSSH")),
        "a passphrase OpenSSH would read otherwise is taken"
    );
}

fn secret(text: &str) -> Buffer {
    Buffer::from(text.as_bytes())
}

/// Requirement: `vault set` keeps what a file or standard input gives,
/// every byte to its end, and says a read's failure (CLI-026). The
/// bytes are read into secret memory alone: atomos-secret's
/// `a_whole_is_read_into_secret_memory_alone_and_kept_where_it_lies`.
/// Technique: a secret past the first room, with a line's end and a
/// zero byte, read as `vault set --file` reads it; a read that fails, of
/// a directory; and one that fails after some bytes, at the reading
/// function itself, so that a half-read secret is never stored. Oracle:
/// the bytes given; the read's error kind.
#[test]
fn a_secret_given_is_read_whole_and_a_failure_is_said() {
    /// A reader that gives some bytes, then fails.
    struct FailingMidway(bool);
    impl std::io::Read for FailingMidway {
        fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
            if std::mem::replace(&mut self.0, true) {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            let half = b"half a secret";
            into[..half.len()].copy_from_slice(half);
            Ok(half.len())
        }
    }
    let at = tempfile::tempdir().expect("a directory");
    let file = at.path().join("secret");
    let given: Vec<u8> = (0..=u8::MAX).cycle().take(3000).collect();
    std::fs::write(&file, &given).expect("written");
    let chosen = |path: &std::path::Path| {
        atomos_tui::Secret::new("the secret", "--file", Some(path)).bytes(super::ENTRY_LONGEST)
    };
    let read = chosen(&file).expect("read");
    assert_eq!(read.expose_secret(), given.as_slice());
    let failed = chosen(at.path()).expect_err("failed");
    assert!(
        matches!(&failed, atomos_tui::Error::Unreadable { source, .. }
            if source.kind() == std::io::ErrorKind::IsADirectory),
        "{failed:?}"
    );
    let halfway = atomos_secret::whole(&mut FailingMidway(false), super::ENTRY_LONGEST)
        .expect_err("failed midway");
    assert_eq!(halfway.kind(), std::io::ErrorKind::BrokenPipe);
}

fn wanted(names: &[&str]) -> BTreeMap<String, Vec<Reason>> {
    names
        .iter()
        .map(|name| {
            (
                (*name).to_owned(),
                vec![Reason {
                    place: atomos_config::expectations::Origin::at(
                        &format!("{name}'s field"),
                        atomos_config::error::Location { line: 1, column: 1 },
                    ),
                    floor: None,
                }],
            )
        })
        .collect()
}

/// A directory of its own, and in it a project's vault holding three
/// machines' worth of secrets, encrypted to an administrator's key: the
/// project's file, the asker holding the key open, and the key.
/// A project's file of one machine, at `project`: what its vault is held
/// to.
fn a_project_s_file(project: &Path) {
    std::fs::write(
        project,
        "name: office\nsites:\n  - name: office\n    timezone: Europe/Berlin\nmachines:\n  - \
         name: gw\n    instances: one\n",
    )
    .expect("a project");
}

fn a_project_s_vault() -> (tempfile::TempDir, PathBuf, Asking, PrivateKey) {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-machine-vault-")
        .tempdir()
        .expect("a directory of the test's own");
    let project = temporary.path().join("atomos.project.yaml");
    a_project_s_file(&project);
    let key = PrivateKey::generate().expect("a key");
    let mut made = project::Vault::create(&[key.public().expect("public")]).expect("a vault");
    made.anchored(&anchor_now(&project).expect("an anchor"))
        .expect("anchored");
    for (name, value) in [
        ("pppoe-isp", "line"),
        ("tsig", "zone"),
        ("dyndns", "secret"),
    ] {
        made.put(name, &secret(value)).expect("put");
    }
    Guard::taken(&project)
        .expect("taken")
        .write(&made)
        .expect("written");
    let asking = Asking::holding(key.clone());
    (temporary, project, asking, key)
}

/// The project's vault beside `project`, opened with `key`.
fn the_project_s(project: &Path, key: &PrivateKey) -> project::Vault {
    let written = std::fs::read_to_string(beside(project)).expect("the vault");
    project::Vault::open(&written, key).expect("it opens")
}

#[test]
fn a_vault_whose_anchor_does_not_read_is_said_with_its_path() {
    // Only a holder of the key writes one: a word with a space in it is
    // a line no anchor reads back.
    let (_at, project, _, key) = a_project_s_vault();
    let mut vault = the_project_s(&project, &key);
    vault
        .anchored(&project::Anchor {
            founder: Some("two words".to_owned()),
            ..project::Anchor::default()
        })
        .expect("anchored");
    let said = format!(
        "{:#}",
        held_to(&project, &mut vault, &project::Anchor::default()).expect_err("unread")
    );
    assert!(
        said.contains("reading what") && said.contains("atomos.project.vault keeps"),
        "{said}"
    );
}

#[test]
fn a_vault_held_to_a_list_one_removed_themselves_from_keeps_that_list() {
    // An administrator without `full` who removed themselves holds no
    // key to the vault: the list without them is no difference, and the
    // vault keeps it from then -- so that their admission put back is.
    let (_at, project, _, key) = a_project_s_vault();
    let mut vault = the_project_s(&project, &key);
    let with = project::Anchor {
        appointed: [("SHA256:dora".to_owned(), "right: lock".to_owned())]
            .into_iter()
            .collect(),
        ..project::Anchor::default()
    };
    vault.anchored(&with).expect("anchored");
    let without = project::Anchor::default();
    held_to(&project, &mut vault, &without).expect("narrower only");
    assert_eq!(vault.anchor().expect("reads"), Some(without.clone()));
    let said = format!(
        "{:#}",
        held_to(&project, &mut vault, &with).expect_err("put back")
    );
    assert!(
        said.contains("SHA256:dora, appointed as \"right: lock\" by the project's file"),
        "{said}"
    );
}

#[test]
fn a_vault_s_lock_held_by_another_is_said_by_its_file_when_the_wait_is_over() {
    let (at, project, ..) = a_project_s_vault();
    let project = beside(&project);
    let held = locked(&project, std::time::Duration::ZERO).expect("taken");
    let said = format!(
        "{:#}",
        locked(&project, std::time::Duration::ZERO).expect_err("held")
    );
    assert!(
        said.contains(&format!(
            "{} is held by another command",
            at.path().join("atomos.project.keys/vault.lock").display()
        )),
        "{said}"
    );
    // And what holds it, by its record: a command, this process.
    assert!(
        said.starts_with("another atomos command holds the vault's lock since ")
            && said.contains(&format!(", process {}): ", std::process::id())),
        "{said}"
    );
    drop(held);
    locked(&project, std::time::Duration::ZERO).expect("let go, and taken again");
}

/// The seconds since the epoch, now.
fn now_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs()
}

/// The moment `seconds` after the epoch as a refused command says it: its
/// day, and its hours, minutes and seconds at UTC.
fn moment(seconds: u64) -> String {
    let day = atomos_vault::administrator::Day::of(
        std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(seconds),
    );
    let (hours, minutes, rest) = (seconds / 3_600 % 24, seconds / 60 % 60, seconds % 60);
    format!("{day} {hours:02}:{minutes:02}:{rest:02} UTC")
}

/// Verifies: REQ-VAULT-287. Technique: state-transition. Oracle:
/// specification. A command refused the vault's lock while the recovery
/// ceremony holds it -- its words shown and typed back under the lock --
/// names the ceremony, the moment it began and its process, beside the
/// lock's own refusal; let go, the lock's file holds nothing of it, and the
/// lock is taken again.
#[test]
fn a_vault_s_lock_held_by_the_recovery_ceremony_is_said_with_its_start_when_the_wait_is_over() {
    let (at, project, ..) = a_project_s_vault();
    let lock = at.path().join("atomos.project.keys/vault.lock");
    let guard = Guard::taken(&project).expect("taken");
    let before = now_seconds();
    guard.held_for(Holder::RecoveryCeremony);
    let after = now_seconds();
    let said = format!(
        "{:#}",
        locked(&beside(&project), std::time::Duration::ZERO).expect_err("held")
    );
    assert!(
        said.starts_with("the recovery ceremony is open since "),
        "{said}"
    );
    assert!(
        (before..=after).any(|second| said.contains(&format!("since {} (", moment(second)))),
        "began between {} and {}: {said}",
        moment(before),
        moment(after)
    );
    assert!(
        said.contains(&format!(", process {}): ", std::process::id())),
        "{said}"
    );
    assert!(
        said.contains(&format!("{} is held by another command", lock.display())),
        "{said}"
    );
    drop(guard);
    assert_eq!(
        std::fs::read_to_string(&lock).expect("the lock's file"),
        "",
        "the record left behind"
    );
    let held = locked(&beside(&project), std::time::Duration::ZERO).expect("taken again");
    drop(held);
    assert_eq!(std::fs::read_to_string(&lock).expect("the lock's file"), "");
}

/// Verifies: REQ-VAULT-287. Technique: partition. Oracle: specification.
/// The lock's record is advice beside the lock: held by a holder that
/// wrote none, one cut short, one of another kind, or one left by a process
/// that is gone, the lock is refused all the same and said by its file
/// alone; the control, the same record by a process that is there, is said
/// with its holder.
#[test]
fn a_vault_s_lock_whose_record_is_missing_cut_short_or_stale_is_said_without_a_holder() {
    let (at, project, ..) = a_project_s_vault();
    let lock = at.path().join("atomos.project.keys/vault.lock");
    let by = |process: u32| {
        format!(
            "atomos vault lock\nholder: recovery-ceremony\nsince: 1798221642\ncommand: atomos \
             key create\nprocess: {process}\n"
        )
    };
    let refused_with = |record: &str| {
        std::fs::write(&lock, record).expect("the record written");
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&lock)
            .expect("the lock's file");
        let held = atomos_syscall_process::locked::Locked::exclusive(file).expect("held");
        let said = format!(
            "{:#}",
            locked(&beside(&project), std::time::Duration::ZERO).expect_err("held")
        );
        drop(held);
        said
    };
    // No process is numbered past the kernel's highest, 2^22.
    for record in [
        String::new(),
        "the lock of another program\n".to_owned(),
        "atomos vault lock\nholder: recovery-ceremony\n".to_owned(),
        by(std::process::id()).replace("recovery-ceremony", "a ceremony"),
        by(u32::MAX),
        by(0),
    ] {
        let said = refused_with(&record);
        assert!(
            said.starts_with(&format!("{} is held by another command", lock.display())),
            "{record:?}: {said}"
        );
    }
    let said = refused_with(&by(std::process::id()));
    assert!(
        said.starts_with(&format!(
            "the recovery ceremony is open since {} (atomos key create, process {}): ",
            moment(1_798_221_642),
            std::process::id()
        )),
        "{said}"
    );
}

/// Verifies: REQ-VAULT-287. Technique: partition. Oracle: specification
/// (the program's name and up to two subcommands, no argument after them).
/// A lock's record names the command that holds it by its program's name
/// and its subcommands alone; a program with no name a person reads --
/// none given, or an empty one -- is named `atomos`.
#[test]
fn a_lock_s_record_names_its_command_by_the_program_and_two_subcommands() {
    let line = |words: &[&str]| command_line_of(words.iter().map(std::ffi::OsString::from));
    assert_eq!(
        line(&["/usr/bin/atomos", "key", "create", "--file", "key.pem"]),
        "atomos key create"
    );
    assert_eq!(
        line(&["atomos", "vault", "put", "tsig", "zone"]),
        "atomos vault put"
    );
    assert_eq!(line(&[]), "atomos");
    assert_eq!(line(&["", "build"]), "atomos build");
}

/// Verifies: REQ-VAULT-287. Technique: fault-injection. Oracle:
/// specification (a lock the kernel refused is said by the system's word
/// alone, never by a record).
/// A lock's file that cannot be opened -- a directory where the file is --
/// refuses the command, said by why the kernel would not open it, with no
/// holder read from a record it cannot hold.
#[test]
fn a_vault_s_lock_that_cannot_be_opened_is_refused_by_the_system_s_word() {
    let (at, project, ..) = a_project_s_vault();
    let lock = at.path().join("atomos.project.keys/vault.lock");
    if lock.exists() {
        std::fs::remove_file(&lock).expect("the lock's file taken away");
    }
    std::fs::create_dir(&lock).expect("a directory where the lock's file is");
    let said = format!(
        "{:#}",
        locked(&beside(&project), std::time::Duration::ZERO).expect_err("not opened")
    );
    assert!(
        said.starts_with(&format!("opening {}: ", lock.display()))
            && said.ends_with("(os error 21)"),
        "{said}"
    );
}

/// The second command asks for the lock while the first holds it, and
/// takes it once the first lets it go -- let go when the kernel says the
/// second opened the lock's file to ask for it.
#[test]
fn a_vault_s_lock_asked_for_while_another_holds_it_is_taken_once_it_is_let_go() {
    let (at, project, ..) = a_project_s_vault();
    let project = beside(&project);
    let held = locked(&project, std::time::Duration::ZERO).expect("taken");
    let mut asked = Openings::of(&at.path().join("atomos.project.keys/vault.lock"));
    let other = std::thread::spawn(move || {
        let reached = asked.reached(1, Timeout::Answer.duration());
        drop(held);
        reached
    });
    locked(&project, super::LOCK_WAIT).expect("waited for, and taken once let go");
    assert!(other.join().expect("the other let it go"), "asked for");
}

/// A project's file in a directory of its own, and no vault beside it.
fn a_project_without_a_vault() -> (tempfile::TempDir, PathBuf) {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-vault-guard-")
        .tempdir()
        .expect("a directory of the test's own");
    let project = temporary.path().join("atomos.project.yaml");
    a_project_s_file(&project);
    (temporary, project)
}

/// Verifies: REQ-VAULT-287. Technique: state-transition. Oracle: specification.
/// A guard takes back the vault it made, and with it what taking its
/// lock made -- the lock's file, the keys directory -- leaving what was
/// there before; a keys directory there before is kept with what it
/// holds; a vault changed behind the guard is refused, and kept.
#[test]
fn a_vault_taken_back_by_its_guard_leaves_what_was_there_before() {
    let (at, project) = a_project_without_a_vault();
    let key = PrivateKey::generate().expect("a key");
    let mut made = project::Vault::create(&[key.public().expect("public")]).expect("a vault");
    made.anchored(&anchor_now(&project).expect("an anchor"))
        .expect("anchored");
    let keys = crate::material::beside(&beside(&project));
    let mut guard = Guard::taken(&project).expect("taken");
    guard.write_anew(&made).expect("written");
    guard.taken_back().expect("taken back");
    let left: Vec<_> = std::fs::read_dir(at.path())
        .expect("readable")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    assert_eq!(left, ["atomos.project.yaml"]);

    // A keys directory with its lock's file there before is kept.
    drop(Guard::taken(&project).expect("taken"));
    let mut guard = Guard::taken(&project).expect("taken");
    guard.write_anew(&made).expect("written");
    guard.taken_back().expect("taken back");
    assert!(!beside(&project).exists(), "the vault taken back");
    assert!(keys.join("vault.lock").is_file(), "the lock's file kept");

    // A vault changed behind the guard's back is refused and kept.
    let mut guard = Guard::taken(&project).expect("taken");
    guard.write_anew(&made).expect("written");
    std::fs::write(beside(&project), "another's\n").expect("changed meanwhile");
    let said = format!("{:#}", guard.taken_back().expect_err("refused"));
    assert!(
        said.contains(&format!(
            "taking back the vault at {}",
            beside(&project).display()
        )),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(beside(&project)).expect("kept"),
        "another's\n"
    );
}

/// Verifies: REQ-VAULT-287. Technique: state-transition. Oracle: specification.
/// A guard writes the vault as its lock found it, and its next write the
/// vault as it wrote it; a vault changed by anything that takes no lock
/// -- a checkout, an edit by hand -- between is refused, and kept as it
/// was changed.
#[test]
fn a_vault_changed_behind_its_guard_s_back_is_refused_and_kept() {
    let (_at, project, _, key) = a_project_s_vault();
    let mut guard = Guard::taken(&project).expect("taken");
    let mut vault = guard.opened_with(&key).expect("opened");
    vault.put("first", &secret("one")).expect("put");
    guard.write(&vault).expect("written");
    vault.put("second", &secret("two")).expect("put");
    guard.write(&vault).expect("written again");
    let mut names: Vec<String> = the_project_s(&project, &key)
        .names()
        .map(str::to_owned)
        .collect();
    names.sort();
    assert_eq!(names, ["dyndns", "first", "pppoe-isp", "second", "tsig"]);

    let checked_out = std::fs::read_to_string(beside(&project)).expect("the vault");
    let changed = format!("{checked_out}\n");
    std::fs::write(beside(&project), &changed).expect("changed by hand");
    vault.put("third", &secret("three")).expect("put");
    let said = format!("{:#}", guard.write(&vault).expect_err("refused"));
    assert!(
        said.contains(&format!(
            "writing the vault at {}",
            beside(&project).display()
        )),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(beside(&project)).expect("the vault"),
        changed
    );
}

/// Verifies: REQ-VAULT-287. Technique: state-transition. Oracle: specification.
/// A vault made anew is written where its guard found none; one there
/// when the lock was taken is refused as a vault, and one made there
/// meanwhile by anything that takes no lock is refused as it is written
/// -- each kept as it was.
#[test]
fn a_vault_made_anew_is_written_only_where_none_is() {
    let (_at, there, _, holder) = a_project_s_vault();
    let before = std::fs::read_to_string(beside(&there)).expect("the vault");
    let said = format!(
        "{:#}",
        Guard::taken(&there)
            .expect("taken")
            .write_anew(&the_project_s(&there, &holder))
            .expect_err("refused")
    );
    assert!(
        said.contains(&format!(
            "{} is already a vault. Making a new one here would take every secret",
            beside(&there).display()
        )),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(beside(&there)).expect("kept"),
        before
    );

    let (_at, project) = a_project_without_a_vault();
    let key = PrivateKey::generate().expect("a key");
    let mut made = project::Vault::create(&[key.public().expect("public")]).expect("a vault");
    made.anchored(&anchor_now(&project).expect("an anchor"))
        .expect("anchored");
    let mut guard = Guard::taken(&project).expect("taken");
    assert_eq!(guard.project(), project);
    std::fs::write(beside(&project), "another's\n").expect("made meanwhile");
    let said = format!("{:#}", guard.write_anew(&made).expect_err("refused"));
    assert!(said.contains("writing the vault at"), "{said}");
    assert_eq!(
        std::fs::read_to_string(beside(&project)).expect("kept"),
        "another's\n"
    );
    drop(guard);

    std::fs::remove_file(beside(&project)).expect("taken away");
    Guard::taken(&project)
        .expect("taken")
        .write_anew(&made)
        .expect("written");
    assert!(the_project_s(&project, &key).names().next().is_none());
}

/// Verifies: REQ-VAULT-287. Technique: partition. Oracle: specification.
/// A guard over no vault opens none, said by its path; one over a vault
/// that cannot be read is not taken, said by its path.
#[test]
fn a_guard_over_no_vault_or_one_unread_says_its_path() {
    let (_at, project) = a_project_without_a_vault();
    let key = PrivateKey::generate().expect("a key");
    let said = format!(
        "{:#}",
        Guard::taken(&project)
            .expect("taken")
            .opened_with(&key)
            .map(|_| ())
            .expect_err("none")
    );
    assert!(
        said.contains(&format!(
            "cannot read the vault at {}: there is none",
            beside(&project).display()
        )),
        "{said}"
    );
    std::fs::create_dir(beside(&project)).expect("a directory in its place");
    let said = format!(
        "{:#}",
        Guard::taken(&project).map(|_| ()).expect_err("unread")
    );
    assert!(
        said.contains(&format!(
            "cannot read the vault at {}",
            beside(&project).display()
        )),
        "{said}"
    );
}

/// The machine `machine`'s compartment of the project's vault beside
/// `project`.
fn compartment_of(project: &Path, key: &PrivateKey, machine: &str) -> Body {
    the_project_s(project, key)
        .compartment(&Compartment::machine(machine).expect("a machine's"))
        .expect("it opens")
}

#[test]
fn a_machine_s_vault_holds_what_it_refers_to_under_a_passphrase_of_its_own() {
    // State transition over the machine's compartment: none, made,
    // unchanged. The oracle: Q-489 (the project's vault the
    // only source) and Q-128 (the device vault's key from the machine
    // vault's unlock key, which a rebuild keeps; D-20261224-0120).
    let (_at, project, theirs, key) = a_project_s_vault();

    // Made: what it refers to and nothing else, under a passphrase of its
    // own, both kept in the machine's compartment of the project's vault.
    let first =
        of_the_machine(&project, &theirs, "gw", &wanted(&["pppoe-isp", "dyndns"])).expect("made");
    assert_eq!(first.kept, Kept::Made);
    assert_eq!(first.compartment.name(), "machines/gw");
    assert_eq!(
        first
            .holds
            .iter()
            .map(|(entry, _)| entry.as_str())
            .collect::<Vec<_>>(),
        ["dyndns", "pppoe-isp"]
    );
    let kept = compartment_of(&project, &key, "gw");
    assert_eq!(
        kept.names().collect::<Vec<_>>(),
        [MACHINE_PASSPHRASE, MACHINE_VAULT]
    );
    assert_eq!(
        kept.get(MACHINE_PASSPHRASE)
            .expect("its passphrase")
            .expose_secret(),
        first.passphrase.expose_secret().as_bytes()
    );
    assert_eq!(
        kept.get(MACHINE_VAULT).expect("its vault").expose_secret(),
        first.written.as_bytes()
    );
    let own = Vault::open(&first.written, &first.passphrase).expect("opens by its own");
    assert_eq!(own.get("pppoe-isp").expect("held").expose_secret(), b"line");
    assert!(!own.holds("tsig"), "another machine's secret is not in it");
    assert!(
        !first.written.starts_with(project::MAGIC),
        "a machine's vault is sealed under its passphrase, not encrypted to a key"
    );
    let said = first.said();
    assert!(
        said.contains("dyndns (for dyndns's field:1:1), pppoe-isp (for")
            && said.contains("compartment machines/gw, made by this build"),
        "{said}"
    );

    // Nothing changed: the same bytes, so that the image is the same, and
    // the project's vault not written.
    let before = std::fs::read(beside(&project)).expect("the vault");
    let again =
        of_the_machine(&project, &theirs, "gw", &wanted(&["pppoe-isp", "dyndns"])).expect("again");
    assert_eq!(again.kept, Kept::Unchanged);
    assert_eq!(again.written, first.written);
    assert!(
        !again.said().contains("made by this build"),
        "{}",
        again.said()
    );
    assert_eq!(std::fs::read(beside(&project)).expect("the vault"), before);
}

#[test]
fn a_machine_s_vault_follows_the_project_s_and_keeps_its_master_key() {
    // State transition over the machine's compartment: made, then changed.
    // The oracle: Q-489 (the project's vault the only source) and Q-128
    // (the device vault's key from the machine vault's unlock key, which a
    // rebuild keeps; D-20261224-0120).
    let (_at, project, theirs, key) = a_project_s_vault();
    let first =
        of_the_machine(&project, &theirs, "gw", &wanted(&["pppoe-isp", "dyndns"])).expect("made");
    let own = Vault::open(&first.written, &first.passphrase).expect("opens by its own");

    // An entry it no longer refers to goes; one changed in the project's
    // is changed in it; and its unlock key -- from which its device vault's
    // key and its pools' are derived (D-20261224-0120) -- stays.
    let mut project_s = the_project_s(&project, &key);
    project_s.put("dyndns", &secret("renewed")).expect("put");
    Guard::taken(&project)
        .expect("taken")
        .write(&project_s)
        .expect("written");
    let changed = of_the_machine(&project, &theirs, "gw", &wanted(&["dyndns"])).expect("changed");
    assert_eq!(changed.kept, Kept::SealedAgain);
    assert!(changed.said().contains("sealed again by this build"));
    assert_ne!(changed.written, first.written);
    assert_eq!(
        changed.passphrase.expose_secret(),
        first.passphrase.expose_secret()
    );
    let own_now = Vault::open(&changed.written, &changed.passphrase).expect("opens");
    assert!(!own_now.holds("pppoe-isp"));
    assert_eq!(
        own_now.get("dyndns").expect("held").expose_secret(),
        b"renewed"
    );
    assert_eq!(
        compartment_of(&project, &key, "gw")
            .get(MACHINE_VAULT)
            .expect("kept")
            .expose_secret(),
        changed.written.as_bytes()
    );
    // A rebuilt machine opens what it kept on its pool.
    let device_vault = DeviceVault::create(own.device_vault_key().expect("a key"))
        .expect("made")
        .with_entries([("ssh_host", &secret("host key"))])
        .expect("put");
    let kept_on_the_pool = device_vault.written().expect("written");
    let reopened = DeviceVault::open(
        &kept_on_the_pool,
        own_now.device_vault_key().expect("a key"),
    )
    .expect("the device vault opens after the change");
    assert!(reopened.holds("ssh_host"));
}

#[test]
fn a_machine_s_backups_open_from_the_project_s_vault_alone() {
    // The restore claim of keys-review F-04 (roadmap M4.58): the machine
    // dead and every file beside the project lost but its vault -- the
    // keys directory gone -- the pool keys its backups are sealed with
    // are had again, from the project's vault and an administrator's
    // key alone, read as `atomos vault show <project>
    // machines/<machine>/...` reads them, and they are the keys the
    // machine's own vault derived.
    let (at, project, theirs, key) = a_project_s_vault();
    let built = of_the_machine(&project, &theirs, "gw", &wanted(&["pppoe-isp"])).expect("made");
    let on_the_machine = Vault::open(&built.written, &built.passphrase).expect("opens");
    let pool_key = on_the_machine.pool_key("tank").expect("its pool's key");
    let keys = at.path().join("atomos.project.keys");
    assert!(keys.join("gw").join(MACHINE_VAULT_KEPT).is_file());
    std::fs::remove_dir_all(&keys).expect("the keys directory gone");
    let project_s = the_project_s(&project, &key);
    let shown = |name: &str| {
        secret_of(
            &project_s,
            &format!("machines/gw/{name}"),
            Some((Compartment::machine("gw").expect("a machine's"), name)),
        )
        .expect("shown")
    };
    let passphrase = std::str::from_utf8(shown(MACHINE_PASSPHRASE).expose_secret())
        .map(SecretBox::<str>::from)
        .expect("text");
    let written = String::from_utf8(shown(MACHINE_VAULT).expose_secret().to_vec()).expect("text");
    let restored = Vault::open(&written, &passphrase).expect("restored");
    assert_eq!(
        restored
            .pool_key("tank")
            .expect("its pool's key")
            .expose_secret(),
        pool_key.expose_secret()
    );
    // And another machine's compartment gives other keys.
    let other = of_the_machine(&project, &theirs, "fw", &wanted(&[])).expect("made");
    let other = Vault::open(&other.written, &other.passphrase).expect("opens");
    assert_ne!(
        other.pool_key("tank").expect("a key").expose_secret(),
        pool_key.expose_secret()
    );
}

#[test]
fn a_compartment_lost_where_a_build_kept_it_is_refused_until_it_is_removed() {
    // State transition: kept, lost -- the project's vault put back to
    // one before it -- refused, removed, made anew. The oracle:
    // effectrepro's finding (no second vault made in place of one whose
    // pools the machine opens) and Q-489.
    let (at, project, theirs, key) = a_project_s_vault();
    let first = of_the_machine(&project, &theirs, "gw", &wanted(&[])).expect("made");
    let witnessed = at
        .path()
        .join("atomos.project.keys/gw")
        .join(MACHINE_VAULT_KEPT);
    assert_eq!(
        std::fs::read_to_string(&witnessed).expect("its witness"),
        format!("machines/gw {}\n", identity_of(&first)),
        "the compartment and the identity of the vault kept in it"
    );
    let compartment = Compartment::machine("gw").expect("a machine's");
    let mut project_s = the_project_s(&project, &key);
    project_s
        .keep(&compartment, &Body::default())
        .expect("taken out");
    Guard::taken(&project)
        .expect("taken")
        .write(&project_s)
        .expect("written");
    let refused = of_the_machine(&project, &theirs, "gw", &wanted(&[]))
        .map(|_| ())
        .expect_err("refused");
    let refused = atomos_error::said(refused.as_ref());
    assert!(
        refused.contains("keeps no compartment machines/gw")
            && refused.contains(&format!(
                "`atomos vault delete {} machines/gw`",
                project.display()
            )),
        "{refused}"
    );
    assert!(
        compartment_of(&project, &key, "gw").is_empty(),
        "nothing made in its place"
    );
    // Removed -- its witness alone is left -- and made anew: another
    // salt, another unlock key, so other pool keys.
    let output = atomos_output::Output::new(false);
    delete(&project, "machines/gw", Some("gw"), &theirs, &output).expect("its witness removed");
    assert!(std::fs::symlink_metadata(&witnessed).is_err());
    let anew = of_the_machine(&project, &theirs, "gw", &wanted(&[])).expect("made anew");
    assert_eq!(anew.kept, Kept::Made);
    let (before, after) = (
        Vault::open(&first.written, &first.passphrase).expect("opens"),
        Vault::open(&anew.written, &anew.passphrase).expect("opens"),
    );
    assert_ne!(
        before.pool_key("tank").expect("a key").expose_secret(),
        after.pool_key("tank").expect("a key").expose_secret()
    );
    // Removed with both there: the compartment and its witness gone.
    delete(&project, "machines/gw", Some("gw"), &theirs, &output).expect("removed");
    assert!(compartment_of(&project, &key, "gw").is_empty());
    assert!(std::fs::symlink_metadata(&witnessed).is_err());
    // Neither there, and a name no compartment has: said.
    let said = format!(
        "{:#}",
        delete(&project, "machines/gw", Some("gw"), &theirs, &output).expect_err("none")
    );
    assert!(
        said.contains("holds no compartment called \"machines/gw\""),
        "{said}"
    );
    let said = format!(
        "{:#}",
        delete(
            &project,
            "signing/db",
            None,
            &Asking::new(true, &Unlocking::default()),
            &output
        )
        .expect_err("no name")
    );
    assert!(
        said.contains("\"signing/db\" names no compartment"),
        "{said}"
    );
}

/// The identity of the machine's vault `made` carries.
fn identity_of(made: &super::MachineVault) -> atomos_vault::Identity {
    Vault::open(&made.written, &made.passphrase)
        .and_then(|vault| vault.identity())
        .expect("an identity")
}

/// Another computer's copy of the project beside `project`: its file and
/// its vault as they are now, and no keys directory -- nothing a build
/// here kept.
fn another_computer(project: &Path) -> (tempfile::TempDir, PathBuf) {
    let elsewhere = tempfile::Builder::new()
        .prefix("atomos-another-computer-")
        .tempdir()
        .expect("a directory of the test's own");
    let there = elsewhere.path().join("atomos.project.yaml");
    atomos_testkit::mode::copied(project, &there).expect("its file");
    atomos_testkit::mode::copied(beside(project), beside(&there)).expect("its vault");
    (elsewhere, there)
}

/// What the build in `project` is refused with, before it writes anything
/// and under the lock, where the witness here names another vault than
/// the one the project's vault keeps: both said, the project's vault and
/// the witness as they were.
fn refused_as_another(project: &Path, theirs: &Asking) -> String {
    let witnessed = witness(project, "gw");
    let (vault, witness_before) = (
        std::fs::read(beside(project)).expect("the vault"),
        std::fs::read(&witnessed).expect("its witness"),
    );
    let early = witnessed_as_kept(project, "gw", theirs).expect_err("held");
    let late = of_the_machine(project, theirs, "gw", &wanted(&["tsig"]))
        .map(|_| ())
        .expect_err("refused");
    let late = atomos_error::said(late.as_ref());
    assert_eq!(
        atomos_error::said(early.as_ref()),
        format!("the build stops before it writes anything: {late}")
    );
    assert_eq!(std::fs::read(beside(project)).expect("the vault"), vault);
    assert_eq!(
        std::fs::read(&witnessed).expect("its witness"),
        witness_before
    );
    late
}

/// Verifies: REQ-VAULT-235. Technique: state transition. Oracle: the
/// review's scenario (secondvault2, finding 2) -- computers A and B each
/// make gw's first vault before either commits, and the merge keeps B's.
#[test]
fn a_merge_that_kept_another_computer_s_first_vault_is_refused_here() {
    let (_here, project, theirs, _) = a_project_s_vault();
    let (_b, there) = another_computer(&project);
    let ours = of_the_machine(&project, &theirs, "gw", &wanted(&["tsig"])).expect("A's");
    let ours_kept = std::fs::read(beside(&project)).expect("A's vault");
    let b_s = of_the_machine(&there, &theirs, "gw", &wanted(&["tsig"])).expect("B's");
    assert_ne!(identity_of(&ours), identity_of(&b_s), "two first vaults");
    // The merge keeps B's side.
    atomos_testkit::mode::copied(beside(&there), beside(&project)).expect("merged");
    let refused = refused_as_another(&project, &theirs);
    assert!(
        refused.contains(&format!(
            "keeps in machines/gw the vault whose identity is {}",
            identity_of(&b_s)
        )) && refused.contains(&format!("\"machines/gw {}\"", identity_of(&ours)))
            && refused
                .contains("Put back the project's vault that keeps the vault this computer kept")
            && refused.contains(&format!(
                "take this computer's witness away, {}",
                witness(&project, "gw").display()
            )),
        "{refused}"
    );
    // The first way out: the vault A kept, put back.
    std::fs::write(beside(&project), &ours_kept).expect("put back");
    let kept = of_the_machine(&project, &theirs, "gw", &wanted(&["tsig"])).expect("A's again");
    assert_eq!(kept.kept, Kept::Unchanged);
    assert_eq!(kept.written, ours.written, "the vault A's machine opens");
}

/// Verifies: REQ-VAULT-235. Technique: state transition. Oracle: the
/// way out the refusal names for a machine set up anew elsewhere: this
/// computer's witness taken away, the vault the project keeps now kept.
#[test]
fn a_machine_set_up_anew_elsewhere_is_taken_here_once_the_witness_goes() {
    let (_here, project, theirs, _) = a_project_s_vault();
    of_the_machine(&project, &theirs, "gw", &wanted(&["tsig"])).expect("A's");
    // On B: the compartment removed, a new vault made -- the machine is
    // installed anew from it -- and the project's vault brought here.
    let (_b, there) = another_computer(&project);
    let output = atomos_output::Output::new(false);
    delete(&there, "machines/gw", Some("gw"), &theirs, &output).expect("removed there");
    let anew = of_the_machine(&there, &theirs, "gw", &wanted(&["tsig"])).expect("B's");
    atomos_testkit::mode::copied(beside(&there), beside(&project)).expect("pulled");
    refused_as_another(&project, &theirs);
    let witnessed = witness(&project, "gw");
    std::fs::remove_file(&witnessed).expect("this computer's witness taken away");
    witnessed_as_kept(&project, "gw", &theirs).expect("nothing witnessed here");
    let kept = of_the_machine(&project, &theirs, "gw", &wanted(&["tsig"])).expect("B's here");
    assert_eq!(kept.kept, Kept::Unchanged);
    assert_eq!(
        kept.written, anew.written,
        "the vault the machine was installed from"
    );
    assert_eq!(
        std::fs::read_to_string(&witnessed).expect("a witness of it"),
        format!("machines/gw {}\n", identity_of(&anew))
    );
}

/// Technique: fault injection. Oracle: effectrepro's finding -- a
/// witness that cannot be read is said, never taken for one that
/// matches, before a build writes anything and under the lock.
#[test]
fn a_witness_that_cannot_be_read_is_said_and_nothing_is_kept() {
    let (_at, project, theirs, _) = a_project_s_vault();
    of_the_machine(&project, &theirs, "gw", &wanted(&["tsig"])).expect("made");
    let witnessed = witness(&project, "gw");
    std::fs::remove_file(&witnessed).expect("its witness");
    std::fs::create_dir(&witnessed).expect("a directory in its place");
    let vault = std::fs::read(beside(&project)).expect("the vault");
    let reading = format!("reading {}", witnessed.display());
    let early = witnessed_as_kept(&project, "gw", &theirs).expect_err("unread");
    let late = of_the_machine(&project, &theirs, "gw", &wanted(&["tsig"]))
        .map(|_| ())
        .expect_err("unread");
    for why in [early, late] {
        let why = atomos_error::said(why.as_ref());
        assert!(why.contains(&reading), "{why}");
    }
    assert_eq!(std::fs::read(beside(&project)).expect("the vault"), vault);
}

/// Technique: partition, the witness's form. Oracle: decision 0082 --
/// a witness written before it named the vault's identity is no witness
/// of this vault, refused as one of another, never read as a match.
#[test]
fn a_witness_that_names_no_identity_is_one_of_another_vault() {
    let (_at, project, theirs, _) = a_project_s_vault();
    let made = of_the_machine(&project, &theirs, "gw", &wanted(&["tsig"])).expect("made");
    let witnessed = witness(&project, "gw");
    std::fs::write(&witnessed, "machines/gw\n").expect("a witness of before");
    let refused = refused_as_another(&project, &theirs);
    assert!(
        refused.contains(&format!(
            "the vault whose identity is {}",
            identity_of(&made)
        )) && refused.contains("says a build here kept another: \"machines/gw\""),
        "{refused}"
    );
}

/// Verifies: REQ-VAULT-235. Technique: state transition. Oracle: the
/// refusal under the lock (`of_the_machine`), the same words said before
/// a build writes anything; effectrepro's finding.
#[test]
fn a_compartment_lost_is_held_by_the_vault_s_names_before_anything_is_written() {
    // Read by the vault's names alone, which need no key.
    let (_at, project, theirs, key) = a_project_s_vault();
    // Nothing kept yet, no witness: nothing to hold.
    witnessed_as_kept(&project, "gw", &theirs).expect("no witness");
    of_the_machine(&project, &theirs, "gw", &wanted(&[])).expect("made");
    witnessed_as_kept(&project, "gw", &theirs).expect("kept, and witnessed");
    let mut project_s = the_project_s(&project, &key);
    project_s
        .keep(
            &Compartment::machine("gw").expect("a machine's"),
            &Body::default(),
        )
        .expect("taken out");
    Guard::taken(&project)
        .expect("taken")
        .write(&project_s)
        .expect("written");
    let before = std::fs::read(beside(&project)).expect("the vault");
    let early = witnessed_as_kept(&project, "gw", &theirs).expect_err("held");
    let late = of_the_machine(&project, &theirs, "gw", &wanted(&[]))
        .map(|_| ())
        .expect_err("refused");
    assert_eq!(
        atomos_error::said(early.as_ref()),
        format!(
            "the build stops before it writes anything: {}",
            atomos_error::said(late.as_ref())
        )
    );
    assert_eq!(std::fs::read(beside(&project)).expect("the vault"), before);
    // Another machine of the project, which no build here kept: nothing
    // to hold.
    witnessed_as_kept(&project, "fw", &theirs).expect("not witnessed");
    // A name no compartment can have, and a vault that does not read.
    let said = format!(
        "{:#}",
        witnessed_as_kept(&project, "GW", &theirs).expect_err("no name")
    );
    assert!(said.contains("GW"), "{said}");
    std::fs::write(beside(&project), "not a vault\n").expect("damaged");
    let said = format!(
        "{:#}",
        witnessed_as_kept(&project, "gw", &theirs).expect_err("unread")
    );
    assert!(
        said.contains(&format!("reading {}", beside(&project).display())),
        "{said}"
    );
    std::fs::remove_file(beside(&project)).expect("gone");
    let said = format!(
        "{:#}",
        witnessed_as_kept(&project, "gw", &theirs).expect_err("absent")
    );
    assert!(
        said.contains(&format!(
            "cannot read the vault at {}",
            beside(&project).display()
        )),
        "{said}"
    );
}

#[test]
fn a_machine_s_vault_is_removed_only_by_its_machine_s_name() {
    // Technique: decision table over `--yes` and the name it is given.
    // Oracle: `atomos installer write`'s confirmation by the disk's name
    // -- a vault made anew is a machine installed anew. Nothing changes
    // but for the machine's own name.
    let (at, project, theirs, key) = a_project_s_vault();
    of_the_machine(&project, &theirs, "gw", &wanted(&[])).expect("made");
    let witnessed = at
        .path()
        .join("atomos.project.keys/gw")
        .join(MACHINE_VAULT_KEPT);
    let output = atomos_output::Output::new(false);
    let before = std::fs::read(beside(&project)).expect("the vault");
    for (named, said) in [
        (
            None,
            "deleting machines/gw, the machine gw's own vault, is confirmed by the machine's \
             name, under --yes as well: --yes=gw -- nothing was changed",
        ),
        (
            Some("fw"),
            "--yes=fw names another machine than gw, whose own vault machines/gw keeps: \
             nothing was changed",
        ),
    ] {
        let refused =
            delete(&project, "machines/gw", named, &theirs, &output).expect_err("not confirmed");
        assert_eq!(atomos_error::said(refused.as_ref()), said);
        assert_eq!(std::fs::read(beside(&project)).expect("the vault"), before);
        assert!(witnessed.is_file());
    }
    // A name for an entry, which no name confirms.
    let refused = delete(&project, "tsig", Some("gw"), &theirs, &output).expect_err("an entry");
    assert_eq!(
        atomos_error::said(refused.as_ref()),
        "--yes=gw confirms the deletion of a machine's vault by the machine's name, and tsig \
         is an entry of the vault, which no name confirms: --yes alone says nobody is there"
    );
    assert!(the_project_s(&project, &key).holds("tsig"));
    // The CA root's compartment, which no name confirms and no build
    // makes anew where it is missing: made anew by a rotation only.
    for named in [None, Some("gw")] {
        let refused =
            delete(&project, "signing/ca_root", named, &theirs, &output).expect_err("refused");
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            "signing/ca_root keeps the project's CA root, which signs every machine's issuing \
             intermediate; no build makes it where it is missing: it is made anew by `atomos \
             key rotate ca-root`, never taken out -- nothing was changed"
        );
        assert_eq!(std::fs::read(beside(&project)).expect("the vault"), before);
    }
    // Its own name: removed.
    delete(&project, "machines/gw", Some("gw"), &theirs, &output).expect("confirmed");
    assert!(compartment_of(&project, &key, "gw").is_empty());
    assert!(!witnessed.exists());
}

#[test]
fn a_witness_that_cannot_be_taken_away_is_said_and_the_build_still_refuses() {
    // The compartment is written out first: a witness left behind --
    // here one that is a directory, which no file removal takes --
    // keeps the build refusing until the removal is done again.
    let (at, project, theirs, key) = a_project_s_vault();
    of_the_machine(&project, &theirs, "gw", &wanted(&[])).expect("made");
    let witnessed = at
        .path()
        .join("atomos.project.keys/gw")
        .join(MACHINE_VAULT_KEPT);
    std::fs::remove_file(&witnessed).expect("its witness");
    std::fs::create_dir(&witnessed).expect("a directory in its place");
    let output = atomos_output::Output::new(false);
    let said = format!(
        "{:#}",
        delete(&project, "machines/gw", Some("gw"), &theirs, &output).expect_err("not taken away")
    );
    assert!(
        said.contains(&format!("taking {} away", witnessed.display())),
        "{said}"
    );
    assert!(compartment_of(&project, &key, "gw").is_empty());
    let refused = of_the_machine(&project, &theirs, "gw", &wanted(&[]))
        .map(|_| ())
        .expect_err("refused");
    assert!(
        atomos_error::said(refused.as_ref()).contains("keeps no compartment machines/gw"),
        "{}",
        atomos_error::said(refused.as_ref())
    );
}

#[test]
fn two_builds_at_once_keep_each_other_s_compartment() {
    // Concurrency: two machines of one project built at once, each
    // writing the project's vault under its lock -- both compartments
    // kept, neither write lost.
    let (_at, project, _, key) = a_project_s_vault();
    let builds: Vec<_> = ["gw", "fw"]
        .into_iter()
        .map(|machine| {
            let (project, key) = (project.clone(), key.clone());
            std::thread::spawn(move || {
                of_the_machine(&project, &Asking::holding(key), machine, &wanted(&[]))
                    .map(|_| ())
                    .map_err(|error| atomos_error::said(error.as_ref()))
            })
        })
        .collect();
    for build in builds {
        build.join().expect("the build ran").expect("built");
    }
    assert_eq!(
        the_project_s(&project, &key)
            .compartments()
            .map(Compartment::name)
            .collect::<Vec<_>>(),
        ["machines/fw", "machines/gw"]
    );
}

#[test]
fn verifying_reads_the_ca_root_its_compartment_keeps() {
    let (_at, project, theirs, key) = a_project_s_vault();
    let output = atomos_output::Output::new(false);
    // The CA root's compartment, which keeps a root and no machine's vault
    // (Q-485): checked by reading the root, and refused where it reads as
    // none.
    let root = Compartment::signing(Signing::CaRoot);
    for (kept, refused) in [
        (
            atomos_pki::authority::Root::made(
                "office",
                "office.example.com",
                std::time::SystemTime::now(),
            )
            .expect("a root")
            .entry()
            .expect("written")
            .expose_secret()
            .to_vec(),
            false,
        ),
        (b"no root".to_vec(), true),
    ] {
        let mut body = Body::default();
        body.put(Signing::ENTRY, &kept).expect("put");
        let mut project_s = the_project_s(&project, &key);
        project_s.keep(&root, &body).expect("kept");
        Guard::taken(&project)
            .expect("taken")
            .write(&project_s)
            .expect("written");
        let checked = verify(&project, &theirs, &output);
        if refused {
            let said = format!("{:#}", checked.expect_err("refused"));
            assert!(
                said.contains("signing/ca_root keeps no CA root that reads"),
                "{said}"
            );
        } else {
            checked.expect("the root reads");
        }
    }
}

#[test]
fn a_check_opens_every_compartment_and_the_vault_it_keeps() {
    let (_at, project, theirs, key) = a_project_s_vault();
    let output = atomos_output::Output::new(false);
    verify(&project, &theirs, &output).expect("no compartment yet");
    of_the_machine(&project, &theirs, "gw", &wanted(&["tsig"])).expect("made");
    verify(&project, &theirs, &output).expect("its compartment opens");
    // A compartment whose passphrase is no text, or whose vault is gone.
    let compartment = Compartment::machine("gw").expect("a machine's");
    let whole = compartment_of(&project, &key, "gw");
    for (changed, said) in [
        (
            [(MACHINE_PASSPHRASE, &b"\xff"[..])],
            "the passphrase of machines/gw is no text",
        ),
        (
            [(MACHINE_VAULT, &b"no vault"[..])],
            "opening the machine's vault machines/gw keeps",
        ),
    ] {
        let mut body = compartment_of(&project, &key, "gw");
        for (name, value) in changed {
            body.put(name, value).expect("put");
        }
        let mut project_s = the_project_s(&project, &key);
        project_s.keep(&compartment, &body).expect("kept");
        Guard::taken(&project)
            .expect("taken")
            .write(&project_s)
            .expect("written");
        let refused = format!(
            "{:#}",
            verify(&project, &theirs, &output).expect_err("refused")
        );
        assert!(refused.contains(said), "{refused}");
        let refused = format!(
            "{:#}",
            of_the_machine(&project, &theirs, "gw", &wanted(&["tsig"]))
                .map(|_| ())
                .expect_err("and the build")
        );
        assert!(refused.contains(said), "{refused}");
        let mut project_s = the_project_s(&project, &key);
        project_s.keep(&compartment, &whole).expect("put back");
        Guard::taken(&project)
            .expect("taken")
            .write(&project_s)
            .expect("written");
    }
    // Other entries alone.
    let mut body = Body::default();
    body.put("other", b"x").expect("put");
    let mut project_s = the_project_s(&project, &key);
    project_s.keep(&compartment, &body).expect("kept");
    Guard::taken(&project)
        .expect("taken")
        .write(&project_s)
        .expect("written");
    let refused = format!(
        "{:#}",
        verify(&project, &theirs, &output).expect_err("refused")
    );
    assert!(
        refused.contains(
            "keeps the entries [\"other\"] and neither the machine's passphrase nor its vault"
        ),
        "{refused}"
    );
    let mut project_s = the_project_s(&project, &key);
    project_s.keep(&compartment, &whole).expect("put back");
    Guard::taken(&project)
        .expect("taken")
        .write(&project_s)
        .expect("written");
    verify(&project, &theirs, &output).expect("whole again");
}

#[test]
fn a_compartment_that_keeps_the_passphrase_or_the_vault_alone_is_refused() {
    // Atomos writes the two together; one without the other is a vault
    // changed by something else, and no second vault is made in place of
    // the one whose key is lost (effectrepro's finding).
    let (_at, project, theirs, key) = a_project_s_vault();
    of_the_machine(&project, &theirs, "gw", &wanted(&[])).expect("made");
    let compartment = Compartment::machine("gw").expect("a machine's");
    for (taken, said) in [
        (
            MACHINE_VAULT,
            "keeps the machine's passphrase and not its vault",
        ),
        (
            MACHINE_PASSPHRASE,
            "keeps the machine's vault and not its passphrase",
        ),
    ] {
        let mut project_s = the_project_s(&project, &key);
        let mut body = compartment_of(&project, &key, "gw");
        let whole = compartment_of(&project, &key, "gw");
        assert!(body.remove(taken));
        project_s.keep(&compartment, &body).expect("kept");
        Guard::taken(&project)
            .expect("taken")
            .write(&project_s)
            .expect("written");
        let refused = of_the_machine(&project, &theirs, "gw", &wanted(&[]))
            .map(|_| ())
            .expect_err("refused");
        let refused = atomos_error::said(refused.as_ref());
        assert!(refused.contains(said), "{refused}");
        assert_eq!(
            compartment_of(&project, &key, "gw").names().count(),
            1,
            "nothing made in its place"
        );
        project_s.keep(&compartment, &whole).expect("put back");
        Guard::taken(&project)
            .expect("taken")
            .write(&project_s)
            .expect("written");
    }
}

/// Verifies: REQ-VAULT-235. Technique: state transition. Oracle:
/// effectrepro's finding -- a compartment whose passphrase is not the one
/// its vault was sealed under (changed by something else than atomos) is
/// refused, never sealed anew under the passphrase there now.
#[test]
fn a_compartment_whose_vault_does_not_open_by_its_passphrase_is_refused() {
    let (_at, project, theirs, key) = a_project_s_vault();
    of_the_machine(&project, &theirs, "gw", &wanted(&["tsig"])).expect("made");
    let compartment = Compartment::machine("gw").expect("a machine's");
    let mut body = compartment_of(&project, &key, "gw");
    body.put(MACHINE_PASSPHRASE, b"the passphrase of another pair")
        .expect("put");
    let mut project_s = the_project_s(&project, &key);
    project_s.keep(&compartment, &body).expect("kept");
    Guard::taken(&project)
        .expect("taken")
        .write(&project_s)
        .expect("written");
    let before = std::fs::read(beside(&project)).expect("the vault");
    let refused = of_the_machine(&project, &theirs, "gw", &wanted(&["tsig"]))
        .map(|_| ())
        .expect_err("no pair");
    let refused = atomos_error::said(refused.as_ref());
    assert!(
        refused.contains("opening the machine's vault machines/gw keeps"),
        "{refused}"
    );
    assert_eq!(
        std::fs::read(beside(&project)).expect("the vault"),
        before,
        "nothing sealed anew in its place"
    );
}

/// Technique: fault injection. Oracle: effectrepro's finding -- a
/// witness that cannot be looked at is never taken for none, before a
/// build writes anything or under the lock.
#[test]
fn a_witness_that_cannot_be_looked_at_is_said_and_nothing_is_made() {
    let (at, project, theirs, key) = a_project_s_vault();
    // The machine's directory shut, the project's keys directory -- where
    // the vault's lock is -- open.
    let keys = at.path().join("atomos.project.keys");
    std::fs::create_dir_all(keys.join("gw")).expect("its directory");
    atomos_testkit::mode::set(keys.join("gw"), 0o000).expect("shut");
    let early = witnessed_as_kept(&project, "gw", &theirs)
        .map_err(|error| atomos_error::said(error.as_ref()));
    let late = of_the_machine(&project, &theirs, "gw", &wanted(&[]))
        .map(|_| ())
        .map_err(|error| atomos_error::said(error.as_ref()));
    atomos_testkit::mode::set(keys.join("gw"), 0o700).expect("open again");
    let looking = format!("looking for {}", keys.join("gw/vault.kept").display());
    for why in [early, late] {
        let why = why.expect_err("not looked at");
        assert!(why.contains(&looking), "{why}");
    }
    assert!(
        compartment_of(&project, &key, "gw").is_empty(),
        "no vault made anew"
    );
}

/// Technique: fault injection. Oracle: the compartment and the vault are
/// one write, the witness after it -- a build stopped there leaves
/// nothing a later build refuses.
#[test]
fn a_first_build_whose_vault_cannot_be_written_keeps_nothing_and_no_witness() {
    let (at, project, theirs, key) = a_project_s_vault();
    locked(&beside(&project), std::time::Duration::ZERO).expect("the lock's file made");
    atomos_testkit::mode::set(at.path(), 0o500).expect("read-only");
    let stopped = of_the_machine(&project, &theirs, "gw", &wanted(&["tsig"]))
        .map(|_| ())
        .expect_err("the project's vault is not written");
    atomos_testkit::mode::set(at.path(), 0o700).expect("writable again");
    let stopped = atomos_error::said(stopped.as_ref());
    assert!(stopped.contains("writing the vault at"), "{stopped}");
    assert!(compartment_of(&project, &key, "gw").is_empty(), "{stopped}");
    assert!(
        !at.path().join("atomos.project.keys/gw").exists(),
        "no witness: {stopped}"
    );
    let made = of_the_machine(&project, &theirs, "gw", &wanted(&["tsig"]))
        .expect("made by the next build");
    assert_eq!(made.kept, Kept::Made);
}

#[test]
fn a_secret_short_of_its_field_s_floor_is_refused_as_the_build_reads_it() {
    // The SAE floor (the cryptography standard of 2026-12-13): eleven
    // characters refused, naming the entry and the field and never the
    // secret, nothing kept; twelve taken. The same entry under a field
    // without a floor is taken as it is.
    use atomos_config::error::Location;
    use atomos_config::expectations::Origin;
    use atomos_config::schema::secret_floor::SecretField;
    let (at, project, theirs, key) = a_project_s_vault();
    let as_a_passphrase = |floor| {
        BTreeMap::from([(
            "home-wifi".to_owned(),
            vec![Reason {
                place: Origin::at(
                    SecretField::WifiPassphrase.path(),
                    Location {
                        line: 9,
                        column: 19,
                    },
                ),
                floor,
            }],
        )])
    };
    let floor = SecretField::WifiPassphrase.floor();
    assert!(floor.is_some(), "the SAE floor");
    let mut project_s = the_project_s(&project, &key);
    project_s
        .put("home-wifi", &secret("eleven char"))
        .expect("put");
    Guard::taken(&project)
        .expect("taken")
        .write(&project_s)
        .expect("written");
    let said = of_the_machine(&project, &theirs, "gw", &as_a_passphrase(floor))
        .map(|_| ())
        .expect_err("refused");
    let said = format!("{said:#}");
    assert!(
        said.contains("\"home-wifi\", which networks.wifi.passphrase:9:19 refers to")
            && said.contains("shorter than the 12 characters"),
        "{said}"
    );
    assert!(
        !said.contains("eleven char"),
        "the secret is never said: {said}"
    );
    assert!(
        compartment_of(&project, &key, "gw").is_empty(),
        "nothing kept"
    );
    assert!(
        !at.path().join("atomos.project.keys/gw").exists(),
        "no witness, nor its directory"
    );
    of_the_machine(&project, &theirs, "gw", &as_a_passphrase(None))
        .expect("no floor where the field has none");

    let mut project_s = the_project_s(&project, &key);
    project_s
        .put("home-wifi", &secret("twelve chars"))
        .expect("put");
    Guard::taken(&project)
        .expect("taken")
        .write(&project_s)
        .expect("written");
    of_the_machine(&project, &theirs, "gw", &as_a_passphrase(floor))
        .expect("twelve characters reach it");
}

#[test]
fn the_administrator_s_key_is_where_the_variable_or_home_says() {
    assert_eq!(
        key_file_from(Some("/keys/mine".into()), Some("/home/ada".into())).expect("named"),
        PathBuf::from("/keys/mine")
    );
    assert_eq!(
        key_file_from(Some("".into()), Some("/home/ada".into())).expect("home"),
        PathBuf::from("/home/ada/.ssh/id_atomos")
    );
    let said = format!("{:#}", key_file_from(None, None).expect_err("nowhere"));
    assert_eq!(
        said,
        "neither ATOMOS_ADMIN_KEY nor HOME says where the administrator's key is: set \
         ATOMOS_ADMIN_KEY to its file"
    );
}

#[test]
fn a_machine_s_vault_says_what_it_holds_and_what_it_lacks() {
    let (_at, project, theirs, _) = a_project_s_vault();
    let empty = of_the_machine(&project, &theirs, "fw", &wanted(&[])).expect("made");
    assert!(empty.said().contains("holds nothing"), "{}", empty.said());
    let again = of_the_machine(&project, &theirs, "fw", &wanted(&[])).expect("kept");
    assert!(
        !again.said().contains("made by this build"),
        "{}",
        again.said()
    );
    let error = of_the_machine(&project, &theirs, "fw", &wanted(&["absent"]))
        .map(|_| ())
        .expect_err("not held");
    assert!(
        atomos_error::said(error.as_ref()).contains("holds no entry called \"absent\""),
        "{}",
        atomos_error::said(error.as_ref())
    );
}

#[test]
fn a_test_s_copy_of_a_machine_s_vault_opens_under_its_own_passphrase_only() {
    let own = SecretBox::new(Box::from("the machine's own passphrase"));
    let mut made = Vault::create(&own, Cost::DEFAULT).expect("a vault");
    made.put("isp", &secret("the line")).expect("put");
    let written = made.written().expect("written");
    // Partition: the build's text, and the same vault as a file.
    let at = tempfile::tempdir().expect("a directory");
    let file = at.path().join("gw.vault");
    std::fs::write(&file, &written).expect("written");
    for built_with in [BuiltWith::Written(&written), BuiltWith::File(&file)] {
        let (copy, run, opened) = shadow(
            built_with,
            Some(&own),
            &Asking::new(true, &Unlocking::default()),
        )
        .expect("copied");
        assert!(opened.holds("isp"));
        let reopened = Vault::open(&copy, &run).expect("the copy opens with the run's");
        assert!(reopened.holds("isp"));
        assert!(
            Vault::open(&copy, &own).is_err(),
            "and not with the machine's"
        );
    }
    let missing = at.path().join("none.vault");
    let refused = shadow(
        BuiltWith::File(&missing),
        Some(&own),
        &Asking::new(true, &Unlocking::default()),
    )
    .map(|_| ())
    .expect_err("nothing to copy");
    assert!(
        atomos_error::said(refused.as_ref()).contains("cannot read the vault at"),
        "{}",
        atomos_error::said(refused.as_ref())
    );
    // Nothing open yet: the vault's passphrase read from the file
    // --vault-passphrase-file names.
    let passphrase = at.path().join("passphrase");
    std::fs::write(&passphrase, "the machine's own passphrase\n").expect("written");
    let asking = Asking::new(true, &Unlocking::default()).opening_a_vault(Some(&passphrase));
    let (copy, run, opened) = shadow(BuiltWith::File(&file), None, &asking).expect("copied");
    assert!(opened.holds("isp"));
    assert!(Vault::open(&copy, &run).expect("opens").holds("isp"));
}

/// Requirement: CLI-030 -- a passphrase whose named file cannot be read
/// is refused saying what was asked and from where. Technique: the one
/// unreadable source. Oracle: the refusal's words.
#[test]
fn a_passphrase_whose_file_cannot_be_read_is_refused_saying_what_was_asked() {
    let at = tempfile::tempdir().expect("a directory of the test's own");
    let missing = at.path().join("missing");
    let unlocking = Unlocking {
        passphrase_file: Some(missing.clone()),
    };
    let refused = Asking::new(true, &unlocking)
        .key_passphrase()
        .map(|_| ())
        .expect_err("not there");
    let said = atomos_error::said(refused.as_ref());
    assert!(
        said.starts_with(&format!(
            "asking for {}: reading {} from {}",
            super::KEY_PASSPHRASE,
            super::KEY_PASSPHRASE,
            missing.display()
        )),
        "{said}"
    );
}

/// A test that follows a build opens a copy of the machine's own vault the
/// build carried, by the passphrase the build had; where the build carried
/// none, a copy of the vault beside the configuration, whose passphrase is
/// asked for (Q-170, round 15). Technique: partition -- a vault carried,
/// or none. Oracle: `BuiltWith::after_a_build`'s documentation.
#[test]
fn a_test_after_a_build_opens_the_vault_it_carried_by_the_build_s_passphrase() {
    let beside = Path::new("/project/atomos.project.vault");
    let carried = (
        "the machine's own vault".to_owned(),
        SecretBox::new(Box::from("the build's passphrase")),
    );
    let (built_with, opened) = BuiltWith::after_a_build(Some(&carried), beside);
    assert!(
        matches!(built_with, BuiltWith::Written("the machine's own vault")),
        "{built_with:?}"
    );
    assert_eq!(
        opened.map(SecretBox::expose_secret),
        Some("the build's passphrase")
    );
    let (built_with, opened) = BuiltWith::after_a_build(None, beside);
    assert!(
        matches!(built_with, BuiltWith::File(file) if file == beside),
        "{built_with:?}"
    );
    assert!(opened.is_none(), "its passphrase asked for");
}

#[test]
fn a_vault_not_there_or_damaged_is_said_by_its_file() {
    let at = tempfile::Builder::new()
        .prefix("atomos-vault-unread-")
        .tempdir()
        .expect("a directory of the test's own");
    let project = at.path().join("atomos.project.yaml");
    let asking = Asking::holding(PrivateKey::generate().expect("a key"));
    let said = format!(
        "{:#}",
        opened(&project, &asking).map(|_| ()).expect_err("none")
    );
    assert!(said.contains("cannot read the vault at"), "{said}");
    assert!(names(&beside(&project)).is_err());
    std::fs::write(beside(&project), "atomos project vault\nnot a line\n").expect("written");
    let said = format!("{:#}", names(&beside(&project)).expect_err("damaged"));
    assert!(said.contains("reading"), "{said}");
}

#[test]
fn under_yes_every_secret_to_be_typed_is_refused_naming_each_flag() {
    // State transition over (--yes, the secret's source): under --yes a
    // secret to be typed is refused before the first step, naming the
    // flag that gives it -- every kind a command may lack named at once;
    // named by its file it can be had; and standard input named for two
    // secrets of one run is refused. Oracle: CLI-026 and CLI-030 --
    // nobody types under --yes, and standard input gives one secret of a
    // run; REQ-CLI-35 -- the refusal names every answer lacking.
    let at = tempfile::tempdir().expect("a directory of the test's own");
    let asking = Asking::new(true, &Unlocking::default());
    let typed = asking.passphrase(super::KEY_PASSPHRASE);
    let said = format!(
        "{:#}",
        asking.ready(&[&typed]).expect_err("typed under --yes")
    );
    assert!(
        said.contains("--yes says nobody is there to type it")
            && said.contains("--passphrase-file <PATH>"),
        "{said}"
    );
    let entry = atomos_tui::Secret::new("the secret for \"isp\"", "--file", None);
    let said = format!(
        "{:#}",
        asking
            .ready(&[
                &typed,
                &asking.recovery_key(super::RECOVERY_KEY),
                &asking.vault_passphrase(),
                &entry,
            ])
            .expect_err("every kind typed under --yes")
    );
    assert!(
        said.contains("--yes says nobody is there to type them")
            && [
                "--passphrase-file <PATH>",
                "--recovery-key-file <PATH>",
                "--vault-passphrase-file <PATH>",
                "--file <PATH>"
            ]
            .iter()
            .all(|flag| said.contains(flag)),
        "{said}"
    );
    let named = Asking::new(
        true,
        &Unlocking {
            passphrase_file: Some(at.path().join("passphrase")),
        },
    );
    named
        .ready(&[&named.passphrase(super::KEY_PASSPHRASE)])
        .expect("named by its file");
    let input = Asking::new(
        true,
        &Unlocking {
            passphrase_file: Some(PathBuf::from("-")),
        },
    )
    .opening_a_vault(Some(Path::new("-")));
    let said = format!(
        "{:#}",
        input
            .ready(&[
                &input.passphrase(super::KEY_PASSPHRASE),
                &input.vault_passphrase()
            ])
            .expect_err("standard input twice")
    );
    assert!(
        said.contains("--passphrase-file - and --vault-passphrase-file - both name standard input"),
        "{said}"
    );
}

#[test]
fn a_vault_an_image_carries_is_refused_where_there_is_none_or_it_is_no_vault() {
    // Partition of what is beside the configuration: nothing, a file
    // that is no vault, a machine's vault. Oracle: Q-115 -- a machine
    // that opens a vault at boot it does not carry stops there, so the
    // build says it, naming the file and what puts the entries in.
    let at = tempfile::Builder::new()
        .prefix("atomos-vault-carried-")
        .tempdir()
        .expect("a directory of the test's own");
    let configuration = at.path().join("atomos.project.yaml");
    let path = beside(&configuration);
    let said = format!(
        "{:#}",
        carried(&configuration, "passphrase").expect_err("none there")
    );
    assert!(
        said.contains(&format!(
            "opens by its passphrase at boot, so the image carries it, and there is no vault \
             to carry at {}: put the entries it refers to in with `atomos vault set {} \
             <entry>`",
            path.display(),
            configuration.display()
        )),
        "{said}"
    );
    std::fs::write(&path, "a vault in name only\n").expect("written");
    let said = format!(
        "{:#}",
        carried(&configuration, "passphrase").expect_err("no vault")
    );
    assert!(
        said.starts_with(&format!(
            "{} is not a vault an image can carry",
            path.display()
        )),
        "{said}"
    );
    let own = SecretBox::new(Box::from("the machine's own passphrase"));
    let mut made = Vault::create(&own, Cost::DEFAULT).expect("a vault");
    made.put("isp", &secret("the line")).expect("put");
    std::fs::write(&path, made.written().expect("its text")).expect("written");
    assert_eq!(
        carried(&configuration, "passphrase").expect("carried"),
        std::fs::read_to_string(&path).expect("read")
    );
}

#[test]
fn a_vault_is_made_only_beside_a_configuration_that_is_there() {
    // Boundary: the configuration absent. Oracle: the vault goes beside
    // the configuration whose secrets it holds -- the one the command line
    // found there by name (`crate::reading::found`), which refuses none --
    // so with none there is nothing to put it beside, and nothing is
    // written.
    let at = tempfile::Builder::new()
        .prefix("atomos-vault-create-")
        .tempdir()
        .expect("a directory of the test's own");
    let configuration = at.path().join("atomos.project.yaml");
    create(
        &configuration,
        &[],
        &Asking::new(true, &Unlocking::default()),
        &atomos_output::Output::new(false),
    )
    .expect_err("no configuration");
    assert!(!beside(&configuration).exists(), "no vault written");
}

#[test]
fn a_renamed_entry_s_references_are_said_once_for_each_file() {
    // Partition of the files that may name the entry: the project's,
    // one machine's own, one two machines are described in. Oracle: the
    // summary names each file whose lines still say vault:<old> once,
    // with every such line -- a file listed twice would be read as two.
    let at = tempfile::Builder::new()
        .prefix("atomos-vault-rename-")
        .tempdir()
        .expect("a directory of the test's own");
    let project = at.path().join("atomos.project.yaml");
    std::fs::write(
        &project,
        "name: office\nsites:\n  - name: office\n    timezone: Europe/Berlin\nmachines:\n  - \
         name: gw\n    instances: one\n  - name: fw\n    instances: one\n    file: \
         edge.atomos.yaml\n  - name: lb\n    instances: one\n    file: edge.atomos.yaml\n",
    )
    .expect("a project");
    std::fs::write(
        at.path().join("edge.atomos.yaml"),
        "networks:\n  - password: vault:isp\n  - other: vault:isp-two\n  - again: \
         vault:isp\n",
    )
    .expect("the shared file");
    std::fs::write(at.path().join("gw.atomos.yaml"), "name: gw\n").expect("gw's file");
    assert_eq!(
        to_change(&project, ("isp", "line")),
        [format!(
            "vault:isp on line(s) 2, 4 of {}, which has to say vault:line",
            at.path().join("edge.atomos.yaml").display()
        )]
    );
}

#[test]
fn a_vault_that_cannot_be_read_is_named_before_any_passphrase_is_tried() {
    let at = tempfile::tempdir().expect("a directory");
    let missing = at.path().join("atomos.project.vault");
    let refused = super::read_vault(&missing).expect_err("nothing to open");
    assert!(
        refused
            .to_string()
            .starts_with(&format!("cannot read the vault at {}", missing.display())),
        "{}",
        atomos_error::said(refused.as_ref())
    );
}

#[test]
fn the_step_that_makes_a_vault_is_named_by_whom_the_project_admits() {
    // Technique: partition -- a file of its own, a machine of a project
    // that lists no administrator, and a project that cannot be read.
    // Oracle: CONTRIBUTING §6, an error names the next step exactly:
    // `atomos vault init` refuses a project without an owner, whose
    // first `atomos admin init` admits and makes the vault; a file of
    // its own has no administrators to admit.
    let at = tempfile::tempdir().expect("a directory");
    let file = at.path().join("gw.atomos.yaml");
    assert_eq!(
        made_by(&crate::reading::Place::File(file.clone())).expect("said"),
        format!("`atomos vault init {}` makes one", file.display())
    );
    let project = at.path().join("atomos.project.yaml");
    a_project_s_file(&project);
    let machine = crate::reading::Place::Machine {
        project: project.clone(),
        name: "gw".to_owned(),
        file,
    };
    assert_eq!(
        made_by(&machine).expect("said"),
        format!(
            "{0} lists no administrator yet: `atomos admin init {0} <your name> --mail \
             <address>` admits you as its first and makes the vault",
            project.display()
        )
    );
    assert!(made_for(&at.path().join("nowhere.yaml")).is_err());
}
