// SPDX-License-Identifier: Apache-2.0

//! The vault commands' own tests: what an integration test cannot reach --
//! a machine's vault in its compartment and its witness, and the checks a
//! written vault is held to.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_cryptography::password::Cost;
use atomos_output::Output;
use atomos_secret::{Buffer, SecretBox};
use atomos_vault::administrator::PrivateKey;
use atomos_vault::compartment::{Body, Compartment, Signing};
use atomos_vault::{DeviceVault, Vault, project};

use super::{
    Asking, BuiltWith, Given, Guard, Kept, MACHINE_PASSPHRASE, MACHINE_VAULT, MACHINE_VAULT_KEPT,
    Opening, Performance, Reason, administrator_key_if_there, anchor_now, as_written, beside,
    carried, delete, existing, for_a_test::opened_for_a_test, generations, held_to,
    kept_off_the_machine, key_at, key_file_from, key_if_at, locked, machine_own, made_by, names,
    of_the_machine, of_the_project_keys, opened, opened_as_read, passphrase_asked, rename,
    secret_of, set, shadow, strong, verify, witness, witnessed_as_kept,
};
use crate::command_line::arguments::{Rehearsal, Unlocking};
use crate::material::tests::let_go_while_waited;

/// Verifies: Q-397, decision 0268 (class S: the project's backup key
/// and the SSH host authority never on a machine). Technique:
/// partition -- each such entry, and a secret of the machine's own.
/// Oracle: specification ([`atomos_vault::NEVER_ON_A_MACHINE`]): a
/// machine's vault that would hold either is refused, naming it.
#[test]
fn a_machine_s_vault_never_holds_the_backup_key_or_the_ssh_host_authority() {
    for entry in [atomos_vault::deposit::ENTRY, atomos_vault::ssh::ENTRY] {
        let wanted = ["wifi".to_owned(), entry.to_owned()];
        let said = format!(
            "{:#}",
            kept_off_the_machine("gw", &wanted).expect_err(entry)
        );
        assert!(
            said.contains(&format!(
                "gw's vault would hold {entry}, which never goes onto a machine"
            )),
            "{said}"
        );
    }
    assert!(kept_off_the_machine("gw", &["wifi".to_owned()]).is_ok());
}

/// Verifies: REQ-VAULT-241. Technique: partition. Oracle: specification.
/// Under `--yes` a secret comes from the file its flag names, or the run is
/// refused before its first step, naming the flag -- a rehearsal as its run,
/// reading nothing; what is open already is read no more: nothing named,
/// a file named, a rehearsal, and a key held.
#[test]
fn under_yes_a_secret_comes_from_its_named_file_or_the_run_is_refused() {
    let unnamed = Asking::new(true, &Unlocking::default());
    let said = format!(
        "{:#}",
        unnamed
            .before_opening(&[Opening::AdministratorKey])
            .expect_err("nothing named under --yes")
    );
    assert!(
        said.contains("--yes says nobody is there to type it")
            && said.contains("name its file with --passphrase-file <PATH>"),
        "{said}"
    );
    let rehearsed = Performance::of(Rehearsal { dry_run: true }, true, &Unlocking::default());
    assert!(rehearsed.rehearsed());
    assert_eq!(
        format!(
            "{:#}",
            rehearsed
                .before_opening(&[Opening::AdministratorKey])
                .expect_err("refused as its run")
        ),
        said
    );
    let at = tempfile::tempdir().expect("a directory of the test's own");
    let file = at.path().join("passphrase");
    std::fs::write(&file, "correct horse\n").expect("written");
    let unlocking = Unlocking {
        passphrase_file: Some(file),
    };
    Asking::new(true, &unlocking)
        .before_opening(&[Opening::AdministratorKey])
        .expect("named");
    Performance::of(Rehearsal { dry_run: false }, true, &unlocking)
        .before_opening(&[Opening::AdministratorKey])
        .expect("named, performed");
    let (_at, _project, holding, _key) = a_project_s_vault();
    holding
        .before_opening(&[Opening::AdministratorKey])
        .expect("held: read no more");
}

/// Verifies: REQ-UPDATE-160. Technique: partition. Oracle: specification.
#[test]
fn a_key_not_there_is_none_asked_and_one_there_is_opened_once_for_the_command() {
    let directory = tempfile::tempdir().expect("a directory");
    let file = directory.path().join("id_atomos");
    let asking = Asking::new(true, &Unlocking::default());
    // No key: none, and nothing asked.
    assert!(key_if_at(&file, &asking).expect("looked for").is_none());
    assert!(
        asking
            .key
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_none()
    );
    // Asked where it must be there, its absence says how one is made.
    let absent = format!("{:#}", key_at(&file, &asking).expect_err("not there"));
    assert!(
        absent.starts_with(&format!(
            "there is no administrator key at {}: `atomos admin init <your name>` makes one",
            file.display()
        )),
        "{absent}"
    );
    // A key under its passphrase, the passphrase as the person gave it.
    let key = PrivateKey::generate().expect("a key");
    let passphrase = || SecretBox::from("the passphrase of a test".to_owned().into_boxed_str());
    let written = key.written(&passphrase()).expect("written");
    std::fs::write(&file, written.expose_secret()).expect("written");
    *asking
        .key
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(passphrase());
    let opened = key_if_at(&file, &asking).expect("opened").expect("there");
    assert_eq!(opened.public().ok(), key.public().ok());
    // Opened once for the command: the file is not read again.
    std::fs::remove_file(&file).expect("taken away");
    assert_eq!(
        key_if_at(&file, &asking)
            .expect("kept")
            .and_then(|kept| kept.public().ok()),
        key.public().ok()
    );
    // As a command asks it: the key the command holds open already.
    assert_eq!(
        administrator_key_if_there(&Asking::holding(key.clone()))
            .expect("held")
            .and_then(|held| held.public().ok()),
        key.public().ok()
    );
}

/// What `strong` says of `passphrase`: `None` where it is taken.
fn judged(passphrase: &str) -> Option<String> {
    strong(&SecretBox::from(passphrase.to_owned().into_boxed_str()))
        .err()
        .map(|error| atomos_error::said(&*error))
}

#[test]
fn an_administrator_s_passphrase_is_held_to_the_policy_s_standard() {
    assert_eq!(judged("tulips under a violet harbour"), None);
    // The standard's minimum, fifteen characters, at its boundary: one
    // fewer refused, and the same passphrase one longer taken.
    let fourteen = "tulips harbour";
    assert_eq!(fourteen.chars().count(), 14);
    assert!(
        judged(fourteen).is_some_and(|said| said.contains("needs at least 15")),
        "fourteen characters are taken"
    );
    assert_eq!(judged("tulips harbours"), None);
    // What atomos proposes is taken, every time: eleven words of 2,048
    // (decision 0452).
    for _ in 0..32 {
        let proposal =
            atomos_recovery::proposal(atomos_recovery::Language::English).expect("a proposal");
        assert_eq!(proposal.expose_secret().split(' ').count(), 11);
        strong(&proposal).expect("a proposal is taken");
    }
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

/// `text` as a secret's bytes.
pub(crate) fn secret(text: &str) -> Buffer {
    Buffer::from(text.as_bytes())
}

/// What a machine's configuration refers to, each of `names` by one field
/// of line 1: what a build hands [`of_the_machine`], and so what the tests
/// of a test's opening (`testing::handing`) build a machine's vault with.
pub(crate) fn wanted(names: &[&str]) -> BTreeMap<String, Vec<Reason>> {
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

/// A project's file of one machine, at `project`: what its vault is held
/// to.
pub(crate) fn a_project_s_file(project: &Path) {
    std::fs::write(
        project,
        "name: office\nsites:\n  - name: office\n    timezone: Europe/Berlin\nmachines:\n  - \
         name: gw\n    instances: one\n",
    )
    .expect("a project");
}

/// A directory of its own, and in it a project's vault holding three
/// machines' worth of secrets, encrypted to an administrator's key: the
/// project's file, the asker holding the key open, and the key: what the
/// tests of a test's opening (`testing::handing`) open a machine's vault
/// from, as these do.
pub(crate) fn a_project_s_vault() -> (tempfile::TempDir, PathBuf, Asking, PrivateKey) {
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
pub(crate) fn the_project_s(project: &Path, key: &PrivateKey) -> project::Vault {
    let written = std::fs::read_to_string(beside(project)).expect("the vault");
    project::Vault::open(&written, key).expect("it opens")
}

/// The project whose file is `file`, as a command reads it: what a build
/// opens its vault held to, in these tests and in those of a test's
/// opening (`testing::handing`).
pub(crate) fn as_read(file: &Path) -> std::sync::Arc<crate::reading::Resolution> {
    crate::reading::resolution(file).expect("the project")
}

/// Verifies: REQ-CLUSTER-141. Technique: partition of an entry's maker
/// (a person, `--generate`, the build for a workload). Oracle: Do 4's "never by a person" -- an
/// entry made for a workload is neither set nor renamed by hand, and
/// says what changes it; the others are a person's to change, and
/// each entry's active generation is read in the clear.
#[test]
fn an_entry_made_for_a_workload_is_never_set_renamed_or_removed_by_hand() {
    let (_at, project, asking, key) = a_project_s_vault();
    let mut vault = the_project_s(&project, &key);
    vault
        .put_generated("drawn", &secret("random"))
        .expect("put");
    vault
        .put_made("shop-key", &secret("made"), 60)
        .expect("made");
    Guard::taken(&project)
        .expect("taken")
        .write(&vault)
        .expect("written");
    let output = atomos_output::Output::new(false);
    let given = || Given::Chosen(Some(Path::new("/nonexistent/secret")));
    for refused in [
        set(&project, "shop-key", given(), &asking, &output).expect_err("made for a workload"),
        rename(&project, ("shop-key", "other"), &asking, &output).expect_err("made for a workload"),
        delete(&project, "shop-key", None, &asking, &output).expect_err("made for a workload"),
    ] {
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.contains(
                "atomos made \"shop-key\", and nobody sets, renames or removes it by hand"
            ) && said.contains("`atomos key rotate workload-secret --of shop-key`"),
            "{said}"
        );
    }
    // A person's and a drawn value pass the check, to fail on the file
    // named, which is no file.
    for entry in ["pppoe-isp", "drawn"] {
        let refused = set(&project, entry, given(), &asking, &output).expect_err("no such file");
        let said = atomos_error::said(refused.as_ref());
        assert!(said.contains("/nonexistent/secret"), "{said}");
    }
    // Nothing was removed: the entry is there, at its generation.
    let held = generations(&beside(&project)).expect("read");
    assert_eq!(
        held.get("shop-key").map(|kept| kept.active().generation),
        Some(atomos_vault::generation::Generation::FIRST)
    );
    assert_eq!(held.len(), 5);
    assert!(
        generations(Path::new("/nonexistent/atomos.project.vault"))
            .expect("none")
            .is_empty()
    );
}

/// The review's finding 9 (vaultwrites): a guard opens its vault for the
/// reading of its own project alone; another project's reading is refused
/// before the vault is opened, and its own opens.
#[test]
fn a_guard_opens_its_vault_for_its_own_project_s_reading_alone() {
    let (_at, project, _, key) = a_project_s_vault();
    let (_elsewhere, other, _, _) = a_project_s_vault();
    let guard = Guard::taken(&project).expect("taken");
    let refused = guard
        .opened_as_read(&as_read(&other), &key)
        .expect_err("another project's reading");
    let said = atomos_error::said(refused.as_ref());
    assert!(
        said.contains("is not the project whose vault")
            && said.contains(&beside(&project).display().to_string()),
        "{said}"
    );
    assert!(
        guard
            .opened_as_read(&as_read(&project), &key)
            .expect("its own")
            .holds("tsig")
    );
}

/// Verifies: REQ-BUILD-696. Technique: state transition -- the project
/// read, its vault opened; its file changed by another command; read
/// anew. Oracle: archreview's finding on the reading held to (the
/// fix round's finding 1): the vault opens held to the file the command
/// read; once the file changed, the machine's vault is refused before
/// anything is written -- the project's vault as it was, no machine's
/// vault made -- and a command that reads the file anew makes it.
#[test]
fn a_vault_is_opened_only_for_the_project_file_the_command_read() {
    let (at, project, asking, _) = a_project_s_vault();
    let read = as_read(&project);
    assert!(opened_as_read(&read, &asking).expect("opens").holds("tsig"));
    let mut changed = std::fs::read_to_string(&project).expect("the file");
    changed.push_str("# an administrator appointed meanwhile\n");
    std::fs::write(&project, changed).expect("changed");
    let before = std::fs::read(beside(&project)).expect("the vault");
    let refused = of_the_machine(&read, &asking, "gw", &wanted(&["tsig"]))
        .map(|_| ())
        .expect_err("the file changed");
    let said = atomos_error::said(refused.as_ref());
    assert!(
        said.contains("was changed after this command read it")
            && said.contains("Nothing was written"),
        "{said}"
    );
    assert_eq!(std::fs::read(beside(&project)).expect("the vault"), before);
    assert!(
        !at.path()
            .join("atomos.project.keys/gw")
            .join(MACHINE_VAULT_KEPT)
            .exists(),
        "no witness"
    );
    of_the_machine(&as_read(&project), &asking, "gw", &wanted(&["tsig"])).expect("made, read anew");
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
    drop(held);
    locked(&project, std::time::Duration::ZERO).expect("let go, and taken again");
}

#[test]
fn a_vault_s_lock_held_by_another_is_waited_for_and_taken_once_it_is_let_go() {
    let (_at, project, ..) = a_project_s_vault();
    let project = beside(&project);
    let held = locked(&project, std::time::Duration::ZERO).expect("taken");
    // Let go while the second waits for it: answered by the kernel's own
    // wait, well before its deadline.
    let_go_while_waited(held, || locked(&project, super::LOCK_WAIT))
        .expect("waited for, and taken once let go");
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

/// The machine `machine`'s compartment of the project's vault beside
/// `project` keeps `made` -- its passphrase and its vault -- and nothing
/// else.
fn kept_as_made(project: &Path, key: &PrivateKey, machine: &str, made: &super::MachineVault) {
    let kept = compartment_of(project, key, machine);
    assert_eq!(
        kept.names().collect::<Vec<_>>(),
        [MACHINE_PASSPHRASE, MACHINE_VAULT]
    );
    assert_eq!(
        kept.get(MACHINE_PASSPHRASE)
            .expect("its passphrase")
            .expose_secret(),
        made.passphrase.expose_secret().as_bytes()
    );
    assert_eq!(
        kept.get(MACHINE_VAULT).expect("its vault").expose_secret(),
        made.written.as_bytes()
    );
}

#[test]
fn a_machine_s_vault_holds_what_it_refers_to_under_a_passphrase_of_its_own() {
    // State transition over the machine's compartment: none, made,
    // unchanged, changed. The oracle: Q-489 (the project's vault the
    // only source) and Q-128 (the runtime vault's key from the machine
    // vault's master key, which a rebuild keeps).
    let (_at, project, theirs, key) = a_project_s_vault();

    // Made: what it refers to and nothing else, under a passphrase of its
    // own, both kept in the machine's compartment of the project's vault.
    let first = of_the_machine(
        &as_read(&project),
        &theirs,
        "gw",
        &wanted(&["pppoe-isp", "dyndns"]),
    )
    .expect("made");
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
    kept_as_made(&project, &key, "gw", &first);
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
    let again = of_the_machine(
        &as_read(&project),
        &theirs,
        "gw",
        &wanted(&["pppoe-isp", "dyndns"]),
    )
    .expect("again");
    assert_eq!(again.kept, Kept::Unchanged);
    assert_eq!(again.written, first.written);
    assert!(
        !again.said().contains("made by this build"),
        "{}",
        again.said()
    );
    assert_eq!(std::fs::read(beside(&project)).expect("the vault"), before);

    // An entry it no longer refers to goes; one changed in the project's
    // is changed in it; and its unlock key -- from which its device
    // vault's key and its pools' are derived (D-20261224-0120) -- stays.
    let mut project_s = the_project_s(&project, &key);
    project_s.put("dyndns", &secret("renewed")).expect("put");
    Guard::taken(&project)
        .expect("taken")
        .write(&project_s)
        .expect("written");
    let changed =
        of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["dyndns"])).expect("changed");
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
    let built =
        of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["pppoe-isp"])).expect("made");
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
    let other = of_the_machine(&as_read(&project), &theirs, "fw", &wanted(&[])).expect("made");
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
    let first = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&[])).expect("made");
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
    let refused = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&[]))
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
    // master key, so other pool keys.
    let output = atomos_output::Output::new(false);
    delete(&project, "machines/gw", Some("gw"), &theirs, &output).expect("its witness removed");
    assert!(std::fs::symlink_metadata(&witnessed).is_err());
    let anew = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&[])).expect("made anew");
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
pub(crate) fn identity_of(made: &super::MachineVault) -> atomos_vault::Identity {
    Vault::open(&made.written, &made.passphrase)
        .and_then(|vault| vault.identity())
        .expect("an identity")
}

/// Another computer's copy of the project beside `project`: its file and
/// its vault as they are now, and no keys directory -- nothing a build
/// here kept.
pub(crate) fn another_computer(project: &Path) -> (tempfile::TempDir, PathBuf) {
    let elsewhere = tempfile::Builder::new()
        .prefix("atomos-another-computer-")
        .tempdir()
        .expect("a directory of the test's own");
    let there = elsewhere.path().join("atomos.project.yaml");
    std::fs::copy(project, &there).expect("its file");
    std::fs::copy(beside(project), beside(&there)).expect("its vault");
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
    let early = witnessed_as_kept(&as_read(project), "gw", theirs).expect_err("held");
    let late = of_the_machine(&as_read(project), theirs, "gw", &wanted(&["tsig"]))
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
    let ours = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"])).expect("A's");
    let ours_kept = std::fs::read(beside(&project)).expect("A's vault");
    let b_s = of_the_machine(&as_read(&there), &theirs, "gw", &wanted(&["tsig"])).expect("B's");
    assert_ne!(identity_of(&ours), identity_of(&b_s), "two first vaults");
    // The merge keeps B's side.
    std::fs::copy(beside(&there), beside(&project)).expect("merged");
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
    let kept =
        of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"])).expect("A's again");
    assert_eq!(kept.kept, Kept::Unchanged);
    assert_eq!(kept.written, ours.written, "the vault A's machine opens");
}

/// Verifies: REQ-VAULT-235. Technique: state transition. Oracle: the
/// way out the refusal names for a machine set up anew elsewhere: this
/// computer's witness taken away, the vault the project keeps now kept.
#[test]
fn a_machine_set_up_anew_elsewhere_is_taken_here_once_the_witness_goes() {
    let (_here, project, theirs, _) = a_project_s_vault();
    of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"])).expect("A's");
    // On B: the compartment removed, a new vault made -- the machine is
    // installed anew from it -- and the project's vault brought here.
    let (_b, there) = another_computer(&project);
    let output = atomos_output::Output::new(false);
    delete(&there, "machines/gw", Some("gw"), &theirs, &output).expect("removed there");
    let anew = of_the_machine(&as_read(&there), &theirs, "gw", &wanted(&["tsig"])).expect("B's");
    std::fs::copy(beside(&there), beside(&project)).expect("pulled");
    refused_as_another(&project, &theirs);
    let witnessed = witness(&project, "gw");
    std::fs::remove_file(&witnessed).expect("this computer's witness taken away");
    witnessed_as_kept(&as_read(&project), "gw", &theirs).expect("nothing witnessed here");
    let kept =
        of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"])).expect("B's here");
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
    of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"])).expect("made");
    let witnessed = witness(&project, "gw");
    std::fs::remove_file(&witnessed).expect("its witness");
    std::fs::create_dir(&witnessed).expect("a directory in its place");
    let vault = std::fs::read(beside(&project)).expect("the vault");
    let reading = format!("reading {}", witnessed.display());
    let early = witnessed_as_kept(&as_read(&project), "gw", &theirs).expect_err("unread");
    let late = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"]))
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
    let made = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"])).expect("made");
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
    witnessed_as_kept(&as_read(&project), "gw", &theirs).expect("no witness");
    of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&[])).expect("made");
    witnessed_as_kept(&as_read(&project), "gw", &theirs).expect("kept, and witnessed");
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
    let early = witnessed_as_kept(&as_read(&project), "gw", &theirs).expect_err("held");
    let late = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&[]))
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
    witnessed_as_kept(&as_read(&project), "fw", &theirs).expect("not witnessed");
    // A name no compartment can have, and a vault that does not read.
    let said = format!(
        "{:#}",
        witnessed_as_kept(&as_read(&project), "GW", &theirs).expect_err("no name")
    );
    assert!(said.contains("GW"), "{said}");
    std::fs::write(beside(&project), "not a vault\n").expect("damaged");
    let said = format!(
        "{:#}",
        witnessed_as_kept(&as_read(&project), "gw", &theirs).expect_err("unread")
    );
    assert!(
        said.contains(&format!("reading {}", beside(&project).display())),
        "{said}"
    );
    std::fs::remove_file(beside(&project)).expect("gone");
    let said = format!(
        "{:#}",
        witnessed_as_kept(&as_read(&project), "gw", &theirs).expect_err("absent")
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
    of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&[])).expect("made");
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
    // The CA root's compartment, which no name confirms and no build makes
    // anew where it is missing: made anew by a rotation only.
    for named in [None, Some("gw")] {
        let refused =
            delete(&project, "signing/ca_root", named, &theirs, &output).expect_err("refused");
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            "signing/ca_root keeps the project's CA root, which signs every machine's issuing \
             intermediate; no build makes it where it is missing: it is made anew by `atomos key \
             rotate ca-root`, never taken out -- nothing was changed"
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
    of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&[])).expect("made");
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
    let refused = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&[]))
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
                of_the_machine(
                    &as_read(&project),
                    &Asking::holding(key),
                    machine,
                    &wanted(&[]),
                )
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
    of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"])).expect("made");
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
            of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"]))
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
    of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&[])).expect("made");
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
        let refused = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&[]))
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
    of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"])).expect("made");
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
    let refused = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"]))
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
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn a_witness_that_cannot_be_looked_at_is_said_and_nothing_is_made() {
    use std::os::unix::fs::PermissionsExt as _;
    let (at, project, theirs, key) = a_project_s_vault();
    // The machine's directory shut, the project's keys directory -- where
    // the vault's lock is -- open.
    let keys = at.path().join("atomos.project.keys");
    std::fs::create_dir_all(keys.join("gw")).expect("its directory");
    let mode = std::fs::Permissions::from_mode;
    std::fs::set_permissions(keys.join("gw"), mode(0o000)).expect("shut");
    let early = witnessed_as_kept(&as_read(&project), "gw", &theirs)
        .map_err(|error| atomos_error::said(error.as_ref()));
    let late = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&[]))
        .map(|_| ())
        .map_err(|error| atomos_error::said(error.as_ref()));
    std::fs::set_permissions(keys.join("gw"), mode(0o700)).expect("open again");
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
    use std::os::unix::fs::PermissionsExt as _;
    let (at, project, theirs, key) = a_project_s_vault();
    locked(&beside(&project), std::time::Duration::ZERO).expect("the lock's file made");
    let directory = std::fs::Permissions::from_mode;
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes its own project directory to provoke a refusal"
    )]
    std::fs::set_permissions(at.path(), directory(0o500)).expect("read-only");
    let stopped = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"]))
        .map(|_| ())
        .expect_err("the project's vault is not written");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens its own project directory again for cleanup"
    )]
    std::fs::set_permissions(at.path(), directory(0o700)).expect("writable again");
    let stopped = atomos_error::said(stopped.as_ref());
    assert!(stopped.contains("writing the vault at"), "{stopped}");
    assert!(compartment_of(&project, &key, "gw").is_empty(), "{stopped}");
    assert!(
        !at.path().join("atomos.project.keys/gw").exists(),
        "no witness: {stopped}"
    );
    let made = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"]))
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
    let said = of_the_machine(&as_read(&project), &theirs, "gw", &as_a_passphrase(floor))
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
    of_the_machine(&as_read(&project), &theirs, "gw", &as_a_passphrase(None))
        .expect("no floor where the field has none");

    let mut project_s = the_project_s(&project, &key);
    project_s
        .put("home-wifi", &secret("twelve chars"))
        .expect("put");
    Guard::taken(&project)
        .expect("taken")
        .write(&project_s)
        .expect("written");
    of_the_machine(&as_read(&project), &theirs, "gw", &as_a_passphrase(floor))
        .expect("twelve characters reach it");
}

/// Verifies: REQ-CRYPTO-166. Technique: boundary. Oracle: specification.
///
/// The build holds a TSIG secret to the MAC's floor as it reads the
/// project's vault, by the bytes its base64 decodes to: 31 refused, the
/// refusal saying the entry, the field, the length and the act and never
/// the secret, and nothing kept; 24 -- 32 characters of base64, the text's
/// length alone reaching the floor -- refused alike; 32 taken.
#[test]
fn a_tsig_secret_under_the_mac_s_floor_is_refused_as_the_build_reads_it() {
    use atomos_config::error::Location;
    use atomos_config::expectations::Origin;
    use atomos_config::schema::secret_floor::SecretField;
    let (_at, project, theirs, key) = a_project_s_vault();
    let as_a_tsig_secret = BTreeMap::from([(
        "tsig".to_owned(),
        vec![Reason {
            place: Origin::at(
                SecretField::DyndnsKey.path(),
                Location { line: 4, column: 8 },
            ),
            floor: SecretField::DyndnsKey.floor(),
        }],
    )]);
    let text = |length: u8| {
        let bytes: Vec<u8> = (0..length).collect();
        format!("{}\n", atomos_cryptography::base64::encode(&bytes))
    };
    assert_eq!(text(24).trim().len(), 32);
    let put = |text: &str| {
        let mut project_s = the_project_s(&project, &key);
        project_s.put("tsig", &secret(text)).expect("put");
        Guard::taken(&project)
            .expect("taken")
            .write(&project_s)
            .expect("written");
    };
    for length in [31, 24] {
        let short = text(length);
        put(&short);
        let said = of_the_machine(&as_read(&project), &theirs, "gw", &as_a_tsig_secret)
            .map(|_| ())
            .expect_err("refused");
        let said = format!("{said:#}");
        for part in [
            format!(
                "\"tsig\", which dyndns.key:4:8 refers to, is a key of {length} bytes, \
                 decoded from its base64"
            ),
            "dyndns.key needs at least 32".to_owned(),
            "`atomos vault set tsig` in the project's directory".to_owned(),
        ] {
            assert!(said.contains(&part), "{part:?} in {said}");
        }
        assert!(
            !said.contains(short.trim()),
            "the secret is never said: {said}"
        );
        assert!(
            compartment_of(&project, &key, "gw").is_empty(),
            "nothing kept"
        );
    }
    put(&text(32));
    of_the_machine(&as_read(&project), &theirs, "gw", &as_a_tsig_secret)
        .expect("32 bytes reach it");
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
    assert!(said.contains("ATOMOS_ADMIN_KEY"), "{said}");
}

#[test]
fn a_machine_s_vault_says_what_it_holds_and_what_it_lacks() {
    let (_at, project, theirs, _) = a_project_s_vault();
    let empty = of_the_machine(&as_read(&project), &theirs, "fw", &wanted(&[])).expect("made");
    assert!(empty.said().contains("holds nothing"), "{}", empty.said());
    let again = of_the_machine(&as_read(&project), &theirs, "fw", &wanted(&[])).expect("kept");
    assert!(
        !again.said().contains("made by this build"),
        "{}",
        again.said()
    );
    let error = of_the_machine(&as_read(&project), &theirs, "fw", &wanted(&["absent"]))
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
            (built_with, Some(&own), None, None),
            &Asking::new(true, &Unlocking::default()),
            &Output::new(false),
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
        (BuiltWith::File(&missing), Some(&own), None, None),
        &Asking::new(true, &Unlocking::default()),
        &Output::new(false),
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
    let named = at.path().join("passphrase");
    std::fs::write(&named, "the machine's own passphrase\n").expect("written");
    let asking = Asking::new(true, &Unlocking::default()).opening_a_vault(Some(named.as_path()));
    let (copy, run, opened) = shadow(
        (BuiltWith::File(&file), None, None, None),
        &asking,
        &Output::new(false),
    )
    .expect("copied");
    assert!(opened.holds("isp"));
    assert!(Vault::open(&copy, &run).expect("opens").holds("isp"));
}

/// Verifies: REQ-VAULT-241. Technique: partition. Oracle: specification.
/// The vault an image fitted for a test carries is opened as it was
/// written, under the passphrase already open or, with none, the one
/// `--vault-passphrase-file` names, read once and kept: its text as the
/// file holds it, and the passphrase that opened it.
#[test]
fn a_fitted_image_s_vault_opens_as_written_under_the_passphrase_given_or_named() {
    let own = SecretBox::new(Box::from("the machine's own passphrase"));
    let mut made = Vault::create(&own, Cost::DEFAULT).expect("a vault");
    made.put("isp", &secret("the line")).expect("put");
    let written = made.written().expect("written");
    let at = tempfile::tempdir().expect("a directory");
    let file = at.path().join("gw.vault");
    std::fs::write(&file, &written).expect("written");
    let output = Output::new(false);
    let unnamed = Asking::new(true, &Unlocking::default());
    let (text, passphrase, opened) = as_written(
        (BuiltWith::Written(&written), Some(&own), None, None),
        &unnamed,
        &output,
    )
    .expect("opened");
    assert_eq!(
        (text.as_str(), passphrase.expose_secret()),
        (written.as_str(), own.expose_secret())
    );
    assert!(opened.holds("isp"));
    let named = at.path().join("passphrase");
    std::fs::write(&named, "the machine's own passphrase\n").expect("written");
    let asking = Asking::new(true, &Unlocking::default()).opening_a_vault(Some(named.as_path()));
    let of_the_file = (BuiltWith::File(&file), None, None, None);
    let (text, passphrase, opened) = as_written(of_the_file, &asking, &output).expect("opened");
    assert_eq!(
        (text.as_str(), passphrase.expose_secret()),
        (written.as_str(), own.expose_secret())
    );
    assert!(opened.holds("isp"));
    // Kept: the file is read no more.
    std::fs::remove_file(&named).expect("gone");
    assert!(as_written(of_the_file, &asking, &output).is_ok());
    // Where a test copies no vault, nothing is read, named or not.
    assert!(unnamed.vault_passphrase_kept_where(None).is_ok());
    assert!(
        asking
            .vault_passphrase_kept_where(Some(file.as_path()))
            .is_ok()
    );
    assert!(
        unnamed
            .vault_passphrase_kept_where(Some(file.as_path()))
            .is_err()
    );
    // None named under --yes: refused, naming the flag.
    let refused = as_written(of_the_file, &unnamed, &output)
        .map(|_| ())
        .expect_err("nothing to open it with");
    assert!(
        atomos_error::said(refused.as_ref()).contains("--vault-passphrase-file"),
        "{}",
        atomos_error::said(refused.as_ref())
    );
}

/// Verifies: CLI-030. Technique: partition. Oracle: specification.
/// A passphrase whose named file cannot be read is refused saying what was
/// asked and from where: the one unreadable source; the refusal's words.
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

/// Verifies: CLI-026. Technique: state-transition. Oracle: specification.
/// The passphrase of the vault a test copies is read once in a run, however
/// many machines open their copy with it, by whichever vault it is asked:
/// asked, its file taken away, and asked again -- the same passphrase, the
/// file never read a second time.
#[test]
fn a_copied_vault_s_passphrase_is_read_once_in_a_run() {
    let at = tempfile::tempdir().expect("a directory of the test's own");
    let file = at.path().join("passphrase");
    std::fs::write(&file, "correct horse\n").expect("written");
    let asking = Asking::new(true, &Unlocking::default()).opening_a_vault(Some(&file));
    let first = asking
        .vault_passphrase_kept("the vault at gw.vault")
        .expect("read");
    std::fs::remove_file(&file).expect("taken away");
    let again = asking
        .vault_passphrase_kept("the machine's own vault")
        .expect("kept");
    assert_eq!(first.expose_secret(), "correct horse");
    assert_eq!(again.expose_secret(), first.expose_secret());
}

/// Verifies: REQ-VAULT-361. Technique: state-transition. Oracle: specification.
///
/// The test of an image of a project's machine, given the project's vault
/// it was built from (`--vault atomos.project.vault`) and the machine's
/// keys directory (`--keys`), opens the machine's vault and its passphrase
/// as the project's vault keeps them, with the administrator's key alone,
/// as a build opens them (realuse-r17-4): the machine's passphrase, which
/// the build made and nobody was told, is never asked -- the asker holds
/// the key open and reads no standard input, so a passphrase asked fails
/// the test. The states: no build kept the machine's vault, a build kept
/// it, a copy for the test, the witness of another vault. The expected
/// vault and passphrase are those the build's own `of_the_machine` kept,
/// held to its witness as the build is.
#[test]
fn a_test_opens_a_machine_s_vault_from_the_project_s_with_the_administrator_s_key() {
    let (at, project, asking, _) = a_project_s_vault();
    let output = Output::new(false);
    let vault = beside(&project);
    let keys = at.path().join("atomos.project.keys/gw");
    std::fs::create_dir_all(&keys).expect("the machine's keys directory");
    let of = (BuiltWith::File(&vault), None, Some(keys.as_path()), None);

    // No build kept it: said by the entry's name, with the configuration's
    // route.
    let unbuilt = as_written(of, &asking, &output)
        .map(|_| ())
        .expect_err("no build kept it");
    assert_eq!(
        atomos_error::said(unbuilt.as_ref()),
        format!(
            "{} keeps no machines/gw/passphrase: no build of gw kept its vault there. `atomos \
             test {}` builds gw from its configuration and tests it, with `--settings <file>` \
             where a settings file binds it",
            vault.display(),
            at.path().join("gw.atomos.yaml").display()
        )
    );

    // Built: what the build kept, by the build's own opening; the keys
    // directory named from within it too.
    let built =
        of_the_machine(&as_read(&project), &asking, "gw", &wanted(&["pppoe-isp"])).expect("built");
    let within = keys.join(".");
    for keys in [keys.as_path(), within.as_path()] {
        let (written, passphrase, opened) = as_written(
            (BuiltWith::File(&vault), None, Some(keys), None),
            &asking,
            &output,
        )
        .expect("opened");
        assert_eq!(written, built.written);
        assert_eq!(passphrase.expose_secret(), built.passphrase.expose_secret());
        assert_eq!(
            opened.get("pppoe-isp").expect("held").expose_secret(),
            b"line"
        );
    }
    // The test's copy: under the run's passphrase, never the machine's.
    let (copy, run, opened) = shadow(of, &asking, &output).expect("copied");
    assert!(opened.holds("pppoe-isp"));
    assert!(Vault::open(&copy, &run).is_ok());
    assert!(Vault::open(&copy, &built.passphrase).is_err());

    // A witness of another vault: refused, as a build is refused.
    let witnessed = witness(&project, "gw");
    std::fs::write(&witnessed, "machines/gw another\n").expect("another witness");
    let other = as_written(of, &asking, &output)
        .map(|_| ())
        .expect_err("another vault");
    let said = atomos_error::said(other.as_ref());
    assert!(said.contains("says a build here kept another"), "{said}");
}

/// Verifies: REQ-VAULT-361. Technique: decision-table. Oracle: specification.
///
/// The project's vault is opened for an image's test only under its name
/// beside its project's file, for one of its machines, by its keys
/// directory in the project's, and with an administrator's key; a key that
/// is none is refused and nothing of the vault is said (decision 0057: the
/// project's vault encrypted to the administrators' keys).
#[test]
fn a_test_opens_the_project_s_vault_only_for_its_machine_and_its_administrators() {
    let (at, project, asking, _) = a_project_s_vault();
    let output = Output::new(false);
    let vault = beside(&project);
    let built =
        of_the_machine(&as_read(&project), &asking, "gw", &wanted(&["tsig"])).expect("built");
    let project_keys = at.path().join("atomos.project.keys");
    let keys = project_keys.join("gw");
    // The vault named, and the keys directory, where one is.
    let refused = |(vault, keys): (&Path, Option<&Path>), asking: &Asking| {
        let refused = as_written((BuiltWith::File(vault), None, keys, None), asking, &output)
            .map(|_| ())
            .expect_err("refused");
        atomos_error::said(refused.as_ref())
    };
    // No keys directory named.
    assert_eq!(
        refused((&vault, None), &asking),
        format!(
            "{} is a project's vault, and which machine's vault it keeps the image's is said by \
             --keys, its keys directory in {}: none is named",
            vault.display(),
            project_keys.display()
        )
    );
    // One that is no machine's of the project's, and one of a machine it
    // has not.
    let elsewhere = at.path().join("elsewhere/gw");
    let fw = project_keys.join("fw");
    for directory in [&elsewhere, &fw] {
        std::fs::create_dir_all(directory).expect("a directory");
    }
    assert_eq!(
        refused((&vault, Some(elsewhere.as_path())), &asking),
        format!(
            "--keys names {}, which is no machine's keys directory of the project whose vault \
             --vault names: its machines' are in {}",
            elsewhere.display(),
            project_keys.display()
        )
    );
    assert_eq!(
        refused((&vault, Some(fw.as_path())), &asking),
        format!(
            "--keys names {}, the keys directory of fw, and {} has no machine called so: its \
             machines are gw",
            fw.display(),
            project.display()
        )
    );
    // Under another name than its project keeps it by.
    let family = at.path().join("family.vault");
    std::fs::copy(&vault, &family).expect("copied under another name");
    assert_eq!(
        refused((&family, Some(keys.as_path())), &asking),
        format!(
            "{} is a project's vault, which a test opens by the name its project keeps it \
             under, {}, beside the project's file",
            family.display(),
            vault.display()
        )
    );
    // Away from its project's file.
    let away = at.path().join("away");
    std::fs::create_dir(&away).expect("a directory");
    let copied = away.join("atomos.project.vault");
    std::fs::copy(&vault, &copied).expect("copied away");
    assert_eq!(
        refused((&copied, Some(keys.as_path())), &asking),
        format!(
            "{} is a project's vault, which a test opens beside its project's file, {}, and \
             there is none there: name the vault beside the file of the project the image's \
             machine is of",
            copied.display(),
            away.join("atomos.project.yaml").display()
        )
    );
    // A key that is no administrator's: refused opening the vault, and
    // nothing of it said -- neither the machine's passphrase nor its vault.
    let stranger = Asking::holding(PrivateKey::generate().expect("a key"));
    let said = refused((&vault, Some(keys.as_path())), &stranger);
    assert!(
        said.starts_with(&format!("opening {}", vault.display())),
        "{said}"
    );
    assert!(!said.contains(built.passphrase.expose_secret()), "{said}");
    assert!(!said.contains(&built.written), "{said}");
    // Damaged, its first line a project's vault's: refused as the
    // project's vault it says it is, never opened as a machine's.
    std::fs::write(&vault, format!("{}\nno more\n", project::MAGIC)).expect("damaged");
    let said = refused((&vault, Some(keys.as_path())), &asking);
    assert!(
        said.starts_with(&format!("reading {}: ", vault.display())),
        "{said}"
    );
}

/// Verifies: REQ-VAULT-361. Technique: partition. Oracle: specification.
///
/// The project's vault a test of an image names for `--vault` is the one
/// beside the project's keys directory the image's keys lie in, however
/// that directory is named -- from within a machine's, or with a dot --
/// and none is named for a directory that is no project's keys directory
/// or is not there.
#[test]
fn the_project_s_vault_is_named_from_its_keys_directory() {
    let (at, _, _, _) = a_project_s_vault();
    let keys = at.path().join("atomos.project.keys");
    let machine = keys.join("gw");
    std::fs::create_dir_all(&machine).expect("a machine's keys directory");
    let vault = std::fs::canonicalize(at.path())
        .expect("the project's directory")
        .join("atomos.project.vault");
    for named in [keys.clone(), machine.join(".."), keys.join(".")] {
        assert_eq!(
            of_the_project_keys(&named),
            Some(vault.clone()),
            "{}",
            named.display()
        );
    }
    assert_eq!(of_the_project_keys(&machine), None);
    assert_eq!(of_the_project_keys(&at.path().join("none")), None);
}

/// The passphrase of the machine's own vault the tests of a test's opening
/// make it under, and give as `--vault-passphrase-file` would.
const THE_MACHINE_S_OWN: &str = "the machine's own passphrase";

/// One that asks nobody anything: under `--yes`, no secret's file named, so
/// that whatever it would ask is refused, by the question it is asked with
/// -- what a test that nothing is asked holds a command to.
fn nobody() -> Asking {
    Asking::new(true, &Unlocking::default())
}

/// Verifies: REQ-VAULT-361. Technique: partition. Oracle: specification.
///
/// A machine's vault whose passphrase is not had -- in a file of its own,
/// or as a build wrote it -- has it asked as `as_written` asks it: by the
/// vault it opens, never as "the vault's passphrase" where the project's
/// vault is in play too (realuse-r17-4, whose words the oracle's are). With
/// nobody there and no file named it is refused by that question; read
/// from the file `--vault-passphrase-file` names, never from standard input
/// nobody named, the vault then opens by it.
#[test]
fn a_machine_s_vault_s_passphrase_is_asked_by_the_vault_it_opens() {
    let own = SecretBox::from(THE_MACHINE_S_OWN);
    let mut made = Vault::create(&own, Cost::FLOOR).expect("a vault");
    made.put("isp", &secret("the line")).expect("put");
    let written = made.written().expect("written");
    let at = tempfile::tempdir().expect("a directory");
    let file = at.path().join("gw.vault");
    std::fs::write(&file, &written).expect("written");
    let named = at.path().join("passphrase");
    std::fs::write(&named, format!("{THE_MACHINE_S_OWN}\n")).expect("written");
    let output = Output::new(false);
    for (built_with, question) in [
        (
            BuiltWith::File(&file),
            format!("the passphrase of the vault at {}", file.display()),
        ),
        (
            BuiltWith::Written(&written),
            "the passphrase of the machine's own vault".to_owned(),
        ),
    ] {
        let of = (built_with, None, None, None);
        let refused = as_written(of, &nobody(), &output)
            .map(|_| ())
            .expect_err("nobody to ask");
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.starts_with(&format!("{question} is typed on a terminal")),
            "{said}"
        );
        assert!(!said.contains("the vault's passphrase"), "{said}");
        let asking = nobody().opening_a_vault(Some(named.as_path()));
        let (_, passphrase, opened) = as_written(of, &asking, &output).expect("opened");
        assert_eq!(passphrase.expose_secret(), THE_MACHINE_S_OWN);
        assert!(opened.holds("isp"));
    }
}

/// Verifies: REQ-VAULT-361. Technique: state transition. Oracle: the
/// review's scenario (testbuiltimage review 2, finding 1).
///
/// A machine tested at the version it runs in the field has its vault
/// opened from the project's by the one opening a test of an image and a
/// build have ([`kept_opened`](super::kept_opened)): nothing kept is
/// refused by the vault's names before anything is asked -- nobody is there
/// to answer -- what a build kept is opened as it kept it, and a project's
/// vault that keeps another vault than the one the witness here names is
/// refused, in the very words a test of an image is refused with.
#[test]
fn a_machine_at_its_field_version_opens_its_vault_as_a_test_of_an_image_does() {
    let (at, project, asking, _) = a_project_s_vault();
    let read = as_read(&project);
    // Nobody there to answer: anything asked would be refused as asked.
    let unkept = machine_own(&read, &nobody(), "gw").expect_err("none kept");
    assert_eq!(
        atomos_error::said(unkept.as_ref()),
        format!(
            "{} keeps no vault of gw's, in machines/gw, though the version it runs carries one: \
             the project's vault is not the one its build kept it in",
            beside(&project).display()
        )
    );
    let built = of_the_machine(&read, &asking, "gw", &wanted(&["tsig"])).expect("built");
    let (written, own) = machine_own(&read, &asking, "gw").expect("opened");
    assert_eq!(written, built.written);
    assert_eq!(own.expose_secret(), built.passphrase.expose_secret());
    // A witness of another vault: refused, as a test of an image is.
    let witnessed = witness(&project, "gw");
    std::fs::write(&witnessed, "machines/gw another\n").expect("another witness");
    let field = machine_own(&read, &asking, "gw").expect_err("another vault");
    let keys = at.path().join("atomos.project.keys/gw");
    let image = as_written(
        (BuiltWith::File(&beside(&project)), None, Some(&keys), None),
        &asking,
        &Output::new(false),
    )
    .map(|_| ())
    .expect_err("another vault");
    let said = atomos_error::said(field.as_ref());
    assert!(said.contains("says a build here kept another"), "{said}");
    assert_eq!(said, atomos_error::said(image.as_ref()));
}

/// Verifies: REQ-VAULT-361. Technique: decision table. Oracle: the
/// review's scenario (testbuiltimage review 2, finding 2).
///
/// The project's vault opens for an image's test only the vault of the
/// machine the image says it is: keys of another machine of the project
/// -- whose image the project's db certificate boots all the same -- are
/// refused before anything is asked, naming both machines and the keys
/// directory to name; the keys of the machine the image says it is open
/// its vault, as do they where the image says no machine.
#[test]
fn a_test_opens_the_project_s_vault_only_for_the_machine_the_image_says_it_is() {
    let (at, project, asking, _) = a_project_s_vault();
    let output = Output::new(false);
    let vault = beside(&project);
    let built =
        of_the_machine(&as_read(&project), &asking, "gw", &wanted(&["tsig"])).expect("built");
    let project_keys = at.path().join("atomos.project.keys");
    let keys = project_keys.join("gw");
    std::fs::create_dir_all(&keys).expect("the machine's keys directory");
    // Nobody there to answer: anything asked would be refused as asked.
    let refused = as_written(
        (BuiltWith::File(&vault), None, Some(&keys), Some("laptop")),
        &nobody(),
        &output,
    )
    .map(|_| ())
    .expect_err("another machine's image");
    assert_eq!(
        atomos_error::said(refused.as_ref()),
        format!(
            "--keys names {}, the keys directory of gw, and the image is laptop, as it says \
             itself (its IMAGE_ID): laptop's vault is not gw's. Name its own keys directory, {}",
            keys.display(),
            project_keys.join("laptop").display()
        )
    );
    for image in [Some("gw"), None] {
        let (written, _, _) = as_written(
            (BuiltWith::File(&vault), None, Some(&keys), image),
            &asking,
            &output,
        )
        .expect("opened");
        assert_eq!(written, built.written, "{image:?}");
    }
}

/// Verifies: REQ-VAULT-361. Technique: partition. Oracle: specification.
///
/// The secret a test opens with the administrator's key is said by its
/// name and where the project's vault keeps it, and a vault's passphrase is
/// asked for by the vault it opens -- never as "the vault's passphrase",
/// where two vaults are in play (realuse-r17-4, whose words these are).
#[test]
fn the_secret_a_test_opens_is_said_by_its_name() {
    assert_eq!(
        opened_for_a_test(
            "laptop",
            &Compartment::machine("laptop").expect("a machine's")
        ),
        "laptop's vault passphrase (kept in the project's vault as machines/laptop/passphrase): \
         opened with your key"
    );
    assert_eq!(
        passphrase_asked("the vault at laptop.vault"),
        "the passphrase of the vault at laptop.vault"
    );
    assert_eq!(
        passphrase_asked("the machine's own vault"),
        "the passphrase of the machine's own vault"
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
        made_by(&file, None),
        format!("`atomos vault init {}` makes one", file.display())
    );
    let project = at.path().join("atomos.project.yaml");
    a_project_s_file(&project);
    let read = crate::admin::read(&project).expect("a project");
    assert_eq!(
        made_by(&project, Some(&read)),
        format!(
            "{0} lists no administrator yet: `atomos admin init {0} <your name> --mail \
             <address>` admits you as its first and makes the vault",
            project.display()
        )
    );
    let nowhere = at.path().join("nowhere.yaml");
    let refused = format!("{:#}", existing(&nowhere).expect_err("no project"));
    assert!(
        refused.contains(&format!("cannot read {}", nowhere.display())),
        "{refused}"
    );
}

#[test]
fn a_vault_an_image_carries_is_refused_where_there_is_none_or_it_is_no_vault() {
    // Partition of what is beside the configuration: nothing, and a file
    // that is no vault. Oracle: Q-115 -- a machine that opens a vault at
    // boot it does not carry stops there, so the build says it, naming the
    // file and what puts the entries in.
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
            "opens by its passphrase at boot, so the image carries it, and there is no vault to \
             carry at {}: put the entries it refers to in with `atomos vault set {} <entry>`",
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
}
