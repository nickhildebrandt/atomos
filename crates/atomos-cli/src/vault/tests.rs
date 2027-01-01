// SPDX-License-Identifier: Apache-2.0

//! The vault commands' own tests: what an integration test cannot reach --
//! a machine's vault in its compartment and its witness, and the checks a
//! written vault is held to.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_cryptography::password::Cost;
use atomos_secret::{Buffer, SecretBox};
use atomos_vault::administrator::PrivateKey;
use atomos_vault::compartment::{Body, Compartment, Signing};
use atomos_vault::{DeviceVault, Vault, project};

use super::{
    Asking, BuiltWith, Given, Guard, Kept, MACHINE_PASSPHRASE, MACHINE_VAULT, MACHINE_VAULT_KEPT,
    Opening, Performance, Reason, anchor_now, as_written, beside, carried, delete, existing,
    generations, held_to, kept_off_the_machine, key_file_from, locked, made_by, names,
    of_the_machine, opened, opened_as_read, rename, secret_of, set, shadow, strong, verify,
    witness, witnessed_as_kept,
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

fn secret(text: &str) -> Buffer {
    Buffer::from(text.as_bytes())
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

/// The project whose file is `file`, as a command reads it.
fn as_read(file: &Path) -> std::sync::Arc<crate::reading::Resolution> {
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
    std::fs::set_permissions(at.path(), directory(0o500)).expect("read-only");
    let stopped = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"]))
        .map(|_| ())
        .expect_err("the project's vault is not written");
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
    let named = at.path().join("passphrase");
    std::fs::write(&named, "the machine's own passphrase\n").expect("written");
    let asking = Asking::new(true, &Unlocking::default()).opening_a_vault(Some(named.as_path()));
    let (copy, run, opened) = shadow(BuiltWith::File(&file), None, &asking).expect("copied");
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
    let unnamed = Asking::new(true, &Unlocking::default());
    let (text, passphrase, opened) =
        as_written(BuiltWith::Written(&written), Some(&own), &unnamed).expect("opened");
    assert_eq!(
        (text.as_str(), passphrase.expose_secret()),
        (written.as_str(), own.expose_secret())
    );
    assert!(opened.holds("isp"));
    let named = at.path().join("passphrase");
    std::fs::write(&named, "the machine's own passphrase\n").expect("written");
    let asking = Asking::new(true, &Unlocking::default()).opening_a_vault(Some(named.as_path()));
    let (text, passphrase, opened) =
        as_written(BuiltWith::File(&file), None, &asking).expect("opened");
    assert_eq!(
        (text.as_str(), passphrase.expose_secret()),
        (written.as_str(), own.expose_secret())
    );
    assert!(opened.holds("isp"));
    // Kept: the file is read no more.
    std::fs::remove_file(&named).expect("gone");
    assert!(as_written(BuiltWith::File(&file), None, &asking).is_ok());
    // Where a test copies no vault, nothing is read, named or not.
    assert!(unnamed.vault_passphrase_kept_where(false).is_ok());
    assert!(asking.vault_passphrase_kept_where(true).is_ok());
    assert!(unnamed.vault_passphrase_kept_where(true).is_err());
    // None named under --yes: refused, naming the flag.
    let refused = as_written(BuiltWith::File(&file), None, &unnamed)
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
/// many machines open their copy with it: asked, its file taken away, and
/// asked again -- the same passphrase, the file never read a second time.
#[test]
fn a_copied_vault_s_passphrase_is_read_once_in_a_run() {
    let at = tempfile::tempdir().expect("a directory of the test's own");
    let file = at.path().join("passphrase");
    std::fs::write(&file, "correct horse\n").expect("written");
    let asking = Asking::new(true, &Unlocking::default()).opening_a_vault(Some(&file));
    let first = asking.vault_passphrase_kept().expect("read");
    std::fs::remove_file(&file).expect("taken away");
    let again = asking.vault_passphrase_kept().expect("kept");
    assert_eq!(first.expose_secret(), "correct horse");
    assert_eq!(again.expose_secret(), first.expose_secret());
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

/// The vaults this computer wrote last, kept beside the machines'
/// witnesses, and the project's vault held to the newest of them
/// (realuse-r21-1, the coordinator's ruling of 2026-12-31).
mod written {
    use std::path::{Path, PathBuf};

    use atomos_vault::administrator::PrivateKey;
    use atomos_vault::project;

    use super::super::written::{
        KEPT, Standing, Written, accept, held_to_written, judged, put_back, restore,
    };
    use super::super::{
        Asking, Guard, Kept, MACHINE_VAULT_KEPT, anchor_now, beside, of_the_machine,
        witnessed_as_kept,
    };
    use super::{
        a_project_s_file, a_project_s_vault, another_computer, as_read, identity_of, secret,
        the_project_s, wanted,
    };
    use crate::command_line::arguments::{Rehearsal, Unlocking};

    /// Where the `at`th copy of the vault beside `project` is kept.
    fn copy(project: &Path, at: usize) -> PathBuf {
        project
            .with_extension("keys")
            .join(format!("atomos.project.vault.{at}"))
    }

    /// The copies kept beside `project`'s vault, newest first.
    fn copies(project: &Path) -> Vec<String> {
        (1..=KEPT)
            .filter_map(|at| std::fs::read_to_string(copy(project, at)).ok())
            .collect()
    }

    /// The vault beside `project`, as its file holds it.
    fn vault_of(project: &Path) -> String {
        std::fs::read_to_string(beside(project)).expect("the vault")
    }

    /// `name` put into the vault beside `project` as `value`, through its
    /// guard, opened with `key`.
    fn put(project: &Path, key: &PrivateKey, name: &str, value: &str) -> Result<(), String> {
        let mut guard = Guard::taken(project).expect("taken");
        let mut vault = guard.opened_with(key).expect("it opens");
        vault.put(name, &secret(value)).expect("put");
        guard
            .write(&vault)
            .map_err(|refused| atomos_error::said(refused.as_ref()))
    }

    /// What `held_to_written` says of the vault beside `project`: `None`
    /// where it is in step.
    fn held(project: &Path) -> Option<String> {
        held_to_written(project)
            .err()
            .map(|refused| atomos_error::said(refused.as_ref()))
    }

    /// `atomos vault restore` of `project`, rehearsed where `dry_run` says,
    /// asking `asking`.
    /// A script's asking, the passphrase's file named and never read: what
    /// a rehearsal under `--yes` is handed, which checks the file and reads
    /// nothing (REQ-VAULT-241).
    fn named_unread() -> (tempfile::TempDir, Asking) {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let file = at.path().join("passphrase");
        std::fs::write(&file, "never read\n").expect("written");
        let unlocking = Unlocking {
            passphrase_file: Some(file),
        };
        (at, Asking::new(true, &unlocking))
    }

    fn restored(project: &Path, dry_run: bool, asking: &Asking) -> Result<(), String> {
        restore(
            project,
            Rehearsal { dry_run },
            asking,
            &atomos_output::Output::new(false),
        )
        .map_err(|refused| atomos_error::said(refused.as_ref()))
    }

    /// The restore's command, as a refusal names it for `project`.
    fn restore_of(project: &Path) -> String {
        format!("`atomos vault restore -p {}`", project.display())
    }

    /// The other way out a refusal names for `project`: the vault kept as
    /// it is, by `atomos vault accept`.
    fn accept_of(project: &Path) -> String {
        format!("`atomos vault accept -p {}`", project.display())
    }

    /// The other way out a refusal names for `project`, `kept` what is kept
    /// as it is.
    fn kept_as_it_is(project: &Path, kept: &str) -> String {
        format!(
            "{} keeps {kept}, the last one kept as an older copy",
            accept_of(project)
        )
    }

    /// `atomos vault accept` of `project`, rehearsed where `dry_run` says.
    fn accepted(project: &Path, dry_run: bool) -> Result<(), String> {
        accept(
            project,
            Rehearsal { dry_run },
            &atomos_output::Output::new(false),
        )
        .map_err(|refused| atomos_error::said(refused.as_ref()))
    }

    /// Verifies: REQ-VAULT-359, the brief's "the last three, no more".
    /// Technique: state transition over four writes, and the same text again.
    /// Oracle: the texts written, byte for byte, newest first; the vault's
    /// mode.
    #[test]
    fn every_write_keeps_its_vault_as_the_newest_of_the_last_three() {
        use std::os::unix::fs::PermissionsExt as _;

        let (_at, project, _theirs, key) = a_project_s_vault();
        assert_eq!(copies(&project), [vault_of(&project)]);
        let mut written = vec![vault_of(&project)];
        for (name, value) in [("a", "1"), ("b", "2"), ("c", "3")] {
            put(&project, &key, name, value).expect("written");
            written.insert(0, vault_of(&project));
        }
        assert_eq!(copies(&project), written[..KEPT]);
        assert!(std::fs::symlink_metadata(copy(&project, KEPT + 1)).is_err());
        for at in 1..=KEPT {
            let mode = std::fs::metadata(copy(&project, at))
                .expect("a copy")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "its owner's alone");
        }
        // The newest written again changes no copy.
        let kept = Written::read(&beside(&project)).expect("read");
        let recipients = project::read(&written[0])
            .expect("read")
            .recipients()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            kept.keeping(&written[0], &recipients, false),
            Vec::<atomos_yaml_edit::Replacement>::new()
        );
        assert_eq!(held(&project), None, "in step");
    }

    /// Verifies: REQ-VAULT-359, the brief's "the copy opens with nothing the
    /// project's vault does not need too". Technique: state transition -- a
    /// second administrator admitted, then the first removed, the vault sealed
    /// anew under a new key. Oracle: each copy's recipients, in the clear.
    #[test]
    fn a_copy_sealed_to_a_key_the_vault_no_longer_is_sealed_to_is_not_carried_on() {
        let (_at, project, _theirs, key) = a_project_s_vault();
        let other = PrivateKey::generate().expect("a key");
        let mut guard = Guard::taken(&project).expect("taken");
        let mut vault = guard.opened_with(&key).expect("it opens");
        vault
            .admit(&other.public().expect("public"))
            .expect("admitted");
        guard.write(&vault).expect("written");
        assert_eq!(copies(&project).len(), 2);
        let rekeyed = vault
            .rekeyed(&[other.public().expect("public")])
            .expect("sealed anew without the first");
        guard.write(&rekeyed).expect("written");
        let kept = copies(&project);
        assert_eq!(kept, [vault_of(&project)], "no copy the first opens");
        let recipients: Vec<String> = project::read(&kept[0])
            .expect("read")
            .recipients()
            .map(str::to_owned)
            .collect();
        assert_eq!(recipients, [other.public().expect("public").fingerprint()]);
        // A copy that does not read as a vault is carried on by nothing.
        std::fs::write(copy(&project, 2), "not a vault\n").expect("laid");
        let mut vault = guard.opened_unanchored(&other).expect("it opens");
        vault.put("d", &secret("4")).expect("put");
        let written = Written::read(&beside(&project)).expect("read");
        let text = guard.prepared(&vault).expect("sealed").text().to_owned();
        let recipients = vault.recipients().map(str::to_owned).collect();
        let keeping = written.keeping(&text, &recipients, false);
        assert_eq!(
            keeping
                .iter()
                .map(|replacement| (replacement.path.clone(), replacement.after.is_some()))
                .collect::<Vec<_>>(),
            [(copy(&project, 1), true), (copy(&project, 2), true)],
            "the newest moved back, the one that is no vault let go"
        );
    }

    /// Verifies: REQ-VAULT-359, realuse-r21's story 7 within the guard.
    /// Technique: state transition -- the first build, the vault put back to
    /// the one before it, refused before and under the lock, restored whole.
    /// Oracle: the vault the build wrote, byte for byte, and the machine's
    /// vault's identity.
    #[test]
    fn a_vault_put_back_to_one_written_before_is_refused_and_restored_whole() {
        let (_at, project, theirs, key) = a_project_s_vault();
        let before = vault_of(&project);
        let first =
            of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"])).expect("made");
        let built = vault_of(&project);
        assert_eq!(copies(&project), [built.clone(), before.clone()]);
        std::fs::write(beside(&project), &before).expect("put back");
        let said = held(&project).expect("refused");
        assert_eq!(
            said,
            format!(
                "{} is a vault this computer wrote before the last one, which {} keeps: it was \
                 put back, and {} puts the last one back in its place (`--dry-run` says what \
                 comes back), or, where it was put back on purpose, {}",
                beside(&project).display(),
                copy(&project, 1).display(),
                restore_of(&project),
                kept_as_it_is(&project, "it as it is")
            )
        );
        // Under the lock, every write: nothing written.
        let late = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"]))
            .map(|_| ())
            .expect_err("refused");
        assert_eq!(
            atomos_error::said(late.as_ref()),
            format!("nothing is written: {said}")
        );
        let why = put(&project, &key, "wifi", "x").expect_err("refused");
        assert!(why.starts_with("nothing is written: "), "{why}");
        assert_eq!(vault_of(&project), before);
        // Rehearsed: nothing asked -- the passphrase's file named and never
        // read, no key held -- nothing written.
        let (_named, unread) = named_unread();
        restored(&project, true, &unread).expect("rehearsed");
        assert_eq!(vault_of(&project), before);
        restored(&project, false, &theirs).expect("restored");
        assert_eq!(vault_of(&project), built, "as it was sealed");
        assert_eq!(copies(&project), [built.clone(), before]);
        let kept =
            of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"])).expect("kept");
        assert_eq!(kept.kept, Kept::Unchanged);
        assert_eq!(identity_of(&kept), identity_of(&first));
        // In step: nothing to restore, nothing asked.
        restored(&project, false, &Asking::new(true, &Unlocking::default()))
            .expect("nothing to restore");
    }

    /// Verifies: REQ-VAULT-359, the brief's "where both sides hold something
    /// the other lacks, it lists both and never merges silently". Technique:
    /// state transition -- the machine built here, an entry set on another
    /// computer whose vault never held the compartment, that vault brought
    /// here. Oracle: both named; after the restore, both kept, each as its side
    /// held it.
    #[test]
    fn a_vault_written_apart_is_said_with_both_sides_and_given_what_it_lacks() {
        let (_here, project, theirs, key) = a_project_s_vault();
        let (_there, elsewhere) = another_computer(&project);
        let first =
            of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"])).expect("made");
        put(&elsewhere, &key, "wifi", "set there").expect("written there");
        let brought = vault_of(&elsewhere);
        std::fs::write(beside(&project), &brought).expect("brought here");
        let said = held(&project).expect("refused");
        assert_eq!(
            said,
            format!(
                "{} lacks machines/gw, which the vault this computer wrote last holds ({}), and \
                 holds wifi, which that one lacks: the two were written apart, and nothing is \
                 merged until {} puts back what it lacks and keeps what it holds (`--dry-run` \
                 says both), or, where what it lacks was deleted on purpose, {}",
                beside(&project).display(),
                copy(&project, 1).display(),
                restore_of(&project),
                kept_as_it_is(&project, "it as it is")
            )
        );
        let (_named, unread) = named_unread();
        restored(&project, true, &unread).expect("rehearsed");
        assert_eq!(vault_of(&project), brought, "nothing merged");
        restored(&project, false, &theirs).expect("restored");
        let both = the_project_s(&project, &key);
        assert_eq!(
            both.get("wifi").expect("its own").expose_secret(),
            b"set there"
        );
        assert_eq!(held(&project), None);
        assert_eq!(copies(&project)[0], vault_of(&project));
        let kept =
            of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"])).expect("kept");
        assert_eq!(kept.kept, Kept::Unchanged);
        assert_eq!(identity_of(&kept), identity_of(&first));
    }

    /// Technique: state transition -- the vault put back past the last
    /// three writes. Oracle: what it lacks, named, put back into it, each
    /// entry as it was set, and what atomos made said so again.
    #[test]
    fn a_vault_put_back_past_the_last_three_is_given_what_it_lacks() {
        let (_at, project, theirs, key) = a_project_s_vault();
        let before = vault_of(&project);
        of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"])).expect("made");
        let mut guard = Guard::taken(&project).expect("taken");
        let mut vault = guard.opened_with(&key).expect("it opens");
        vault
            .put_generated("receiver_gw", &secret("made"))
            .expect("made");
        guard.write(&vault).expect("written");
        drop(guard);
        put(&project, &key, "wifi", "x").expect("written");
        assert!(!copies(&project).contains(&before));
        std::fs::write(beside(&project), &before).expect("put back");
        assert_eq!(
            held(&project).expect("refused"),
            format!(
                "{} lacks machines/gw, receiver_gw and wifi, which the vault this computer wrote \
                 last holds ({}): it was put back to one before, or what it lacks was deleted on \
                 another computer, and {} puts it back into it (`--dry-run` says what comes \
                 back), or, where it was deleted on purpose, {}",
                beside(&project).display(),
                copy(&project, 1).display(),
                restore_of(&project),
                kept_as_it_is(&project, "it as it is")
            )
        );
        restored(&project, false, &theirs).expect("restored");
        let back = the_project_s(&project, &key);
        assert_eq!(back.get("wifi").expect("back").expose_secret(), b"x");
        assert!(back.is_generated("receiver_gw") && !back.is_generated("wifi"));
        assert_eq!(held(&project), None);
    }

    /// A vault of a project of its own, sealed to `key`, anchored to
    /// `anchor` and holding `theirs`, and where `seed` says, a register's
    /// seed, that byte throughout: its text, as its guard wrote it.
    fn another_project_s(key: &PrivateKey, anchor: &project::Anchor, seed: Option<u8>) -> String {
        let elsewhere = tempfile::tempdir().expect("a directory");
        let there = elsewhere.path().join("atomos.project.yaml");
        a_project_s_file(&there);
        let mut made = project::Vault::create(&[key.public().expect("public")]).expect("a vault");
        made.anchored(anchor).expect("anchored");
        made.put("theirs", &secret("x")).expect("put");
        if let Some(byte) = seed {
            made.put_generated(
                crate::register::SEED,
                &atomos_secret::Buffer::from(&[byte; atomos_secret::KEY][..]),
            )
            .expect("put");
        }
        Guard::taken(&there)
            .expect("taken")
            .write_anew(&made)
            .expect("written");
        vault_of(&there)
    }

    /// Verifies: REQ-VAULT-359, the brief's "a foreign project's copy is
    /// refused". Technique: fault injection -- another project's vault, sealed
    /// to the same administrator's key, laid as the newest copy. Oracle: its
    /// anchor (another recovery key) differs from the project's file; nothing
    /// is put back.
    #[test]
    fn a_copy_of_another_project_s_vault_is_refused_and_nothing_is_put_back() {
        let (_at, project, theirs, key) = a_project_s_vault();
        let mut anchor = anchor_now(&project).expect("an anchor");
        anchor.founder = Some("SHA256:another-project-s-first-administrator".to_owned());
        let foreign = another_project_s(&key, &anchor, None);
        std::fs::write(copy(&project, 1), &foreign).expect("laid as the newest");
        let vault = vault_of(&project);
        assert!(held(&project).expect("refused").contains("lacks theirs"));
        let why = restored(&project, false, &theirs).expect_err("refused");
        assert!(
            why.contains(&format!(
                "{} is another project's vault -- another first administrator, or another \
                 recovery key -- and nothing was put back: {} keeps the vault as it is and lets \
                 that copy go",
                copy(&project, 1).display(),
                accept_of(&project)
            )) && why.contains("the first administrator"),
            "{why}"
        );
        assert_eq!(vault_of(&project), vault);
        // One no key of this project's opens: refused alike.
        let stranger = PrivateKey::generate().expect("a key");
        let sealed_to_another =
            another_project_s(&stranger, &anchor_now(&project).expect("an anchor"), None);
        std::fs::write(copy(&project, 1), &sealed_to_another).expect("laid");
        std::fs::write(copy(&project, 2), &foreign).expect("laid");
        let mut guard = Guard::taken(&project).expect("taken");
        let refused = put_back(
            &mut guard,
            &Standing::Older {
                copy: copy(&project, 1),
                apart: project::Apart::default(),
                there: true,
            },
            &key,
        )
        .expect_err("refused");
        let why = atomos_error::said(refused.as_ref());
        assert!(
            why.contains(&format!(
                "{} does not open with your administrator key, and nothing was put back: it is \
                 another project's vault, or this one's sealed to administrators you are not \
                 among now; where it is another project's, {} keeps the vault as it is and lets \
                 that copy go",
                copy(&project, 1).display(),
                accept_of(&project)
            )),
            "{why}"
        );
        assert_eq!(vault_of(&project), vault);
    }

    /// Technique: partition of the anchor -- this project's first
    /// administrator, an administrator the project's file no longer admits
    /// (a folder put back after `atomos admin add`), and another recovery
    /// key of the same generation or a later one. Oracle: the refusal names
    /// the project's file to put back, never the copy to take away.
    #[test]
    fn a_copy_from_after_a_change_of_administrators_asks_for_the_project_s_file() {
        let (_at, project, theirs, key) = a_project_s_vault();
        let mut anchor = anchor_now(&project).expect("an anchor");
        anchor
            .administrators
            .insert("SHA256:admitted-before-the-put-back".to_owned());
        std::fs::write(copy(&project, 1), another_project_s(&key, &anchor, None)).expect("laid");
        let vault = vault_of(&project);
        let why = restored(&project, false, &theirs).expect_err("refused");
        assert!(
            why.contains(&format!(
                "{} is this project's vault from after a change of its administrators, which \
                 the project's file was put back from, and nothing was put back: put back the \
                 project's file that admits whom the copy keeps, then restore again",
                copy(&project, 1).display()
            )) && why.contains("SHA256:admitted-before-the-put-back"),
            "{why}"
        );
        assert_eq!(vault_of(&project), vault);
        let now = anchor_now(&project).expect("an anchor");
        let recovered = |key: &str, at: usize| project::Anchor {
            recovery: Some((key.to_owned(), at)),
            ..now.clone()
        };
        for (kept, said, same) in [
            (recovered("SHA256:r1", 1), recovered("SHA256:r1", 1), true),
            (recovered("SHA256:r1", 1), recovered("SHA256:r2", 2), true),
            (recovered("SHA256:r1", 1), recovered("SHA256:r2", 1), false),
            (recovered("SHA256:r1", 1), now.clone(), true),
        ] {
            assert_eq!(
                super::super::written::of_this_project(Some(&kept), &said),
                same,
                "{kept:?} against {said:?}"
            );
        }
        assert!(!super::super::written::of_this_project(None, &now));
    }

    /// The seed of a register, `byte` throughout, put into the vault beside
    /// `project` through its guard, opened with `key`.
    fn seeded(project: &Path, key: &PrivateKey, byte: u8) {
        let mut guard = Guard::taken(project).expect("taken");
        let mut vault = guard.opened_with(key).expect("it opens");
        vault
            .put_generated(
                crate::register::SEED,
                &atomos_secret::Buffer::from(&[byte; atomos_secret::KEY][..]),
            )
            .expect("put");
        guard.write(&vault).expect("written");
    }

    /// The register beside `project` kept with the seed `byte` throughout:
    /// the verifier of its checkpoint key in its directory.
    fn registered(project: &Path, byte: u8) {
        let seed = atomos_secret::Key::new(Box::new([byte; atomos_secret::KEY]));
        let signer = atomos_ledger::key::Composite::new(
            &atomos_register::checkpoint::origin("office"),
            &seed,
        )
        .expect("a key");
        let verifier = atomos_ledger::key::Verifier::of(&signer)
            .expect("its verifier")
            .write();
        let root = crate::register::directory(project);
        std::fs::create_dir_all(&root).expect("its directory");
        std::fs::write(
            root.join(crate::register::VERIFIER),
            format!("{verifier}\n"),
        )
        .expect("kept");
    }

    /// Verifies: REQ-VAULT-359, the brief's "a foreign project's copy is
    /// refused", by the project's own identity (the coordinator's ruling of
    /// 2026-12-31 on the block's review). Technique: fault injection -- two
    /// projects of one first administrator, neither with a recovery key, so
    /// that their anchors are alike; the other's vault laid as the newest
    /// copy, the register's seed held by the register beside the project, by
    /// the vault alone, or by neither. Oracle: refused naming another
    /// register, nothing put back; the copy of this project's own register
    /// put back.
    #[test]
    fn a_copy_of_a_project_of_the_same_founder_is_refused_by_its_register_s_seed() {
        let (_at, project, theirs, key) = a_project_s_vault();
        let alike = anchor_now(&project).expect("an anchor");
        assert_eq!(alike.recovery, None, "no recovery key");
        let refused = |project: &Path| {
            let vault = vault_of(project);
            let why = restored(project, false, &theirs).expect_err("refused");
            assert!(
                why.contains(&format!(
                    "{} is another project's vault -- the seed of another register than this \
                     project's -- and nothing was put back: {} keeps the vault as it is and lets \
                     that copy go",
                    copy(project, 1).display(),
                    accept_of(project)
                )),
                "{why}"
            );
            assert_eq!(vault_of(project), vault, "nothing put back");
        };
        // The register beside the project kept with a seed of its own.
        seeded(&project, &key, 1);
        registered(&project, 1);
        std::fs::write(copy(&project, 1), another_project_s(&key, &alike, Some(2))).expect("laid");
        refused(&project);
        // No register beside it: the seed its vault keeps.
        std::fs::remove_dir_all(crate::register::directory(&project)).expect("taken");
        refused(&project);
        // The same seed, the copy this project's own: put back.
        std::fs::write(copy(&project, 1), another_project_s(&key, &alike, Some(1))).expect("laid");
        restored(&project, false, &theirs).expect("restored");
        assert!(the_project_s(&project, &key).holds("theirs"));

        // A vault that keeps no seed, of a project that keeps no register:
        // a copy that keeps one is another's.
        let (_there, fresh, theirs, key) = a_project_s_vault();
        std::fs::write(copy(&fresh, 1), another_project_s(&key, &alike, Some(2))).expect("laid");
        let why = restored(&fresh, false, &theirs).expect_err("refused");
        assert!(why.contains("the seed of another register"), "{why}");
        // Its register beside it kept with that seed: its own.
        registered(&fresh, 2);
        restored(&fresh, false, &theirs).expect("restored");
        // A verifier that cannot be read is said, never taken for none.
        std::fs::write(copy(&fresh, 1), another_project_s(&key, &alike, Some(2))).expect("laid");
        std::fs::remove_file(beside(&fresh)).expect("gone");
        let verifier = crate::register::directory(&fresh).join(crate::register::VERIFIER);
        std::fs::remove_file(&verifier).expect("taken");
        std::fs::create_dir(&verifier).expect("a directory in its place");
        let why = restored(&fresh, false, &theirs).expect_err("unread");
        assert!(
            why.contains(&format!(
                "reading {}, the register's verifier",
                verifier.display()
            )),
            "{why}"
        );
    }

    /// Technique: fault injection -- the race the review named: the copies
    /// read without the lock, an entry deleted through the guard by another
    /// command, then the vault read. Oracle: what reads as lacking without
    /// the lock is judged again under it and found in step.
    #[test]
    fn a_write_between_the_two_reads_without_the_lock_is_judged_again_under_it() {
        let (_at, project, _theirs, key) = a_project_s_vault();
        put(&project, &key, "x", "1").expect("written");
        let read_first = Written::read(&beside(&project)).expect("read");
        let mut guard = Guard::taken(&project).expect("taken");
        let mut vault = guard.opened_with(&key).expect("it opens");
        assert!(vault.remove("x"));
        guard.write(&vault).expect("written meanwhile");
        drop(guard);
        let now = vault_of(&project);
        assert!(matches!(
            read_first.standing(&project, Some(&now)).expect("judged"),
            Standing::Lacking { .. }
        ));
        judged(&project, (read_first, Some(now))).expect("in step under the lock");
    }

    /// Verifies: REQ-VAULT-359, the refusal's other way out (the
    /// coordinator's ruling of 2026-12-31 on the block's review: a command,
    /// no deletion by hand). Technique: state transition -- a vault put back
    /// on purpose, rehearsed, then accepted. Oracle: nothing written by the
    /// rehearsal; then in step, the last one kept as the older copy, byte
    /// for byte, and the next write kept as the newest.
    #[test]
    fn a_vault_put_back_on_purpose_is_accepted_and_the_last_one_kept_as_older() {
        let (_at, project, _theirs, key) = a_project_s_vault();
        let before = vault_of(&project);
        put(&project, &key, "wifi", "x").expect("written");
        let last = vault_of(&project);
        std::fs::write(beside(&project), &before).expect("put back on purpose");
        assert!(
            held(&project)
                .is_some_and(|said| said.ends_with(&kept_as_it_is(&project, "it as it is")))
        );
        accepted(&project, true).expect("rehearsed");
        assert_eq!(copies(&project), [last.clone(), before.clone()]);
        assert!(held(&project).is_some());
        accepted(&project, false).expect("accepted");
        assert_eq!(copies(&project), [before.clone(), last]);
        assert_eq!(held(&project), None);
        // In step: nothing to accept, nothing written.
        accepted(&project, false).expect("nothing to accept");
        put(&project, &key, "tsig", "zone again").expect("written");
        assert_eq!(copies(&project)[0], vault_of(&project));
    }

    /// Technique: partition of the copies `atomos vault accept` moves --
    /// one that is the vault already, one that is no vault, the one past the
    /// last three, a vault that is no vault. Oracle: each kept one place
    /// back or let go, by where it was; the vault that is no vault refused.
    #[test]
    fn accepting_keeps_each_copy_one_place_back_and_lets_go_what_is_no_vault() {
        let (_at, project, _theirs, key) = a_project_s_vault();
        for (name, value) in [("a", "1"), ("b", "2")] {
            put(&project, &key, name, value).expect("written");
        }
        let kept = copies(&project);
        // A vault none of the copies is, sealed and not written.
        let made = {
            let guard = Guard::taken(&project).expect("taken");
            let mut vault = guard.opened_with(&key).expect("it opens");
            vault.put("c", &secret("3")).expect("put");
            guard.prepared(&vault).expect("sealed").text().to_owned()
        };
        // The vault the third: kept the newest, the two before it one place
        // back, none let go but itself.
        std::fs::write(beside(&project), &kept[2]).expect("put back");
        let written = Written::read(&beside(&project)).expect("read");
        let accepting = written
            .accepting(&project, Some(&kept[2]))
            .expect("accepting");
        assert!(!accepting.in_step && accepting.there);
        assert_eq!(accepting.kept, [copy(&project, 2), copy(&project, 3)]);
        assert_eq!(accepting.let_go, Vec::<PathBuf>::new());
        std::fs::write(copy(&project, 2), "not a vault\n").expect("damaged");
        let damaged = Written::read(&beside(&project)).expect("read");
        let accepting = damaged
            .accepting(&project, Some(&kept[2]))
            .expect("accepting");
        assert_eq!(accepting.kept, [copy(&project, 2)]);
        assert_eq!(accepting.let_go, [copy(&project, 2)]);
        // A vault none of them is: the oldest let go past the last three.
        let accepting = written.accepting(&project, Some(&made)).expect("accepting");
        assert_eq!(accepting.kept, [copy(&project, 2), copy(&project, 3)]);
        assert_eq!(accepting.let_go, [copy(&project, 3)]);
        let refused = written
            .accepting(&project, Some("not a vault\n"))
            .expect_err("no vault");
        let why = atomos_error::said(refused.as_ref());
        assert!(
            why.contains(&format!("reading {}", beside(&project).display())),
            "{why}"
        );
    }

    /// Verifies: REQ-VAULT-359. Technique: fault-injection -- the brief's "a
    /// power cut between copy and witness at each step": each state a cut
    /// leaves -- the copy written and the vault not (as a write of several
    /// files whose journal was lost leaves it), the vault and the copy and no
    /// witness, the vault and no copy. Oracle: each said with its way out or in
    /// step, and the machine's vault, once built, the one first made.
    #[test]
    fn a_power_cut_between_the_copy_and_the_witness_at_each_step_loses_no_vault() {
        let (_at, project, theirs, _key) = a_project_s_vault();
        let before = vault_of(&project);
        let first =
            of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"])).expect("made");
        let built = vault_of(&project);
        let witnessed = project
            .with_extension("keys")
            .join("gw")
            .join(MACHINE_VAULT_KEPT);
        let built_again = |project: &Path| {
            witnessed_as_kept(&as_read(project), "gw", &theirs).expect("held");
            let kept =
                of_the_machine(&as_read(project), &theirs, "gw", &wanted(&["tsig"])).expect("kept");
            assert_eq!(identity_of(&kept), identity_of(&first));
            assert!(witnessed.is_file(), "its witness written");
        };
        // The copy written, the vault and the witness not.
        std::fs::write(beside(&project), &before).expect("as before");
        std::fs::remove_file(&witnessed).expect("no witness yet");
        assert!(
            held(&project).is_some_and(|said| said.contains("wrote before the last one")),
            "said"
        );
        restored(&project, false, &theirs).expect("restored");
        assert_eq!(vault_of(&project), built);
        built_again(&project);
        // The copy and the vault written, the witness not.
        std::fs::remove_file(&witnessed).expect("no witness yet");
        assert_eq!(held(&project), None);
        built_again(&project);
        // The vault written, its copy not: the newest copy the one before.
        std::fs::remove_file(&witnessed).expect("no witness yet");
        std::fs::write(copy(&project, 1), &before).expect("the copy before");
        std::fs::remove_file(copy(&project, 2)).expect("one copy");
        assert_eq!(held(&project), None, "it holds all the copy holds");
        built_again(&project);
    }

    /// Technique: state transition -- the vault taken away where copies
    /// are kept. Oracle: said, no vault made in its place, the newest put
    /// back whole.
    #[test]
    fn a_vault_gone_where_copies_are_kept_is_said_and_put_back_whole() {
        let (_at, project, theirs, key) = a_project_s_vault();
        let kept = vault_of(&project);
        std::fs::remove_file(beside(&project)).expect("gone");
        assert_eq!(
            held(&project).expect("refused"),
            format!(
                "{} is not there, and {} keeps the vault this computer wrote last: {} puts it \
                 back (`--dry-run` says what comes back), or, where it was taken away to start \
                 anew, {}",
                beside(&project).display(),
                copy(&project, 1).display(),
                restore_of(&project),
                kept_as_it_is(&project, "that there is none")
            )
        );
        let made = project::Vault::create(&[key.public().expect("public")]).expect("a vault");
        let refused = Guard::taken(&project)
            .expect("taken")
            .write_anew(&made)
            .expect_err("no vault made over what was");
        let why = atomos_error::said(refused.as_ref());
        assert!(why.contains("is not there"), "{why}");
        restored(&project, false, &theirs).expect("restored");
        assert_eq!(vault_of(&project), kept);
    }

    /// Verifies: REQ-VAULT-359, a vault taken away to start anew, settled by
    /// a command. Technique: state transition -- the vault taken away,
    /// accepted as none, a vault made anew. Oracle: that there is none kept
    /// as the last written, the last vault kept as older; then nothing to
    /// restore, a vault made anew, and it alone kept.
    #[test]
    fn a_vault_taken_away_to_start_anew_is_accepted_as_none() {
        let (_at, project, theirs, key) = a_project_s_vault();
        let kept = vault_of(&project);
        std::fs::remove_file(beside(&project)).expect("taken away");
        accepted(&project, false).expect("accepted");
        assert_eq!(copies(&project), [String::new(), kept]);
        assert_eq!(held(&project), None);
        restored(&project, false, &theirs).expect("nothing to restore");
        assert!(!beside(&project).exists());
        accepted(&project, false).expect("nothing to accept");
        let made = project::Vault::create(&[key.public().expect("public")]).expect("a vault");
        Guard::taken(&project)
            .expect("taken")
            .write_anew(&made)
            .expect("made anew");
        assert_eq!(copies(&project), [vault_of(&project)]);
    }

    /// Technique: state transition -- a founding taken back. Oracle: the
    /// copies as the lock found them, none.
    #[test]
    fn a_founding_taken_back_takes_its_copy_back() {
        let at = tempfile::tempdir().expect("a directory");
        let project = at.path().join("atomos.project.yaml");
        a_project_s_file(&project);
        let key = PrivateKey::generate().expect("a key");
        let made = project::Vault::create(&[key.public().expect("public")]).expect("a vault");
        let mut guard = Guard::taken(&project).expect("taken");
        guard.write_anew(&made).expect("written");
        assert_eq!(copies(&project).len(), 1);
        guard.taken_back().expect("taken back");
        assert!(copies(&project).is_empty() && !beside(&project).exists());
    }

    /// Technique: fault injection -- a directory where the vault or a copy
    /// is, a copy that is no vault, a vault that is no vault. Oracle: each
    /// said by its file, never taken for one in step.
    #[test]
    fn a_vault_or_a_copy_that_cannot_be_read_is_said() {
        let (_at, project, theirs, key) = a_project_s_vault();
        put(&project, &key, "a", "1").expect("written");
        let vault = vault_of(&project);
        std::fs::remove_file(copy(&project, 2)).expect("taken");
        std::fs::create_dir(copy(&project, 2)).expect("a directory in its place");
        let unread = Written::read(&beside(&project)).expect_err("unread");
        let why = atomos_error::said(unread.as_ref());
        assert!(
            why.contains(&format!("reading {}", copy(&project, 2).display())),
            "{why}"
        );
        std::fs::remove_dir(copy(&project, 2)).expect("taken");
        std::fs::write(copy(&project, 1), "not a vault\n").expect("damaged");
        for said in [
            held(&project).expect("said"),
            restored(&project, true, &theirs).expect_err("said"),
        ] {
            assert!(
                said.contains(&format!("reading {}", copy(&project, 1).display())),
                "{said}"
            );
        }
        std::fs::write(copy(&project, 1), &vault).expect("as written");
        std::fs::write(beside(&project), "atomos project vault\nnot a line\n").expect("damaged");
        assert!(
            held(&project).is_some_and(
                |said| said.contains(&format!("reading {}", beside(&project).display()))
            ),
            "said"
        );
        std::fs::remove_file(beside(&project)).expect("taken");
        std::fs::create_dir(beside(&project)).expect("a directory in its place");
        for said in [
            held(&project).expect("said"),
            restored(&project, true, &theirs).expect_err("said"),
        ] {
            assert!(
                said.contains(&format!("reading {}", beside(&project).display())),
                "{said}"
            );
        }
    }

    /// Technique: partition -- a guard with no copy, and a vault in step.
    /// Oracle: nothing put back, nothing written.
    #[test]
    fn nothing_is_put_back_where_nothing_is_kept_or_the_vault_is_in_step() {
        let (_at, project, _theirs, key) = a_project_s_vault();
        let vault = vault_of(&project);
        let mut guard = Guard::taken(&project).expect("taken");
        put_back(&mut guard, &Standing::InStep, &key).expect("nothing");
        assert_eq!(vault_of(&project), vault);
        drop(guard);
        std::fs::remove_file(copy(&project, 1)).expect("no copy");
        let mut guard = Guard::taken(&project).expect("taken");
        put_back(&mut guard, &Standing::InStep, &key).expect("nothing");
        assert_eq!(vault_of(&project), vault);
        assert_eq!(
            Written::read(&beside(&project))
                .expect("read")
                .standing(&project, Some(&vault))
                .expect("read"),
            Standing::InStep
        );
    }
}
