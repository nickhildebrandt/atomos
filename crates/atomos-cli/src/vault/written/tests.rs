// SPDX-License-Identifier: Apache-2.0

//! The vaults this computer wrote last, kept beside the machines'
//! witnesses, the keys its writes took out of the vault, and the project's
//! vault held to the newest of them (realuse-r21-1, the coordinator's ruling
//! of 2026-12-31; putbackremoved and acceptnamed, 2027-01-01).

use std::path::{Path, PathBuf};

use atomos_vault::administrator::PrivateKey;
use atomos_vault::project;

use super::super::tests::{
    a_project_s_file, a_project_s_vault, another_computer, as_read, identity_of, secret,
    the_project_s, wanted,
};
use super::super::{
    Asking, Guard, Kept, MACHINE_VAULT_KEPT, anchor_now, beside, of_the_machine, witnessed_as_kept,
};
use super::{
    Ask, KEPT, Standing, Written, accept, accept_asking, held_to_written, judged, put_back,
    restore, restore_asking,
};
use crate::command_line::arguments::Rehearsal;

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
fn restored(project: &Path, dry_run: bool, asking: &Asking) -> Result<(), String> {
    restore(
        project,
        Rehearsal { dry_run },
        asking,
        &atomos_output::Output::new(false),
    )
    .map_err(|refused| atomos_error::said(refused.as_ref()))
}

/// `atomos vault restore` of `project`, rehearsed where `dry_run` says,
/// asking `asking` for the passphrase and `ask` for a word typed: what it
/// said.
fn restored_asking(
    project: &Path,
    dry_run: bool,
    asking: &Asking,
    ask: Ask<'_>,
) -> Result<String, String> {
    let (output, kept) = atomos_output::Output::kept(false);
    restore_asking(project, Rehearsal { dry_run }, (asking, &output), ask)
        .map(|()| kept.answered())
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

/// Who holds the keys taken out, where a write takes none out: asked of
/// nobody.
fn nobody() -> Result<super::Taking, anyhow::Error> {
    panic!("who held a key is read only where a write takes a key out")
}

/// `atomos vault accept` of `project`, rehearsed where `dry_run` says,
/// asking nothing: as with no terminal, where no key is given back.
fn accepted(project: &Path, dry_run: bool) -> Result<(), String> {
    accept(
        project,
        Rehearsal { dry_run },
        false,
        &atomos_output::Output::new(false),
    )
    .map_err(|refused| atomos_error::said(refused.as_ref()))
}

/// `atomos vault accept` of `project`, rehearsed where `dry_run` says,
/// under `--yes` where `yes` says, each question answered as `ask`
/// answers it: what it said, or why it refused.
fn accepted_asking(
    project: &Path,
    (dry_run, yes): (bool, bool),
    ask: Ask<'_>,
) -> Result<String, String> {
    let (output, kept) = atomos_output::Output::kept(false);
    accept_asking(project, (Rehearsal { dry_run }, yes), &output, ask)
        .map(|()| kept.answered())
        .map_err(|refused| atomos_error::said(refused.as_ref()))
}

/// The person at the terminal typing `line` to each question, read as
/// `atomos_tui` reads it -- down a pipe in place of the terminal -- and
/// each question kept in `asked`, with the word it asks for.
fn typing<'a>(
    line: &'a str,
    asked: &'a std::sync::Mutex<Vec<(String, String)>>,
) -> impl Fn(&str, &str) -> Result<bool, atomos_tui::Error> + 'a {
    move |question, word| {
        use std::io::Write as _;
        use std::os::fd::AsFd as _;

        asked
            .lock()
            .expect("not poisoned")
            .push((question.to_owned(), word.to_owned()));
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        writer.write_all(line.as_bytes()).expect("typed");
        drop(writer);
        atomos_tui::confirm_from(question, word, reader.as_fd())
    }
}

/// The person at the terminal typing each word asked for, as
/// [`typing`] reads it.
fn typing_each_word(
    asked: &std::sync::Mutex<Vec<(String, String)>>,
) -> impl Fn(&str, &str) -> Result<bool, atomos_tui::Error> + '_ {
    move |question, word| typing(&format!("{word}\n"), asked)(question, word)
}

/// The person at the terminal typing the record's word `record` where it
/// is asked for, and `line` for every other, as [`typing`] reads it.
fn typing_the_record_then<'a>(
    record: &'a str,
    line: &'a str,
    asked: &'a std::sync::Mutex<Vec<(String, String)>>,
) -> impl Fn(&str, &str) -> Result<bool, atomos_tui::Error> + 'a {
    move |question, word| {
        let typed = if word == record {
            format!("{record}\n")
        } else {
            line.to_owned()
        };
        typing(&typed, asked)(question, word)
    }
}

/// Nobody at a terminal: what `atomos_tui` answers there.
fn no_terminal(question: &str, _word: &str) -> Result<bool, atomos_tui::Error> {
    Err(atomos_tui::Error::Unattended(question.to_owned()))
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
    // The newest written again changes no copy, and takes no key out.
    let kept = Written::read(&beside(&project)).expect("read");
    assert_eq!(
        kept.keeping(&written[0], Some(&written[0]), nobody)
            .expect("kept"),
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
    let keeping = written
        .keeping(&text, Some(&vault_of(&project)), nobody)
        .expect("kept");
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
    // Rehearsed: nothing asked -- nobody is there and no key held --
    // nothing written.
    restored(&project, true, &Asking::new(true)).expect("rehearsed");
    assert_eq!(vault_of(&project), before);
    restored(&project, false, &theirs).expect("restored");
    assert_eq!(vault_of(&project), built, "as it was sealed");
    assert_eq!(copies(&project), [built.clone(), before]);
    let kept = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"])).expect("kept");
    assert_eq!(kept.kept, Kept::Unchanged);
    assert_eq!(identity_of(&kept), identity_of(&first));
    // In step: nothing to restore, nothing asked.
    restored(&project, false, &Asking::new(true)).expect("nothing to restore");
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
    restored(&project, true, &Asking::new(true)).expect("rehearsed");
    assert_eq!(vault_of(&project), brought, "nothing merged");
    restored(&project, false, &theirs).expect("restored");
    let both = the_project_s(&project, &key);
    assert_eq!(
        both.get("wifi").expect("its own").expose_secret(),
        b"set there"
    );
    assert_eq!(held(&project), None);
    assert_eq!(copies(&project)[0], vault_of(&project));
    let kept = of_the_machine(&as_read(&project), &theirs, "gw", &wanted(&["tsig"])).expect("kept");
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
/// (a folder put back after `atomos admin add`), another recovery key of
/// the same generation or a later one, and the first administrator
/// removed since. Oracle: the refusal names the project's file to put
/// back, never the copy to take away; another first administrator, or
/// an owner the file does not name, is another project's. Breaker: the
/// readmitted vault's standing in place of the anchor took another
/// project's copy for this one's (the last rows).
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
            super::of_this_project(Some(&kept), &said),
            same,
            "{kept:?} against {said:?}"
        );
    }
    assert!(!super::of_this_project(None, &now));
    // The first administrator removed since: the copy names another or
    // none, and this project's file, put back from before the removal,
    // names every owner the copy keeps (joinread, section 1, finding 3).
    let owned = |founder: Option<&str>, owners: &[&str]| project::Anchor {
        founder: founder.map(str::to_owned),
        administrators: owners.iter().map(|owner| (*owner).to_owned()).collect(),
        ..now.clone()
    };
    let reverted = owned(Some("SHA256:ada"), &["SHA256:ada", "SHA256:carl"]);
    for (kept, same) in [
        (owned(None, &["SHA256:carl"]), true),
        (owned(Some("SHA256:ada"), &["SHA256:ada"]), true),
        (owned(Some("SHA256:carl"), &["SHA256:carl"]), true),
        (owned(Some("SHA256:eve"), &["SHA256:eve"]), false),
        (owned(None, &["SHA256:carl", "SHA256:eve"]), false),
        (owned(None, &[]), false),
    ] {
        assert_eq!(
            super::of_this_project(Some(&kept), &reverted),
            same,
            "{kept:?} against {reverted:?}"
        );
    }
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
    let signer =
        atomos_ledger::key::Composite::new(&atomos_register::checkpoint::origin("office"), &seed)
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
        held(&project).is_some_and(|said| said.ends_with(&kept_as_it_is(&project, "it as it is")))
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
    assert!(taken_out_file(&project).is_file(), "written with its copy");
    guard.taken_back().expect("taken back");
    assert!(copies(&project).is_empty() && !beside(&project).exists());
    assert!(!taken_out_file(&project).exists(), "taken back with it");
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
        held(&project)
            .is_some_and(|said| said.contains(&format!("reading {}", beside(&project).display()))),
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

/// `others` admitted to the vault beside `project` by a write here,
/// opened with `key`.
fn admitted_here(project: &Path, key: &PrivateKey, others: &[&PrivateKey]) {
    let mut guard = Guard::taken(project).expect("taken");
    let mut vault = guard.opened_with(key).expect("it opens");
    for other in others {
        vault
            .admit(&other.public().expect("public"))
            .expect("admitted");
    }
    guard.write(&vault).expect("written");
}

/// The vault beside `project` sealed anew by a write here, opened with
/// `key`, to `key` alone: every other key it was sealed to taken out.
fn removed_here(project: &Path, key: &PrivateKey) {
    let mut guard = Guard::taken(project).expect("taken");
    let vault = guard.opened_with(key).expect("it opens");
    let rekeyed = vault
        .rekeyed(&[key.public().expect("public")])
        .expect("sealed anew");
    guard.write(&rekeyed).expect("written");
}

/// Where the keys taken out of the vault beside `project` are kept.
fn taken_out_file(project: &Path) -> PathBuf {
    copy(project, 1).with_extension("taken-out")
}

/// The rows of the keys taken out beside `project`, each its
/// fingerprint, its holder and by whom, a tab between -- its day, which
/// is read as today (or yesterday, where a test ran past midnight),
/// left out: none where none are. Its closing line read with it.
fn taken_out(project: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(taken_out_file(project)).expect("the record");
    let keys = super::record_in(&text).expect("a record in its form");
    let today = atomos_vault::administrator::Day::today();
    keys.into_iter()
        .map(|(fingerprint, removal)| {
            match removal.removed {
                Some(day) => {
                    assert!(day == today || day.days_later(1) == today, "{removal:?}");
                    format!("{fingerprint}\t{}\t{}", removal.holder, removal.by)
                }
                // Written anew from a copy kept: when and by whom not known.
                None => format!("{fingerprint}\t{}\t{}\tno day", removal.holder, removal.by),
            }
        })
        .collect()
}

/// The record of the keys taken out holding `rows`, each a fingerprint,
/// a holder, a day and by whom.
fn record_holding(rows: &[(&str, &str, &str, &str)]) -> String {
    let keys = rows
        .iter()
        .map(|(fingerprint, holder, removed, by)| {
            (
                (*fingerprint).to_owned(),
                super::Removal {
                    holder: (*holder).to_owned(),
                    removed: (!removed.is_empty()).then(|| removed.parse().expect("a day")),
                    by: (*by).to_owned(),
                },
            )
        })
        .collect();
    super::record_of(&keys).expect("written")
}

/// The fingerprint of `key`, as the vault names its recipients.
fn fingerprint(key: &PrivateKey) -> String {
    key.public().expect("public").fingerprint()
}

/// The vault beside `project` sealed to `keys` again, each said, taken
/// out here -- `them` where more than one -- refused in the words a
/// refusal has to its ways out.
fn sealed_again(project: &Path, keys: &str, them: bool) -> String {
    format!(
        "{} is sealed to {keys}, which a write on this computer took out of it ({} keeps \
         that): it was sealed to {} again -- by a revert or a copy put back, or by an \
         admission made on another computer, which this computer cannot tell apart --",
        beside(project).display(),
        taken_out_file(project).display(),
        if them { "them" } else { "it" }
    )
}

/// The refusal of the vault beside `project` sealed again to `keys`
/// taken out here, where the vault this computer wrote last is kept.
fn readmitted(project: &Path, keys: &str, them: bool) -> String {
    let (were, it) = if them {
        ("they were", "them")
    } else {
        ("it was", "it")
    };
    format!(
        "{} and {} puts the vault this computer wrote last, which {} keeps, back in its \
         place (`--dry-run` says what comes back), or, where {were} admitted again on \
         purpose, {} gives {it} the vault back, once {} typed at a terminal, the last one \
         kept as an older copy",
        sealed_again(project, keys, them),
        restore_of(project),
        copy(project, 1).display(),
        accept_of(project),
        if them {
            "each holder's name is"
        } else {
            "its holder's name is"
        }
    )
}

/// Verifies: REQ-VAULT-368; decision 0057 ("leaving rotates what the leaver
/// could read") and decision 0096 as amended 2027-01-01 (realuse-r35-2).
/// Technique: state transition over the guarded writes since a key was
/// taken out here -- none, and one more than [`KEPT`] -- the vault of
/// before the removal put back after each. Oracle: the key's fingerprint on
/// the record, in the clear, for its owner alone; the one refusal after
/// either, and nothing written under it. Breakers: without the record, the
/// vault put back holds the names the newest copy holds and reads as in
/// step (the first row); a record that rotated with the copies would be
/// gone in the second. Escape: ESC-64.
#[test]
fn a_vault_put_back_with_a_key_taken_out_here_is_refused_however_much_is_written_after() {
    use std::os::unix::fs::PermissionsExt as _;

    let (_at, project, _theirs, key) = a_project_s_vault();
    let other = PrivateKey::generate().expect("a key");
    admitted_here(&project, &key, &[&other]);
    let sealed_to_both = vault_of(&project);
    assert_eq!(taken_out(&project), Vec::<String>::new(), "none taken out");
    removed_here(&project, &key);
    let row = format!("{}\t\t", fingerprint(&other));
    for writes in [0, KEPT + 1] {
        for at in 0..writes {
            put(&project, &key, &format!("after-{at}"), "x").expect("written");
        }
        let written = vault_of(&project);
        assert_eq!(
            taken_out(&project),
            std::slice::from_ref(&row),
            "after {writes} writes"
        );
        let mode = std::fs::metadata(taken_out_file(&project))
            .expect("the record")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "its owner's alone");
        std::fs::write(beside(&project), &sealed_to_both).expect("put back");
        let refused = readmitted(&project, &fingerprint(&other), false);
        assert_eq!(held(&project), Some(refused.clone()));
        let why = put(&project, &key, "late", "x").expect_err("refused");
        assert_eq!(why, format!("nothing is written: {refused}"));
        assert_eq!(vault_of(&project), sealed_to_both, "nothing written");
        assert_eq!(taken_out(&project), std::slice::from_ref(&row));
        std::fs::write(beside(&project), &written).expect("as written");
    }
    assert!(!copies(&project).contains(&sealed_to_both));
}

/// Verifies: the same. Technique: state transition -- two keys taken out
/// by one write, an entry deleted after, the vault of before put back,
/// rehearsed and restored. Oracle: both keys named; the rehearsal says
/// what comes back, what goes again and whom the vault is sealed to no
/// more; the vault this computer wrote last back, byte for byte, and
/// both keys still taken out, by the names they had.
#[test]
fn a_removal_put_back_is_restored_whole_and_its_keys_stay_taken_out() {
    let (_at, project, theirs, key) = a_project_s_vault();
    let [first, second] = [(); 2].map(|()| PrivateKey::generate().expect("a key"));
    admitted_here(&project, &key, &[&first, &second]);
    put(&project, &key, "shared", "x").expect("written");
    let sealed_to_all = vault_of(&project);
    removed_here(&project, &key);
    let mut guard = Guard::taken(&project).expect("taken");
    let mut vault = guard.opened_with(&key).expect("it opens");
    assert!(vault.remove("shared"));
    guard.write(&vault).expect("written");
    drop(guard);
    let written = vault_of(&project);
    std::fs::write(beside(&project), &sealed_to_all).expect("put back");
    let mut both = [fingerprint(&first), fingerprint(&second)];
    both.sort();
    let keys = format!("{} and {}", both[0], both[1]);
    assert_eq!(held(&project), Some(readmitted(&project, &keys, true)));
    let (output, kept) = atomos_output::Output::kept(false);
    restore(
        &project,
        Rehearsal { dry_run: true },
        &Asking::new(true),
        &output,
    )
    .expect("rehearsed");
    // A summary frames and wraps its values: read as its words.
    let words = kept.answered();
    let framed = words.split_whitespace().filter(|word| word.is_ascii());
    let rehearsed = framed.collect::<Vec<_>>().join(" ");
    for row in [
        "Vault would be restored",
        "whole, as it was sealed",
        "Goes again",
        "shared",
        "Sealed no more to",
        &both[0],
        &both[1],
    ] {
        assert!(rehearsed.contains(row), "{row}: {rehearsed}");
    }
    assert_eq!(vault_of(&project), sealed_to_all, "nothing written");
    // Named when they were taken out, by a file that names them no
    // more, on a day and by whom the restore keeps.
    std::fs::write(
        taken_out_file(&project),
        record_holding(&[
            (both[0].as_str(), "first", "2026-12-30", "ada"),
            (both[1].as_str(), "second", "2026-12-31", ""),
        ]),
    )
    .expect("named");
    let record = std::fs::read_to_string(taken_out_file(&project)).expect("the record");
    restored(&project, false, &theirs).expect("restored");
    assert_eq!(vault_of(&project), written, "as it was sealed");
    assert_eq!(held(&project), None);
    assert_eq!(
        std::fs::read_to_string(taken_out_file(&project)).expect("the record"),
        record,
        "the names, the days and by whom kept"
    );
}

/// Verifies: the same, and its way out where the key was admitted
/// again on purpose. Technique: state transition -- the key taken out
/// here, admitted again on another computer, that vault brought here,
/// accepted rehearsed and for real, the key's fingerprint typed, as no
/// holder is named for it, and taken out here again. Oracle: refused as
/// a vault put back is, which this computer cannot tell apart; the
/// acceptance's summary names the key it gives the vault back and when
/// it was taken out; the record without it then, and with it after the
/// next removal.
#[test]
fn a_key_admitted_again_on_another_computer_is_given_the_vault_back_by_accept() {
    let (_at, project, _theirs, key) = a_project_s_vault();
    let other = PrivateKey::generate().expect("a key");
    admitted_here(&project, &key, &[&other]);
    removed_here(&project, &key);
    let (_there, elsewhere) = another_computer(&project);
    admitted_here(&elsewhere, &key, &[&other]);
    let admitted = vault_of(&elsewhere);
    std::fs::write(beside(&project), &admitted).expect("brought here");
    assert_eq!(
        held(&project),
        Some(readmitted(&project, &fingerprint(&other), false))
    );
    let typed = format!("{}\n", fingerprint(&other));
    let asked = std::sync::Mutex::new(Vec::new());
    for dry_run in [true, false] {
        let said =
            accepted_asking(&project, (dry_run, false), &typing(&typed, &asked)).expect("accepted");
        assert!(
            said.contains("Given the vault back")
                && said.contains(&fingerprint(&other))
                && said.contains("taken out here on"),
            "{said}"
        );
        assert_eq!(taken_out(&project).is_empty(), !dry_run, "{said}");
    }
    let asked = asked.into_inner().expect("not poisoned");
    assert_eq!(asked.len(), 1, "asked when it runs alone");
    assert_eq!(asked[0].1, fingerprint(&other));
    assert_eq!(held(&project), None);
    assert_eq!(copies(&project)[0], admitted);
    put(&project, &key, "after", "x").expect("written");
    removed_here(&project, &key);
    assert_eq!(
        taken_out(&project),
        [format!("{}\t\t", fingerprint(&other))]
    );
}

/// Verifies: "a fingerprint leaves it only when this computer writes an
/// admission of that same key again", and what the amended decision
/// 0096 says this computer does not find. Technique: partition -- the
/// key admitted again here; the removal written on another computer,
/// its vault brought here. Oracle: no key on the record here, and the
/// vault of before the removal put back judged by the copies alone, in
/// step.
#[test]
fn a_key_no_write_here_keeps_taken_out_is_on_no_record_here() {
    for again_here in [true, false] {
        let (_at, project, _theirs, key) = a_project_s_vault();
        let other = PrivateKey::generate().expect("a key");
        admitted_here(&project, &key, &[&other]);
        let sealed_to_both = vault_of(&project);
        let (_there, elsewhere) = another_computer(&project);
        let removing = if again_here { &project } else { &elsewhere };
        removed_here(removing, &key);
        assert_eq!(
            taken_out(removing),
            [format!("{}\t\t", fingerprint(&other))]
        );
        if again_here {
            admitted_here(&project, &key, &[&other]);
        } else {
            std::fs::write(beside(&project), vault_of(&elsewhere)).expect("brought");
            assert_eq!(held(&project), None, "every name the newest holds");
        }
        assert_eq!(taken_out(&project), Vec::<String>::new(), "none here");
        std::fs::write(beside(&project), &sealed_to_both).expect("put back");
        assert_eq!(held(&project), None);
    }
}

/// Verifies: the same. Technique: state transition -- the key taken
/// out, the vault taken away and accepted as none, the vault of before
/// laid back. Oracle: refused, the restore too, where this computer
/// keeps no vault it wrote to put back; the acceptance the one way out.
#[test]
fn a_vault_sealed_again_where_none_is_kept_is_given_back_by_accept_alone() {
    let (_at, project, theirs, key) = a_project_s_vault();
    let other = PrivateKey::generate().expect("a key");
    admitted_here(&project, &key, &[&other]);
    let sealed_to_both = vault_of(&project);
    removed_here(&project, &key);
    std::fs::remove_file(beside(&project)).expect("taken away");
    accepted(&project, false).expect("that there is none");
    std::fs::write(beside(&project), &sealed_to_both).expect("laid back");
    let said = format!(
        "{} and this computer keeps no vault it wrote to put back in its place: where it was \
         admitted again on purpose, {} gives it the vault back, once its holder's name is \
         typed at a terminal",
        sealed_again(&project, &fingerprint(&other), false),
        accept_of(&project)
    );
    assert_eq!(held(&project), Some(said.clone()));
    for dry_run in [true, false] {
        assert_eq!(restored(&project, dry_run, &theirs), Err(said.clone()));
    }
    assert_eq!(vault_of(&project), sealed_to_both, "nothing written");
    let typed = format!("{}\n", fingerprint(&other));
    let asked = std::sync::Mutex::new(Vec::new());
    accepted_asking(&project, (false, false), &typing(&typed, &asked)).expect("given back");
    assert_eq!(held(&project), None);
}

/// Technique: state transition -- a key taken out here, the vault taken
/// away and accepted as none, one made anew sealed to that key, and
/// that founding taken back. Oracle: a vault made anew sealed to it an
/// admission written here, the record without it; the record as the
/// lock found it after the take-back.
#[test]
fn a_founding_taken_back_puts_the_keys_taken_out_back_as_they_were() {
    let (_at, project, _theirs, key) = a_project_s_vault();
    let other = PrivateKey::generate().expect("a key");
    admitted_here(&project, &key, &[&other]);
    removed_here(&project, &key);
    let record = std::fs::read_to_string(taken_out_file(&project)).expect("the record");
    std::fs::remove_file(beside(&project)).expect("taken away");
    accepted(&project, false).expect("that there is none");
    let made = project::Vault::create(&[
        key.public().expect("public"),
        other.public().expect("public"),
    ])
    .expect("a vault");
    let mut guard = Guard::taken(&project).expect("taken");
    guard.write_anew(&made).expect("written");
    assert_eq!(
        taken_out(&project),
        Vec::<String>::new(),
        "admitted again here"
    );
    guard.taken_back().expect("taken back");
    assert_eq!(
        std::fs::read_to_string(taken_out_file(&project)).expect("the record"),
        record
    );
}

/// What an answer says, as its words: a summary frames and wraps its
/// values.
fn plain(said: &str) -> String {
    let words = said.split_whitespace().filter(|word| word.is_ascii());
    words.collect::<Vec<_>>().join(" ")
}

/// The ways out every refusal of a lost record of the keys taken out
/// beside `project` names last.
fn ways_out_of_a_lost_record(project: &Path) -> String {
    format!(
        "{} writes it anew from the copies kept once the word {} is typed at a terminal, \
         giving up every key it kept that no copy shows -- naming each key the vault is \
         sealed to that the vault this computer wrote last is not, which it gives the vault \
         back once its holder's name is typed",
        accept_of(project),
        record_word_of(project)
    )
}

/// The word typed to write the lost record of the keys taken out beside
/// `project` anew: its file's name.
fn record_word_of(project: &Path) -> String {
    let file = taken_out_file(project);
    file.file_name()
        .expect("a file")
        .to_string_lossy()
        .into_owned()
}

/// What accepting beside `project` does where the record of the keys
/// taken out is lost, written anew `rows` (`without a row`, or with the
/// keys the copies show).
fn record_written_anew(project: &Path, rows: &str) -> String {
    format!(
        "{} is lost, and accepting writes it anew {rows}: every other key a write here took \
         out is forgotten, and a vault sealed to one of them again is not found",
        taken_out_file(project).display()
    )
}

/// The refusal of an acceptance beside `project` with nobody at a
/// terminal, at the lost record of the keys taken out: the first question.
fn record_asked_with_no_terminal(project: &Path) -> String {
    format!(
        "there is no terminal to ask at, and {} is lost, and accepting writes it anew, which \
         the word {} typed at a terminal alone confirms, and nothing was accepted -- run {} at \
         a terminal",
        taken_out_file(project).display(),
        record_word_of(project),
        accept_of(project)
    )
}

/// The refusal of the record of the keys taken out beside `project`,
/// taken away.
fn record_gone(project: &Path) -> String {
    format!(
        "{} is not there, and this computer keeps the vault it wrote last beside it, with \
         which it is written: it names the keys a write here took out of the project's \
         vault, and without it a vault sealed to one again is not found -- it was taken \
         away, or this computer last wrote the vault with an atomos from before 2027-01-01, \
         which kept it only where a key was taken out -- and nothing is written until the \
         keys directory is put back from its backup, or {}",
        taken_out_file(project).display(),
        ways_out_of_a_lost_record(project)
    )
}

/// The refusal of the record of the keys taken out beside `project`,
/// damaged as `why` says.
fn record_damaged(project: &Path, why: &str) -> String {
    format!(
        "reading {}, the keys this computer took out of the project's vault, which atomos \
         alone writes: {why} -- it was changed by hand or damaged, and nothing is written \
         until the keys directory is put back from its backup, or {}",
        taken_out_file(project).display(),
        ways_out_of_a_lost_record(project)
    )
}

/// Verifies: the coordinator's addenda of 2027-01-01 to the brief
/// acceptnamed -- the record states how many rows it holds and a digest
/// over them, so that a file cut at a line's end is refused as damaged,
/// like one cut inside a line; its names are shown safely. Technique:
/// partition of the file -- as written, without a row, cut at a line's
/// end after its last row and after its first, cut inside a line, a row
/// taken out, a row changed, the form an atomos before 2027-01-01 wrote,
/// a line that is no row, a holder or a writer that is no
/// administrator's name (a control character, capitals), a day that is
/// none -- and of where it is: not there where copies are kept, or
/// where none is; and, written, a holder holding a tab. Oracle: each
/// read back as written, or lost for the reason said; the holder with a
/// tab refused, naming its column. Breakers: without the closing line,
/// the file cut at a line's end read as the rows before the cut; without
/// the copies' witness, a record taken away read as no key taken out
/// (cut 8); a row that would not write written as an empty line.
#[test]
fn a_record_of_the_keys_taken_out_reads_back_whole_and_is_lost_cut_or_changed() {
    use std::collections::BTreeMap;

    use super::{Loss, OLDER_PROSE, Record, TAKEN_OUT_PROSE, TakenOut, record_in};

    let text = record_holding(&[
        ("SHA256:a", "ada", "2026-12-30", "carl"),
        ("SHA256:n", "", "", ""),
        ("SHA256:r", crate::admin::RECOVERY, "2026-12-31", ""),
    ]);
    let keys = record_in(&text).expect("read back");
    assert_eq!(keys.len(), 3);
    assert_eq!(keys["SHA256:n"].removed, None, "a day not known");
    assert_eq!(
        super::record_of(&keys).expect("written"),
        text,
        "as written"
    );
    let mut parted = keys.clone();
    parted.insert(
        "SHA256:t".to_owned(),
        super::Removal {
            holder: "a\tda".to_owned(),
            removed: None,
            by: String::new(),
        },
    );
    assert_eq!(
        super::record_of(&parted).map_err(|error| error.to_string()),
        Err(
            "the column `holder` holds a tab or a line's end, which part columns and rows"
                .to_owned()
        ),
        "a holder that would part the row is refused, never written as two columns"
    );
    assert!(record_in(&record_holding(&[])).expect("read").is_empty());
    let damaged = |text: &str| match record_in(text) {
        Err(Loss::Damaged(why)) => why,
        other => panic!("{text:?}: {other:?}"),
    };
    let lines: Vec<&str> = text.lines().collect();
    let closing = lines[lines.len() - 1];
    for kept in [4, 2] {
        assert_eq!(
            damaged(&format!("{}\n", lines[..kept].join("\n"))),
            "it ends without its closing line: it was cut off at a line's end"
        );
    }
    for cut in [text.len() - 1, 40] {
        assert_eq!(
            damaged(&text[..cut]),
            "it ends inside a line: it was cut off"
        );
    }
    let taken = text.replacen(&format!("{}\n", lines[1]), "", 1);
    assert_eq!(
        damaged(&taken),
        "its closing line does not say the 2 rows it holds and their SHA-256: a row was \
         taken out, added or changed"
    );
    let changed = text.replace("2026-12-30", "2026-12-29");
    assert!(damaged(&changed).starts_with("its closing line does not say the 3 rows"));
    assert_eq!(
        record_in(&format!("{OLDER_PROSE}\nSHA256:a\tada\n")),
        Err(Loss::Older)
    );
    for (row, why) in [
        (
            "SHA256:a\tada",
            "line 2 has no column `removed`: write it, a tab before it",
        ),
        (
            "SHA256:a\tad\u{1b}[2Ja\t2026-12-30\t",
            "line 2 names nobody in the column `holder`: an administrator's name, `the \
             recovery key` or nothing",
        ),
        (
            "SHA256:a\tada\t2026-12-30\tCarl",
            "line 2 names nobody in the column `by`: an administrator's name, `the recovery \
             key` or nothing",
        ),
        (
            "SHA256:a\tada\tsoon\t",
            "line 2 has no day in the column `removed`",
        ),
    ] {
        assert_eq!(
            damaged(&format!("{TAKEN_OUT_PROSE}{row}\n{closing}\n")),
            why,
            "{row:?}"
        );
    }
    let away = TakenOut {
        path: PathBuf::from("taken-out"),
        text: None,
        unreadable: None,
    };
    assert_eq!(away.record(true), Record::Lost(Loss::Gone));
    assert_eq!(away.record(false), Record::Kept(BTreeMap::new()));
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Technique: property-based, over records of up to four keys --
    /// any fingerprint, holder, day and writer -- and any place one is
    /// cut at. Oracle: read back as written, whole; cut anywhere, lost
    /// as damaged, never read as fewer keys.
    #[test]
    fn a_record_cut_anywhere_is_lost_and_one_whole_reads_back(
        rows in proptest::collection::vec(
            (
                "[A-Za-z0-9+/]{1,12}",
                proptest::sample::select(vec!["", "ada", "carl-2", crate::admin::RECOVERY]),
                -1_i64..40_000,
                proptest::sample::select(vec!["", "ada", crate::admin::RECOVERY]),
            ),
            0..4,
        ),
        cut in proptest::num::usize::ANY,
    ) {
        let keys: std::collections::BTreeMap<String, super::Removal> = rows
            .iter()
            .map(|(fingerprint, holder, days, by)| {
                (
                    format!("SHA256:{fingerprint}"),
                    super::Removal {
                        holder: (*holder).to_owned(),
                        // -1: a day not known.
                        removed: (*days >= 0)
                            .then(|| atomos_vault::administrator::Day::at(days * 86_400)),
                        by: (*by).to_owned(),
                    },
                )
            })
            .collect();
        let text = super::record_of(&keys).expect("written");
        proptest::prop_assert_eq!(super::record_in(&text), Ok(keys));
        let at = cut % text.len();
        proptest::prop_assert!(
            matches!(super::record_in(&text[..at]), Err(super::Loss::Damaged(_))),
            "cut at {}", at
        );
    }
}

/// Verifies: the addenda -- a record taken away is said and refused
/// with the next step named, never read as no key taken out, and
/// `atomos vault accept` with the name typed is the one way out.
/// Technique: state transition -- a key taken out here, the record
/// taken away, the vault of before the removal put back (as a revert
/// puts it back, every name the newest holds in it), then accepted with
/// nobody at a terminal, under `--yes` rehearsed and run, with another
/// word typed for the record, the record's typed and another for the key,
/// and both words typed. Oracle: refused at a build's hold, at every write
/// and by the restore, naming the file and the ways out; the acceptance
/// asks for the record's name first, names the key the vault this
/// computer wrote last is not sealed to, and gives it back once both are
/// typed alone; nothing written before; the record written anew without a
/// row (no copy shows the key: its removal let them go). Breaker: the
/// record's absence read as no key taken out, as cut 8 read it, found the
/// vault in step (the first refusal). Escape: ESC-64.
#[test]
fn a_record_taken_away_beside_a_vault_put_back_is_said_and_given_back_by_accept_alone() {
    let (_at, project, theirs, key) = a_project_s_vault();
    let other = PrivateKey::generate().expect("a key");
    admitted_here(&project, &key, &[&other]);
    let sealed_to_both = vault_of(&project);
    removed_here(&project, &key);
    std::fs::remove_file(taken_out_file(&project)).expect("taken away");
    assert_eq!(held(&project), Some(record_gone(&project)));
    let why = put(&project, &key, "late", "x").expect_err("refused");
    assert_eq!(
        why,
        format!("nothing is written: {}", record_gone(&project))
    );
    assert_eq!(
        restored(&project, false, &theirs),
        Err(record_gone(&project))
    );
    std::fs::write(beside(&project), &sealed_to_both).expect("put back");
    assert_eq!(
        held(&project),
        Some(record_gone(&project)),
        "in step by the names"
    );
    let copies_before = copies(&project);
    let unchanged = || {
        assert_eq!(vault_of(&project), sealed_to_both, "nothing written");
        assert_eq!(copies(&project), copies_before, "nothing written");
        assert!(!taken_out_file(&project).exists(), "nothing written");
    };
    let key_of = fingerprint(&other);
    let word = record_word_of(&project);
    let described = format!(
        "{key_of}, whom the vault this computer wrote last is not sealed to -- whether a \
         write here took it out is not known, its record being lost"
    );
    // The record's writing anew asked for first, before the key's.
    assert_eq!(
        accepted_asking(&project, (false, false), &no_terminal),
        Err(record_asked_with_no_terminal(&project))
    );
    unchanged();
    let asked = std::sync::Mutex::new(Vec::new());
    for dry_run in [true, false] {
        assert_eq!(
            accepted_asking(&project, (dry_run, true), &typing(&key_of, &asked)),
            Err(format!(
                "--yes says nobody is there, and {}; {} is sealed to {described}: accepting \
                 gives it the vault back, which each of the words {word} and {key_of} typed at \
                 a terminal alone confirms, and nothing was accepted -- run {} at a terminal, \
                 without --yes",
                record_written_anew(&project, "without a row"),
                beside(&project).display(),
                accept_of(&project)
            ))
        );
    }
    assert!(
        asked.lock().expect("not poisoned").is_empty(),
        "nothing asked"
    );
    assert_eq!(
        accepted_asking(&project, (false, false), &typing("ada\n", &asked)),
        Err(format!(
            "not confirmed -- {word} was not typed -- and nothing was accepted"
        ))
    );
    unchanged();
    // The record's name typed, another than the key's: nothing accepted.
    assert_eq!(
        accepted_asking(
            &project,
            (false, false),
            &typing_the_record_then(&word, "ada\n", &asked)
        ),
        Err(format!(
            "not confirmed -- {key_of} was not typed -- and nothing was accepted"
        ))
    );
    unchanged();
    let said =
        accepted_asking(&project, (false, false), &typing_each_word(&asked)).expect("given back");
    let said = plain(&said);
    for words in [
        "Vault accepted".to_owned(),
        format!("Given the vault back {key_of}, whom the vault this computer"),
        "their record, which was lost, written anew without a row: every other key it kept \
         given up"
            .to_owned(),
    ] {
        assert!(said.contains(&words), "{words}: {said}");
    }
    assert_eq!(taken_out(&project), Vec::<String>::new());
    assert_eq!(held(&project), None);
    assert_eq!(copies(&project)[0], sealed_to_both);
}

/// Each acceptance beside `project`, whose record of the keys taken out
/// is lost and whose vault gives no key back, refused but for the record's
/// name typed: with nobody at a terminal, under `--yes` rehearsed and run,
/// the name in capitals; rehearsed, the word it asks for said. Each
/// question kept in `asked`.
fn refused_but_for_the_record_s_name(
    project: &Path,
    asked: &std::sync::Mutex<Vec<(String, String)>>,
) {
    let word = record_word_of(project);
    assert_eq!(
        accepted_asking(project, (false, false), &no_terminal),
        Err(record_asked_with_no_terminal(project))
    );
    for dry_run in [true, false] {
        assert_eq!(
            accepted_asking(project, (dry_run, true), &typing(&word, asked)),
            Err(format!(
                "--yes says nobody is there, and {}, which the word {word} typed at a terminal \
                 alone confirms, and nothing was accepted -- run {} at a terminal, without --yes",
                record_written_anew(project, "without a row"),
                accept_of(project)
            ))
        );
    }
    let rehearsed = accepted_asking(project, (true, false), &no_terminal).expect("said");
    assert!(
        plain(&rehearsed).contains(&format!("Asked when it runs the word {word}")),
        "{rehearsed}"
    );
    assert_eq!(
        accepted_asking(
            project,
            (false, false),
            &typing(&format!("{}\n", word.to_uppercase()), asked)
        ),
        Err(format!(
            "not confirmed -- {word} was not typed -- and nothing was accepted"
        ))
    );
}

/// Verifies: the same, beside a vault in step, and the independent
/// review's finding 1 (the coordinator's ruling 1, 2027-01-01 14:30):
/// every acceptance of a lost record asks for its name typed, refused
/// under `--yes` and with no terminal, though it gives no key back; and
/// the second independent review's finding 1: a record that holds bytes
/// that are no UTF-8 text. Technique: partition of the loss -- taken
/// away, in the form an atomos before 2027-01-01 wrote (decision 0082:
/// refused, never read), cut at a line's end, cut inside a line, one byte
/// no UTF-8 text -- and of who answers: nobody at a terminal, `--yes` run
/// and rehearsed, the name in capitals, the name. Oracle: each loss said,
/// the rehearsed restore refused alike; the acceptance refused but for the
/// name typed, nothing written before; then the record written anew without
/// a row, and the vault in step. Breakers: an acceptance in step that asked
/// nothing, as the block first built it -- `atomos --yes vault accept`
/// forgot every removal, and the removed person's revert was given the
/// vault back next (the review's story); the record read as text, as the
/// block read it before the second review -- every command stopped at
/// reading it, naming neither the record damaged nor a way out; the record
/// that is no text not taken away before it is written anew -- the
/// acceptance refused as the file changed, the way out named not one.
#[test]
fn a_record_lost_beside_a_vault_in_step_is_said_and_written_anew_by_its_name_typed() {
    let (_at, project, theirs, key) = a_project_s_vault();
    let other = PrivateKey::generate().expect("a key");
    admitted_here(&project, &key, &[&other]);
    removed_here(&project, &key);
    let file = taken_out_file(&project);
    let record = std::fs::read_to_string(&file).expect("the record");
    let older = format!("{}\n{}\t\n", super::OLDER_PROSE, fingerprint(&other));
    let lines: Vec<&str> = record.lines().collect();
    let cut_at_an_end = format!("{}\n", lines[..lines.len() - 1].join("\n"));
    // One byte of its last row no UTF-8 text, as damage on the disk leaves it.
    let mut no_text = record.clone().into_bytes();
    let at = no_text.len() - lines[lines.len() - 1].len() - 3;
    no_text[at] = 0xff;
    let word = record_word_of(&project);
    let asked = std::sync::Mutex::new(Vec::new());
    for (laid, said) in [
        (None, record_gone(&project)),
        (
            Some(older.as_bytes()),
            format!(
                "line 1 of {} is the form an atomos from before 2027-01-01 wrote, which is \
                 not read (decision 0082): it names the keys a write here took out of the \
                 project's vault, without when and by whom and without the closing line \
                 that finds it cut off, and nothing is written until {}",
                file.display(),
                ways_out_of_a_lost_record(&project)
            ),
        ),
        (
            Some(cut_at_an_end.as_bytes()),
            record_damaged(
                &project,
                "it ends without its closing line: it was cut off at a line's end",
            ),
        ),
        (
            Some(&record.as_bytes()[..record.len() - 1]),
            record_damaged(&project, "it ends inside a line: it was cut off"),
        ),
        (
            Some(no_text.as_slice()),
            record_damaged(&project, "it holds bytes that are no UTF-8 text"),
        ),
    ] {
        match laid {
            Some(text) => std::fs::write(&file, text).expect("laid"),
            None => std::fs::remove_file(&file).expect("taken away"),
        }
        let lost = std::fs::read(&file).ok();
        let unchanged = || assert_eq!(std::fs::read(&file).ok(), lost, "nothing written");
        assert_eq!(held(&project), Some(said.clone()));
        assert_eq!(restored(&project, true, &theirs), Err(said.clone()));
        refused_but_for_the_record_s_name(&project, &asked);
        unchanged();
        // Lost while a person was asked for the key alone: refused under
        // the lock.
        assert_eq!(
            super::accepted_as_confirmed(
                &project,
                &super::Confirmed::default(),
                &atomos_output::Output::new(false),
            )
            .map_err(|refused| atomos_error::said(refused.as_ref())),
            Err(format!(
                "{} was lost while it was asked, and accepting now writes it anew, which was \
                 not confirmed: nothing was accepted -- run {} again",
                file.display(),
                accept_of(&project)
            ))
        );
        unchanged();
        let answered = accepted_asking(
            &project,
            (false, false),
            &typing(&format!("{word}\n"), &asked),
        )
        .expect("accepted");
        assert!(
            plain(&answered).contains("written anew without a row"),
            "{answered}"
        );
        assert_eq!(taken_out(&project), Vec::<String>::new());
        assert_eq!(held(&project), None);
        std::fs::write(&file, &record).expect("as it was");
    }
    let asked = asked.into_inner().expect("not poisoned");
    assert!(
        asked.iter().all(|(_, asked_for)| *asked_for == word),
        "{asked:?}"
    );
    assert_eq!(
        asked.len(),
        10,
        "two answers for each loss; nothing asked under --yes"
    );
}

/// Verifies: the second independent review's finding 1, where the record
/// that holds no UTF-8 text is written anew: taken away first, and only as
/// it was read. Technique: fault injection -- the record changed after it
/// was read, a directory in its place -- and state transition: a write
/// that leaves it, one that writes it anew, the same again. Oracle: read
/// as damaged, copies kept beside it or none; left where it is not
/// written anew; changed, refused and kept; as read, taken away, once; a
/// directory said by its file. Breakers: no check against the bytes read
/// -- a record changed meanwhile taken away unseen; the record read as
/// text -- not read at all.
#[test]
fn a_record_that_holds_no_text_is_taken_away_only_as_it_was_read() {
    use super::{Loss, Record, TakenOut};

    let (_at, project, _theirs, _key) = a_project_s_vault();
    let file = taken_out_file(&project);
    std::fs::write(&file, b"\xff a record\n").expect("damaged");
    let mut written = Written::read(&beside(&project)).expect("read, though no text");
    let damaged = Record::Lost(Loss::Damaged(
        "it holds bytes that are no UTF-8 text".to_owned(),
    ));
    assert_eq!(written.record(), damaged, "never read as no key taken out");
    let alone = TakenOut {
        path: file.clone(),
        text: None,
        unreadable: Some(vec![0xff]),
    };
    assert_eq!(alone.record(false), damaged, "with no copy kept too");
    let anew = [atomos_yaml_edit::Replacement {
        path: file.clone(),
        before: None,
        after: Some("anew".to_owned()),
        mode: 0o600,
    }];
    written
        .unreadable_taken_away(&[])
        .expect("nothing written anew");
    assert!(file.exists(), "left where it is not written anew");
    std::fs::write(&file, b"\xff a record, changed\n").expect("changed meanwhile");
    assert_eq!(
        written
            .unreadable_taken_away(&anew)
            .map_err(|refused| atomos_error::said(refused.as_ref())),
        Err(format!(
            "{} changed since it was read, and nothing was written",
            file.display()
        ))
    );
    assert_eq!(
        std::fs::read(&file).expect("kept"),
        b"\xff a record, changed\n"
    );
    std::fs::write(&file, b"\xff a record\n").expect("as it was read");
    written.unreadable_taken_away(&anew).expect("taken away");
    assert!(!file.exists(), "taken away, to be written anew");
    written
        .unreadable_taken_away(&anew)
        .expect("once: nothing left to take away");
    std::fs::create_dir(&file).expect("a directory in its place");
    let unread = Written::read(&beside(&project)).expect_err("unread");
    let why = atomos_error::said(unread.as_ref());
    assert!(
        why.contains(&format!("reading {}", file.display())),
        "{why}"
    );
    std::fs::remove_dir(&file).expect("taken");
}

/// Verifies: the independent review's finding 1 (c), as the coordinator
/// ruled it: a lost record is written anew from the copies kept. Technique:
/// state transition -- a key admitted here, the vault of before that laid
/// back and accepted (its copy sealed to the key kept as older), the
/// record taken away, the acceptance with its name typed, then the vault
/// sealed to the key laid back, as a revert would. Oracle: the record
/// written anew with that key, no day and nobody named; the vault laid back
/// refused as sealed again to it, and the acceptance names it, asks for its
/// word and gives it nothing without. Breaker: a record written anew
/// without a row (the copies not read) -- the vault laid back accepted
/// under `--yes`, asking nothing.
#[test]
fn a_lost_record_is_written_anew_with_each_key_an_older_copy_shows() {
    let (_at, project, _theirs, key) = a_project_s_vault();
    let alone = vault_of(&project);
    let other = PrivateKey::generate().expect("a key");
    admitted_here(&project, &key, &[&other]);
    let sealed_to_both = vault_of(&project);
    std::fs::write(beside(&project), &alone).expect("laid back");
    accepted_asking(&project, (false, false), &no_terminal).expect("accepted, asking nothing");
    assert_eq!(
        copies(&project)[..2],
        [alone.clone(), sealed_to_both.clone()]
    );
    std::fs::remove_file(taken_out_file(&project)).expect("taken away");
    let word = record_word_of(&project);
    let asked = std::sync::Mutex::new(Vec::new());
    let key_of = fingerprint(&other);
    let rows = format!(
        "with {key_of}, which a vault this computer wrote before the last is sealed to and the \
         last is not"
    );
    assert_eq!(
        accepted_asking(&project, (true, true), &no_terminal),
        Err(format!(
            "--yes says nobody is there, and {}, which the word {word} typed at a terminal \
             alone confirms, and nothing was accepted -- run {} at a terminal, without --yes",
            record_written_anew(&project, &rows),
            accept_of(&project)
        ))
    );
    accepted_asking(
        &project,
        (false, false),
        &typing(&format!("{word}\n"), &asked),
    )
    .expect("written anew");
    assert_eq!(taken_out(&project), [format!("{key_of}\t\t\tno day")]);
    std::fs::write(beside(&project), &sealed_to_both).expect("put back");
    assert!(
        held(&project).is_some_and(|said| said.contains(&format!(
            "is sealed to {key_of}, which a write on this computer took out of it"
        ))),
        "refused as sealed again"
    );
    let described = format!(
        "{key_of}, taken out here as a copy kept showed where its record was lost -- when and \
         by whom not known"
    );
    assert_eq!(
        accepted_asking(&project, (false, true), &no_terminal),
        Err(format!(
            "--yes says nobody is there, and {} is sealed to {described}: accepting gives it \
             the vault back, which the word {key_of} typed at a terminal alone confirms, and \
             nothing was accepted -- run {} at a terminal, without --yes",
            beside(&project).display(),
            accept_of(&project)
        ))
    );
    assert_eq!(vault_of(&project), sealed_to_both, "nothing accepted");
}

/// The project's vault of `project`, sealed to `key` and another key a
/// write here took out of it, put back, its record naming that key's
/// holder `holder`, taken out on `removed` by `by`: the other key.
fn readmitted_by_record(
    project: &Path,
    key: &PrivateKey,
    (holder, removed, by): (&str, &str, &str),
) -> String {
    let other = PrivateKey::generate().expect("a key");
    admitted_here(project, key, &[&other]);
    let sealed_to_both = vault_of(project);
    removed_here(project, key);
    std::fs::write(
        taken_out_file(project),
        record_holding(&[(fingerprint(&other).as_str(), holder, removed, by)]),
    )
    .expect("named");
    std::fs::write(beside(project), &sealed_to_both).expect("put back");
    fingerprint(&other)
}

/// Verifies: the brief acceptnamed -- where accept would give a removed
/// key the vault back, it names the person, when they were removed and
/// by whom as far as the record knows, and says what accepting does; it
/// goes on only once that person's name is typed. Technique: partition
/// of what is typed -- another administrator's name, the name in
/// capitals and capitalised, the name with a look-alike letter
/// (Cyrillic a, U+0430), an empty line, no line at all, the name among
/// spaces -- and of who held the key: an administrator, the recovery
/// key, whose word is `recovery`. Oracle: given back for the name alone;
/// each other refused, nothing written; every question as said.
/// Breakers: a comparison that ignored case or took look-alike letters
/// for one, or Enter for yes, gave the vault back in a refused row.
#[test]
fn a_key_is_given_the_vault_back_once_its_holder_s_name_is_typed_and_not_otherwise() {
    let (_at, project, _theirs, key) = a_project_s_vault();
    let key_of = readmitted_by_record(&project, &key, ("ada", "2026-12-30", "carl"));
    let (vault, record, copies_before) = (
        vault_of(&project),
        std::fs::read_to_string(taken_out_file(&project)).expect("the record"),
        copies(&project),
    );
    let asked = std::sync::Mutex::new(Vec::new());
    for typed in ["carl\n", "Ada\n", "ADA\n", "\u{430}da\n", "\n", ""] {
        assert_eq!(
            accepted_asking(&project, (false, false), &typing(typed, &asked)),
            Err("not confirmed -- ada was not typed -- and nothing was accepted".to_owned()),
            "{typed:?}"
        );
        assert_eq!(vault_of(&project), vault);
        assert_eq!(
            std::fs::read_to_string(taken_out_file(&project)).expect("the record"),
            record
        );
        assert_eq!(copies(&project), copies_before);
    }
    let said =
        accepted_asking(&project, (false, false), &typing("  ada \n", &asked)).expect("given back");
    let given = format!("ada ({key_of}), taken out here on 2026-12-30 by carl");
    assert!(
        plain(&said).contains(&format!("Given the vault back {given}")),
        "{said}"
    );
    assert_eq!(taken_out(&project), Vec::<String>::new());
    assert_eq!(held(&project), None);
    let asked = asked.into_inner().expect("not poisoned");
    assert_eq!(asked.len(), 7);
    for (question, word) in asked {
        assert_eq!(word, "ada");
        assert_eq!(
            question,
            format!(
                "{} is sealed to {given}: accepting gives it the vault back, and every \
                 secret in it, and every one put in it after, opens with that key again.",
                beside(&project).display()
            )
        );
    }

    // The recovery key, taken out by nobody the file names.
    let (_there, elsewhere, _theirs, key) = a_project_s_vault();
    let recovery = crate::admin::RECOVERY;
    let key_of = readmitted_by_record(&elsewhere, &key, (recovery, "2026-12-31", ""));
    let asked = std::sync::Mutex::new(Vec::new());
    assert!(
        accepted_asking(&elsewhere, (false, false), &typing(recovery, &asked)).is_err(),
        "its holder said is not its word"
    );
    accepted_asking(&elsewhere, (false, false), &typing("recovery\n", &asked)).expect("given back");
    let asked = asked.into_inner().expect("not poisoned");
    assert_eq!(asked[1].1, "recovery");
    assert!(
        asked[1].0.contains(&format!(
            "{recovery} ({key_of}), taken out here on 2026-12-31:"
        )),
        "{asked:?}"
    );
}

/// Verifies: the brief acceptnamed -- refused with no terminal and
/// under `--yes`, with the next step named. Technique: partition of
/// who is there -- `--yes`, rehearsed and run; nobody at a terminal; a
/// terminal that cannot be read; the vault changed between the question
/// and the lock -- and the rehearsal without `--yes`. Oracle: each
/// refused naming the next step, nothing asked under `--yes` and
/// nothing written; the rehearsal says the word its run asks for, and
/// asks nothing.
#[test]
fn giving_a_key_the_vault_back_is_refused_where_nobody_can_type_its_holder_s_name() {
    let (_at, project, _theirs, key) = a_project_s_vault();
    let key_of = readmitted_by_record(&project, &key, ("ada", "2026-12-30", "carl"));
    let (vault, record) = (
        vault_of(&project),
        std::fs::read_to_string(taken_out_file(&project)).expect("the record"),
    );
    let unchanged = || {
        assert_eq!(vault_of(&project), vault, "nothing written");
        assert_eq!(
            std::fs::read_to_string(taken_out_file(&project)).expect("the record"),
            record,
            "nothing written"
        );
    };
    let sealed = format!(
        "{} is sealed to ada ({key_of}), taken out here on 2026-12-30 by carl",
        beside(&project).display()
    );
    let asked = std::sync::Mutex::new(Vec::new());
    for dry_run in [true, false] {
        assert_eq!(
            accepted_asking(&project, (dry_run, true), &typing("ada\n", &asked)),
            Err(format!(
                "--yes says nobody is there, and {sealed}: accepting gives it the vault \
                 back, which the word ada typed at a terminal alone confirms, and nothing \
                 was accepted -- run {} at a terminal, without --yes",
                accept_of(&project)
            ))
        );
    }
    let rehearsed =
        accepted_asking(&project, (true, false), &typing("ada\n", &asked)).expect("rehearsed");
    for words in [
        "Vault would be accepted",
        "Given the vault back ada (",
        "Asked when it runs the word ada, typed at a terminal",
    ] {
        assert!(plain(&rehearsed).contains(words), "{words}: {rehearsed}");
    }
    assert!(
        asked.lock().expect("not poisoned").is_empty(),
        "nothing asked"
    );
    unchanged();
    assert_eq!(
        accepted_asking(&project, (false, false), &no_terminal),
        Err(format!(
            "there is no terminal to ask at, and {sealed}: accepting gives it the vault \
             back, which the word ada typed at a terminal alone confirms, and nothing was \
             accepted -- run {} at a terminal",
            accept_of(&project)
        ))
    );
    let unreadable = |_: &str, _: &str| -> Result<bool, atomos_tui::Error> {
        Err(atomos_tui::Error::Terminal {
            what: "reading the word".to_owned(),
            source: std::io::ErrorKind::BrokenPipe.into(),
        })
    };
    let why = accepted_asking(&project, (false, false), &unreadable).expect_err("refused");
    assert!(
        why.starts_with(
            "nothing was accepted: the word ada was asked for at the terminal: reading the \
             word"
        ),
        "{why}"
    );
    unchanged();
    let meanwhile = super::accepted_as_confirmed(
        &project,
        &super::Confirmed::default(),
        &atomos_output::Output::new(false),
    )
    .map_err(|refused| atomos_error::said(refused.as_ref()));
    assert_eq!(
        meanwhile,
        Err(format!(
            "{} changed while it was asked, and accepting it now gives the vault back to \
             {key_of}, which was not confirmed: nothing was accepted -- run {} again",
            beside(&project).display(),
            accept_of(&project)
        ))
    );
    unchanged();
}

/// Verifies: REQ-VAULT-373 as the interdiff review's decision 1 amends
/// it (recommended (a)): a restore writes a lost record anew only once its
/// name is typed at a terminal, as an acceptance does. Technique: state
/// transition -- the record taken away, the vault put back to one this
/// computer wrote before -- and partition of who answers: `--yes` run and
/// rehearsed, rehearsed with a person there, nobody at a terminal, the
/// name in capitals, the name; and of the record under the lock, through
/// the restore's locked half ([`super::restored_as_asked`]): lost though
/// not where it asked, lost as asked. Oracle: said as a vault put back is,
/// first; refused but for the name, asking no passphrase, nothing written;
/// the rehearsal names the word and what the record is written with; then
/// restored, the record written anew, the vault in step. Breakers: a
/// restore that wrote the lost record anew asking nothing (fix round 1) --
/// the revert after it given the vault back under `--yes vault accept`;
/// the check under the lock left out (the interdiff review's finding 1) --
/// a record taken away while the passphrase was asked written anew
/// unconfirmed.
#[test]
fn a_restore_writes_a_lost_record_anew_once_its_name_is_typed() {
    let (_at, project, theirs, key) = a_project_s_vault();
    let before = vault_of(&project);
    put(&project, &key, "wifi", "x").expect("written");
    let file = taken_out_file(&project);
    std::fs::remove_file(&file).expect("taken away");
    std::fs::write(beside(&project), &before).expect("put back");
    assert!(
        held(&project).is_some_and(|said| said.contains("wrote before the last one")),
        "what the copies find said first"
    );
    let (word, restoring) = (record_word_of(&project), restore_of(&project));
    let anew = format!(
        "{} is lost, and restoring writes it anew from the copies kept and the vault it puts \
         back: every other key a write here took out is forgotten, and a vault sealed to one \
         of them again is not found",
        file.display()
    );
    let unchanged = || {
        assert_eq!(vault_of(&project), before, "nothing restored");
        assert!(!file.exists(), "nothing written");
    };
    for dry_run in [true, false] {
        assert_eq!(
            restored_asking(&project, dry_run, &theirs, &no_terminal),
            Err(format!(
                "--yes says nobody is there, and {anew}, which the word {word} typed at a \
                 terminal alone confirms, and nothing was restored -- run {restoring} at a \
                 terminal, without --yes"
            ))
        );
    }
    let attended = theirs.attended();
    let rehearsed = plain(&restored_asking(&project, true, &attended, &no_terminal).expect("said"));
    for words in [
        format!("Asked when it runs the word {word}, typed at a terminal, then the passphrase"),
        "their record, which was lost, written anew with each key the copies kept and the vault \
         put back take out"
            .to_owned(),
    ] {
        assert!(rehearsed.contains(&words), "{words}: {rehearsed}");
    }
    assert_eq!(
        restored_asking(&project, false, &attended, &no_terminal),
        Err(format!(
            "there is no terminal to ask at, and {} is lost, and restoring writes it anew, which \
             the word {word} typed at a terminal alone confirms, and nothing was restored -- run \
             {restoring} at a terminal",
            file.display()
        ))
    );
    let asked = std::sync::Mutex::new(Vec::new());
    let capitals = format!("{}\n", word.to_uppercase());
    assert_eq!(
        restored_asking(&project, false, &attended, &typing(&capitals, &asked)),
        Err(format!(
            "not confirmed -- {word} was not typed -- and nothing was restored"
        ))
    );
    unchanged();
    // Under the lock: a record lost though it was not where the restore
    // asked -- taken away while the passphrase was -- is refused, and
    // nothing is written.
    assert_eq!(
        super::restored_as_asked(
            &project,
            false,
            (&attended, &atomos_output::Output::new(false))
        )
        .map_err(|refused| atomos_error::said(refused.as_ref())),
        Err(format!(
            "{} was lost while it was asked, and restoring now writes it anew, which was not \
             confirmed: nothing was restored -- run {restoring} again",
            file.display()
        ))
    );
    unchanged();
    let said =
        restored_asking(&project, false, &attended, &typing_each_word(&asked)).expect("restored");
    assert!(
        plain(&said).contains(
            "their record, which was lost, written anew with each key the copies kept and the \
             vault put back take out"
        ),
        "{said}"
    );
    assert_eq!(taken_out(&project), Vec::<String>::new());
    assert_eq!(held(&project), None);
    let asked = asked.into_inner().expect("not poisoned");
    assert!(
        asked.iter().all(|(_, asked_for)| *asked_for == word),
        "{asked:?}"
    );
}

/// Verifies: the interdiff review's finding 2 -- a restore writes a lost
/// record anew from the copies kept ([`Written::keeping`]), as REQ-VAULT-373
/// says. Technique: state transition -- a key admitted here, the vault of
/// before that laid back and accepted (its copy sealed to the key kept as
/// older), the vault and the record taken away, restored with the record's
/// name typed, then the vault sealed to the key laid back. Oracle: the
/// newest put back; the record written anew with that key, no day and
/// nobody named; the vault laid back refused as sealed again to it.
/// Breaker: `keeping` starting a lost record from no row -- the vault laid
/// back found only as the copies find it.
#[test]
fn a_restore_writes_a_lost_record_anew_with_each_key_an_older_copy_shows() {
    let (_at, project, theirs, key) = a_project_s_vault();
    let alone = vault_of(&project);
    let other = PrivateKey::generate().expect("a key");
    admitted_here(&project, &key, &[&other]);
    let sealed_to_both = vault_of(&project);
    std::fs::write(beside(&project), &alone).expect("laid back");
    accepted_asking(&project, (false, false), &no_terminal).expect("accepted, asking nothing");
    std::fs::remove_file(beside(&project)).expect("the vault taken away");
    std::fs::remove_file(taken_out_file(&project)).expect("the record taken away");
    let asked = std::sync::Mutex::new(Vec::new());
    restored_asking(
        &project,
        false,
        &theirs.attended(),
        &typing_each_word(&asked),
    )
    .expect("restored");
    assert_eq!(vault_of(&project), alone, "the newest put back");
    let key_of = fingerprint(&other);
    assert_eq!(taken_out(&project), [format!("{key_of}\t\t\tno day")]);
    std::fs::write(beside(&project), &sealed_to_both).expect("put back");
    assert!(
        held(&project).is_some_and(|said| said.contains(&format!(
            "is sealed to {key_of}, which a write on this computer took out of it"
        ))),
        "refused as sealed again"
    );
}

/// Verifies: joinread's independent read of putbackremoved, section 1,
/// finding 3. Technique: fault injection -- a key taken out here,
/// another project's vault (another first administrator, its own owners)
/// laid as the newest copy, the vault of before put back. Oracle: refused as a vault
/// sealed again to a key taken out; the restore names the copy another
/// project's and never asks for the project's file. Breaker: the
/// readmitted vault's standing judged in place of the copy's anchor
/// asked for the project's file (putbackremoved).
#[test]
fn a_readmitted_vault_s_newest_copy_of_another_project_is_said_to_be_another_s() {
    let (_at, project, theirs, key) = a_project_s_vault();
    let other = PrivateKey::generate().expect("a key");
    admitted_here(&project, &key, &[&other]);
    let sealed_to_both = vault_of(&project);
    removed_here(&project, &key);
    // Another project's anchor as another project's file writes it: its
    // own first administrator, among its own owners.
    let mut anchor = anchor_now(&project).expect("an anchor");
    let founder = "SHA256:another-project-s-first-administrator".to_owned();
    anchor.founder = Some(founder.clone());
    anchor.administrators = [founder].into();
    std::fs::write(copy(&project, 1), another_project_s(&key, &anchor, None)).expect("laid");
    std::fs::write(beside(&project), &sealed_to_both).expect("put back");
    assert!(
        held(&project).is_some_and(|said| {
            said.starts_with(&sealed_again(&project, &fingerprint(&other), false))
        }),
        "refused"
    );
    let why = restored(&project, false, &theirs).expect_err("refused");
    assert!(
        why.contains(&format!(
            "{} is another project's vault -- another first administrator, or another \
             recovery key -- and nothing was put back",
            copy(&project, 1).display()
        )),
        "{why}"
    );
    assert_eq!(vault_of(&project), sealed_to_both, "nothing put back");
}

/// Verifies: the brief acceptnamed -- "when they were removed and by whom
/// as far as the record knows". Technique: state transition over
/// [`Written::keeping`] -- a key taken out by a write the project's file
/// names its holder and its writer for, then taken out again by a later
/// write (a restore) on another day, by another, the file naming its holder
/// otherwise. Oracle: the row as the first write made it, its holder alone
/// named anew; a key taken out whom the file names nobody for kept without
/// a holder.
#[test]
fn a_key_taken_out_keeps_the_day_and_the_writer_of_its_first_taking_out() {
    let (_at, project, _theirs, key) = a_project_s_vault();
    let [first, second] = [(); 2].map(|()| PrivateKey::generate().expect("a key"));
    admitted_here(&project, &key, &[&first, &second]);
    let sealed_to_all = vault_of(&project);
    let guard = Guard::taken(&project).expect("taken");
    let vault = guard.opened_with(&key).expect("it opens");
    let rekeyed = vault
        .rekeyed(&[key.public().expect("public")])
        .expect("sealed anew");
    let text = guard.prepared(&rekeyed).expect("sealed").text().to_owned();
    let taking = |holder: &str, by: &str, on: &str| super::Taking {
        holders: [(fingerprint(&first), holder.to_owned())].into(),
        by: by.to_owned(),
        on: on.parse().expect("a day"),
    };
    let written = Written::read(&beside(&project)).expect("read");
    let record = |replacements: &[atomos_yaml_edit::Replacement]| {
        let after = replacements
            .iter()
            .find(|replacement| replacement.path == taken_out_file(&project))
            .and_then(|replacement| replacement.after.clone())
            .expect("the record written");
        super::record_in(&after).expect("in its form")
    };
    let kept = record(
        &written
            .keeping(&text, Some(&sealed_to_all), || {
                Ok(taking("ada", "carl", "2026-12-30"))
            })
            .expect("kept"),
    );
    let removal = |holder: &str, by: &str, on: &str| super::Removal {
        holder: holder.to_owned(),
        removed: Some(on.parse().expect("a day")),
        by: by.to_owned(),
    };
    assert_eq!(
        kept,
        [
            (fingerprint(&first), removal("ada", "carl", "2026-12-30")),
            (fingerprint(&second), removal("", "carl", "2026-12-30")),
        ]
        .into()
    );
    std::fs::write(
        taken_out_file(&project),
        super::record_of(&kept).expect("written"),
    )
    .expect("kept");
    drop(guard);
    let written = Written::read(&beside(&project)).expect("read");
    let again = record(
        &written
            .keeping(&text, Some(&sealed_to_all), || {
                Ok(taking("ada-renamed", "dora", "2027-01-01"))
            })
            .expect("kept"),
    );
    assert_eq!(
        again,
        [
            (
                fingerprint(&first),
                removal("ada-renamed", "carl", "2026-12-30")
            ),
            (fingerprint(&second), removal("", "carl", "2026-12-30")),
        ]
        .into()
    );
}

/// Verifies: the brief acceptnamed, for more than one key. Technique:
/// example -- two keys taken out by one write, both named on the record,
/// the vault of before put back, accepted under `--yes` and then with each
/// name typed in turn. Oracle: both named in the one refusal and each
/// asked for alone, in order; given back only once both are typed.
#[test]
fn each_key_given_the_vault_back_is_asked_for_by_its_own_holder_s_name() {
    let (_at, project, _theirs, key) = a_project_s_vault();
    let [first, second] = [(); 2].map(|()| PrivateKey::generate().expect("a key"));
    admitted_here(&project, &key, &[&first, &second]);
    let sealed_to_all = vault_of(&project);
    removed_here(&project, &key);
    let mut rows = [(fingerprint(&first), "ada"), (fingerprint(&second), "bert")];
    rows.sort();
    std::fs::write(
        taken_out_file(&project),
        record_holding(&[
            (rows[0].0.as_str(), rows[0].1, "2026-12-30", "carl"),
            (rows[1].0.as_str(), rows[1].1, "2026-12-30", "carl"),
        ]),
    )
    .expect("named");
    std::fs::write(beside(&project), &sealed_to_all).expect("put back");
    let asked = std::sync::Mutex::new(Vec::new());
    let both = format!(
        "{} ({}), taken out here on 2026-12-30 by carl; {} ({}), taken out here on 2026-12-30 \
         by carl",
        rows[0].1, rows[0].0, rows[1].1, rows[1].0
    );
    assert_eq!(
        accepted_asking(&project, (false, true), &typing("ada\n", &asked)),
        Err(format!(
            "--yes says nobody is there, and {} is sealed to {both}: accepting gives them the \
             vault back, which each of the words {} and {} typed at a terminal alone confirms, \
             and nothing was accepted -- run {} at a terminal, without --yes",
            beside(&project).display(),
            rows[0].1,
            rows[1].1,
            accept_of(&project)
        ))
    );
    // The first typed right, the second not: nothing given back.
    let first_typed = format!("{}\n", rows[0].1);
    let refused = accepted_asking(&project, (false, false), &typing(&first_typed, &asked));
    assert_eq!(
        refused,
        Err(format!(
            "not confirmed -- {} was not typed -- and nothing was accepted",
            rows[1].1
        ))
    );
    assert_eq!(vault_of(&project), sealed_to_all, "nothing written");
    let words: Vec<String> = asked
        .lock()
        .expect("not poisoned")
        .iter()
        .map(|(_, word)| word.clone())
        .collect();
    assert_eq!(words, [rows[0].1, rows[1].1]);
    // Each question answered by the word it asks for.
    let answering =
        |question: &str, word: &str| typing(&format!("{word}\n"), &asked)(question, word);
    accepted_asking(&project, (false, false), &answering).expect("given back");
    assert_eq!(taken_out(&project), Vec::<String>::new());
    assert_eq!(held(&project), None);
}

/// Verifies: the brief acceptnamed, "the record's names are shown
/// safely: no control characters", of the word asked for. Technique:
/// example -- a key given back named by a fingerprint with an escape in
/// it, as a vault written by hand may name one after `SHA256:`, and one
/// whose holder carries a bell. Oracle: the word the question asks for
/// and what the refusal names is the escaped form, with no control
/// character, and that form typed confirms the key. Breaker: the word
/// handed to the question as it is -- the escape reaches the terminal.
#[test]
fn the_word_asked_for_a_key_given_back_carries_no_control_character() {
    use super::{Accepting, Given, names_typed};

    let (_at, project, _theirs, _key) = a_project_s_vault();
    for (fingerprint, holder, shown) in [
        ("SHA256:\u{1b}[2Jx", "", "SHA256:\\x1b[2Jx"),
        ("SHA256:x", "ada\u{7}", "ada\\x07"),
    ] {
        let given = Given {
            fingerprint: fingerprint.to_owned(),
            holder: holder.to_owned(),
            removal: None,
        };
        assert_eq!(given.word(), shown);
        let accepting = Accepting {
            in_step: false,
            there: true,
            replacements: Vec::new(),
            kept: Vec::new(),
            let_go: Vec::new(),
            given_back: vec![given],
            lost: None,
        };
        let asked = std::sync::Mutex::new(Vec::new());
        let (output, _kept) = atomos_output::Output::kept(false);
        let confirmed = accepting
            .confirmed(&project, &output, &typing(&format!("{shown}\n"), &asked))
            .expect("confirmed");
        assert_eq!(confirmed.keys, [fingerprint.to_owned()].into());
        assert!(!confirmed.record, "no record lost to write anew");
        let asked = asked.into_inner().expect("not poisoned");
        assert_eq!(asked.len(), 1);
        assert_eq!(asked[0].1, shown);
        assert!(!asked[0].0.chars().any(char::is_control));
        assert_eq!(
            names_typed(&accepting.words(&beside(&project))),
            format!("the word {shown}")
        );
    }
}
