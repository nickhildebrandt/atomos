// SPDX-License-Identifier: Apache-2.0

//! The register's own tests: its seed, its writer under the vault's lock,
//! and what a decision holds to once the key is asked.

use atomos_output::Output;
use atomos_register::kept::Kept;
use atomos_secret::Buffer;
use atomos_vault::administrator::PrivateKey;
use atomos_vault::project;

use super::{
    BEGUN, HELD, Incomplete, Lost, Missing, Project, SEED, VERIFIER, after_the_key, directory,
    kept_held, opened, reopened, seed_of, signed_by, signer,
};
use crate::vault;
use crate::vault::begun::{Begun, Sight};

/// A seed's public keys, as a grant names the person's own.
fn seed_keys() -> atomos_cryptography::identity::Public {
    atomos_vault::administrator::seed::Seed::generate()
        .expect("a seed")
        .identity()
        .and_then(|identity| identity.public())
        .expect("its keys")
}

/// A vault whose entry is no seed of the key's length makes no key, and
/// says so: the vault laid down through its one writer, the guard, as no
/// command of atomos lays it.
#[test]
fn a_vault_whose_entry_is_no_seed_of_the_key_s_length_makes_no_key() {
    let directory = tempfile::Builder::new()
        .prefix("atomos-register-seed-")
        .tempdir()
        .expect("a directory of the test's own");
    let project = directory.path().join("atomos.project.yaml");
    std::fs::write(
        &project,
        "name: office\nsites:\n  - name: office\n    timezone: Europe/Berlin\nmachines:\n  - \
             name: gw\n    instances: one\n",
    )
    .expect("a project");
    let key = PrivateKey::generate().expect("a key");
    let mut made = project::Vault::create(&[key.public().expect("public")]).expect("a vault");
    made.anchored(&vault::anchor_now(&project).expect("an anchor"))
        .expect("anchored");
    made.put_generated(SEED, &Buffer::from(&[1; 5][..]))
        .expect("put");
    let mut guard = vault::Guard::taken(&project).expect("taken");
    guard.write_anew(&made).expect("written");
    let opened = guard.opened_with(&key).expect("opened");
    let refused = seed_of(&opened, SEED, guard.path())
        .map(|_| ())
        .expect_err("a seed of five bytes");
    let said = atomos_error::said(refused.as_ref());
    assert!(said.contains("is no seed of 32 bytes"), "{said}");
}

/// A vault whose seed of a register being begun -- which nothing was
/// logged under -- is no seed of the key's length makes no key either,
/// and begins nothing: the vault laid down through the guard, as no
/// command of atomos lays it.
#[test]
fn a_vault_whose_begun_seed_is_no_seed_of_the_key_s_length_begins_nothing() {
    let at = tempfile::Builder::new()
        .prefix("atomos-register-begun-")
        .tempdir()
        .expect("a directory of the test's own");
    let file = project(at.path());
    let key = PrivateKey::generate().expect("a key");
    let mut made = project::Vault::create(&[key.public().expect("public")]).expect("a vault");
    made.anchored(&vault::anchor_now(&file).expect("an anchor"))
        .expect("anchored");
    made.put_generated(BEGUN, &Buffer::from(&[1; 5][..]))
        .expect("put");
    let mut guard = vault::Guard::taken(&file).expect("taken");
    guard.write_anew(&made).expect("written");
    let read = Project::read(&file).expect("the project");
    let refused = opened(&mut guard, &read, &key, &Output::new(false))
        .map(|_| ())
        .expect_err("a seed of five bytes");
    let said = atomos_error::said(refused.as_ref());
    assert!(said.contains("is no seed of 32 bytes"), "{said}");
    assert!(!directory(&file).exists());
}

/// Verifies: D-20261225-0413-3. Technique: partition. Oracle:
/// specification (the coordinator's ruling of 2026-12-29 on a project
/// with no register).
///
/// A project that keeps no register yet -- no vault, or a vault without
/// the seed, and no register's directory -- is pushed to, and the push
/// says so plainly, making nothing; the seed of a register being begun,
/// nothing logged under it, is pushed to without it.
#[test]
fn a_push_says_plainly_that_a_project_keeps_no_register_yet() {
    let at = tempfile::Builder::new()
        .prefix("atomos-register-none-")
        .tempdir()
        .expect("a directory of the test's own");
    let file = project(at.path());
    let key = PrivateKey::generate().expect("a key");
    let pushed = || {
        let (output, kept) = Output::kept(false);
        super::pushable(&file, ("gw", &key), &output).expect("no register: pushed");
        kept.status()
    };
    let said = pushed();
    assert!(
        said.contains(
            "note: this project keeps no register yet; the first entry is written by its \
                 first `atomos device admit`"
        ),
        "{said}"
    );
    let mut made = project::Vault::create(&[key.public().expect("public")]).expect("a vault");
    made.anchored(&vault::anchor_now(&file).expect("an anchor"))
        .expect("anchored");
    let mut guard = vault::Guard::taken(&file).expect("taken");
    guard.write_anew(&made).expect("written");
    drop(guard);
    assert!(pushed().contains(super::NO_REGISTER_YET));
    assert!(!directory(&file).exists());
    let mut guard = vault::Guard::taken(&file).expect("taken");
    let mut begun = guard.opened_with(&key).expect("opened");
    begun
        .put_generated(BEGUN, &Buffer::from(&[7; 32][..]))
        .expect("put");
    guard.write(&begun).expect("written");
    drop(guard);
    assert!(!pushed().contains(super::NO_REGISTER_YET));
}

/// Verifies: D-20261225-0413-3. Technique: partition. Oracle:
/// specification.
///
/// The seed beside the seed of one being begun -- a vault no command
/// writes, laid down here through the guard: a register begun all the
/// same, so the register's directory not there is the register lost, to
/// a push and to the ledger, never one the project does not keep.
#[test]
fn the_seed_beside_a_begun_one_is_a_register_begun() {
    let at = tempfile::Builder::new()
        .prefix("atomos-register-both-")
        .tempdir()
        .expect("a directory of the test's own");
    let file = project(at.path());
    let key = PrivateKey::generate().expect("a key");
    let mut made = project::Vault::create(&[key.public().expect("public")]).expect("a vault");
    made.anchored(&vault::anchor_now(&file).expect("an anchor"))
        .expect("anchored");
    let seeded = Buffer::from(&[7; 32][..]);
    made.put_generated(SEED, &seeded).expect("put");
    made.put_generated(BEGUN, &seeded).expect("put");
    let mut guard = vault::Guard::taken(&file).expect("taken");
    guard.write_anew(&made).expect("written");
    drop(guard);
    let opened = vault::opened_with(&file, &key).expect("opened");
    for refused in [
        super::pushable(&file, ("gw", &key), &Output::new(false)).expect_err("lost"),
        super::held(&file, Sight::Unopened, &Output::kept(false).0)
            .map(|_| ())
            .expect_err("lost"),
        super::held(&file, Sight::Opened(&opened), &Output::kept(false).0)
            .map(|_| ())
            .expect_err("lost"),
    ] {
        let lost = refused.downcast_ref::<Lost>().expect("lost");
        assert_eq!(lost.missing, Missing::Directory);
    }
}

/// The seed of the tests' checkpoint key.
fn seed(byte: u8) -> atomos_secret::Key {
    atomos_secret::Key::new(Box::new([byte; 32]))
}

/// A vault of the tests' own, in memory, keeping `held` as the highest
/// checkpoint of the register held, where one is given.
fn holding(held: Option<&str>) -> project::Vault {
    let key = PrivateKey::generate().expect("a key");
    let mut made = project::Vault::create(&[key.public().expect("public")]).expect("a vault");
    if let Some(held) = held {
        made.put_generated(HELD, &Buffer::from(held.as_bytes()))
            .expect("put");
    }
    made
}

/// Verifies: D-20261225-0413-3. Technique: partition. Oracle:
/// specification.
///
/// The writer of a register its vault proves begun -- what every
/// command that logs opens once the register was read -- begins none
/// where its directory, verifier or log went in the meantime, each
/// looked for in the reader's order: the register lost, and nothing
/// made; a verifier of another key is refused; the register as it was,
/// opened.
#[test]
fn the_writer_of_a_begun_register_begins_none_where_a_part_is_gone() {
    let at = tempfile::tempdir().expect("a directory");
    let project = at.path().join("atomos.project.yaml");
    let root = directory(&project);
    let vault = holding(None);
    let lost = |missing| {
        let refused = reopened(&project, ("office", &seed(7)), &vault).expect_err("lost");
        let lost = refused.downcast_ref::<Lost>().expect("lost");
        assert_eq!(lost.missing, missing);
        assert_eq!(lost.directory, root);
    };
    lost(Missing::Directory);
    assert!(!root.exists());
    std::fs::create_dir(&root).expect("made");
    lost(Missing::Verifier);
    let (key, verifier) = signer("office", &seed(7)).expect("the key");
    let written = format!("{}\n", verifier.write());
    std::fs::write(root.join(VERIFIER), &written).expect("written");
    lost(Missing::Log);
    // Nothing made in the register lost: its verifier alone, as it was.
    let held: Vec<_> = std::fs::read_dir(&root)
        .expect("listed")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    assert_eq!(held, [VERIFIER]);

    let note = Kept::open(&root, key, "office")
        .expect("begun")
        .note()
        .to_owned();
    let vault = holding(Some(&note));
    let (_, others) = signer("office", &seed(9)).expect("another key");
    std::fs::write(root.join(VERIFIER), format!("{}\n", others.write())).expect("written");
    let said = atomos_error::said(
        reopened(&project, ("office", &seed(7)), &vault)
            .expect_err("another's")
            .as_ref(),
    );
    assert!(
        said.ends_with(
            "is not the verifier of the checkpoint key the vault's register_checkpoint \
                 makes: the register is read with the key it was written with"
        ),
        "{said}"
    );
    std::fs::write(root.join(VERIFIER), &written).expect("written");
    let kept = reopened(&project, ("office", &seed(7)), &vault).expect("opened");
    assert_eq!(kept.read().checkpoint.size, 0);
    drop(kept);

    // A verifier that cannot be read is no verifier that is not there.
    std::fs::remove_file(root.join(VERIFIER)).expect("taken away");
    std::fs::create_dir(root.join(VERIFIER)).expect("in the way");
    let refused = reopened(&project, ("office", &seed(7)), &vault).expect_err("unread");
    assert!(refused.downcast_ref::<Lost>().is_none());
    assert!(
        atomos_error::said(refused.as_ref()).starts_with(&format!(
            "reading {}, the register's verifier",
            root.join(VERIFIER).display()
        )),
        "{refused:?}"
    );
}

/// A register of `office` begun in the register's directory beside
/// `project` with the tests' checkpoint key, its verifier kept: its
/// writer.
fn begun_beside(project: &std::path::Path) -> Kept<atomos_ledger::key::Composite> {
    let root = directory(project);
    let (key, verifier) = signer("office", &seed(7)).expect("the key");
    let kept = Kept::open(&root, key, "office").expect("begun");
    std::fs::write(root.join(VERIFIER), format!("{}\n", verifier.write())).expect("written");
    kept
}

/// Verifies: the coordinator's ruling on the register's floor (brief
/// registerbegunsealed, the addendum of 2026-12-30 03:37). Technique:
/// partition. Oracle: specification.
///
/// The register's writer is held to the highest checkpoint of it the
/// vault keeps: refused, naming the vault, where the vault keeps the
/// seed without it -- incomplete --, where what it keeps is no
/// checkpoint of the seed's key -- another key's, or no text -- and
/// where the register is shorter than it, put back; opened where it is
/// the register's own head or one it extends.
#[test]
fn the_writer_is_held_to_the_highest_checkpoint_the_vault_keeps() {
    let at = tempfile::tempdir().expect("a directory");
    let project = at.path().join("atomos.project.yaml");
    let mut kept = begun_beside(&project);
    let empty = kept.note().to_owned();
    let anna = PrivateKey::generate().expect("a key");
    let public = anna.public().expect("public");
    let grant = atomos_register::act::Act {
        project: "office".to_owned(),
        kind: atomos_register::act::Kind::Grant,
        id: atomos_register::act::ActId([1; 32]),
        subject: atomos_register::identity::Subject::Administrator,
        about: kept.register().key_id(&public),
        body: atomos_register::act::Body::Grant {
            person: atomos_register::act::Person([1; 16]),
            key: public,
            seeded: seed_keys(),
            expires: "2099-12-31".parse().expect("a day"),
            rights: atomos_vault::administrator::rights::Grants::full().into(),
        },
    };
    kept.offer(
        grant.signed(&anna).expect("signed"),
        1_000,
        &atomos_brake::limits::Limits::default(),
    )
    .expect("logged");
    let one = kept.note().to_owned();
    drop(kept);
    let reopening = |held: Option<&str>| {
        reopened(&project, ("office", &seed(7)), &holding(held))
            .map(|kept| kept.read().checkpoint.size)
    };
    assert_eq!(reopening(Some(&empty)).expect("extends it"), 1);
    assert_eq!(reopening(Some(&one)).expect("its own head"), 1);
    let refused = reopening(None).expect_err("incomplete");
    assert!(
        refused.downcast_ref::<Incomplete>().is_some(),
        "{refused:?}"
    );
    assert!(
        atomos_error::said(refused.as_ref()).contains(
            "keeps register_checkpoint and no register_checkpoint_held, the highest \
                 checkpoint of the register its writer kept"
        ),
        "{refused:?}"
    );
    // Another key's checkpoint, and no text: held to nothing else.
    let (other, _) = signer("office", &seed(9)).expect("another key");
    let scratch = tempfile::tempdir().expect("a directory");
    let others = Kept::open(scratch.path(), other, "office")
        .expect("begun")
        .note()
        .to_owned();
    let mut no_text = holding(None);
    no_text
        .put_generated(HELD, &Buffer::from(&[0xff, 0xfe][..]))
        .expect("put");
    let refusals = [
        reopening(Some(&others)).map(|_| ()),
        reopened(&project, ("office", &seed(7)), &no_text).map(|_| ()),
    ];
    for refused in refusals {
        let said = atomos_error::said(refused.expect_err("held to nothing").as_ref());
        assert!(
            said.starts_with("register_checkpoint_held in ")
                && said
                    .contains("is no checkpoint signed by the key its register_checkpoint makes"),
            "{said}"
        );
    }
    // The register as it stood before its act, put back: shorter than
    // the checkpoint held.
    let before = scratch.path().join("before").join("atomos.project.yaml");
    std::fs::create_dir(scratch.path().join("before")).expect("made");
    drop(begun_beside(&before));
    let said = atomos_error::said(
        reopened(&before, ("office", &seed(7)), &holding(Some(&one)))
            .expect_err("put back")
            .as_ref(),
    );
    assert!(
        said.starts_with(
            "the register of office is refused as it is held to the highest checkpoint of it \
                 the project's vault "
        ) && said.ends_with(
            "the register shown holds 0 acts, and the highest checkpoint of it held 1: a copy \
                 of it older than its newest acts was put back, which undoes them"
        ),
        "{said}"
    );
}

/// The vault of the project whose file is `file`, encrypted to `key`
/// and keeping `entries`, each with its value, laid down anew through
/// its one writer, the guard, in place of the one there.
fn vaulted(file: &std::path::Path, key: &PrivateKey, entries: &[(&str, &[u8])]) {
    let path = vault::beside(file);
    if path.exists() {
        std::fs::remove_file(&path).expect("taken away");
    }
    vault::written::forgotten(&path);
    let mut made = project::Vault::create(&[key.public().expect("public")]).expect("a vault");
    made.anchored(&vault::anchor_now(file).expect("an anchor"))
        .expect("anchored");
    for (entry, value) in entries {
        made.put_generated(entry, &Buffer::from(*value))
            .expect("put");
    }
    let mut guard = vault::Guard::taken(file).expect("taken");
    guard.write_anew(&made).expect("written");
}

/// Verifies: D-20261225-0413-3 and the addendum of 2026-12-30 03:37
/// (brief registerbegunsealed). Technique: partition. Oracle:
/// specification.
///
/// The register's writer, under the vault's lock: it begins no register
/// beside a directory the opened vault keeps no seed for, refusing it
/// as begun with another vault, and nothing written; it writes the
/// highest checkpoint held only where the vault keeps another, and
/// leaves the vault's file as it is where it keeps that head already.
#[test]
fn the_writer_begins_none_beside_a_directory_and_keeps_the_head_only_where_it_moved() {
    let at = tempfile::tempdir().expect("a directory");
    let file = project(at.path());
    let key = PrivateKey::generate().expect("a key");
    vaulted(&file, &key, &[]);
    let root = directory(&file);
    std::fs::create_dir(&root).expect("made");
    let before = std::fs::read(vault::beside(&file)).expect("the vault");
    let read = Project::read(&file).expect("the project");
    let mut guard = vault::Guard::taken(&file).expect("taken");
    let refused = opened(&mut guard, &read, &key, &Output::new(false))
        .map(|_| ())
        .expect_err("begun with another vault");
    drop(guard);
    let said = atomos_error::said(refused.as_ref());
    assert!(
        said.contains("keeps no register_checkpoint for: it was begun with another vault")
            && said.ends_with("Nothing was written"),
        "{said}"
    );
    assert_eq!(
        std::fs::read(vault::beside(&file)).expect("the vault"),
        before
    );
    assert_eq!(std::fs::read_dir(&root).expect("listed").count(), 0);
    std::fs::remove_dir(&root).expect("taken away");

    let kept = begun_beside(&file);
    let head = kept.note().to_owned();
    let seed = [7; 32];
    vaulted(&file, &key, &[(SEED, &seed[..]), (HELD, head.as_bytes())]);
    let before = std::fs::read(vault::beside(&file)).expect("the vault");
    let mut guard = vault::Guard::taken(&file).expect("taken");
    let mut opened = guard.opened_with(&key).expect("opened");
    kept_held(&mut guard, &mut opened, &kept).expect("held");
    assert_eq!(
        std::fs::read(vault::beside(&file)).expect("the vault"),
        before,
        "the head it keeps already, written again"
    );
    drop(guard);
    vaulted(
        &file,
        &key,
        &[(SEED, &seed[..]), (HELD, &b"another head"[..])],
    );
    let mut guard = vault::Guard::taken(&file).expect("taken");
    let mut opened = guard.opened_with(&key).expect("opened");
    kept_held(&mut guard, &mut opened, &kept).expect("held");
    drop(guard);
    let written = vault::opened_with(&file, &key).expect("opened");
    assert_eq!(
        written.get(HELD).expect("held").expose_secret(),
        head.as_bytes()
    );
}

/// Verifies: D-20261225-0413-3. Technique: error guessing. Oracle:
/// specification.
///
/// A register's verifier that cannot be read -- a directory in its
/// place --, read without the vault's key from the names it keeps in
/// the clear, is refused saying so, never taken for one that is not
/// there, which would say the register lost.
#[test]
fn a_verifier_that_cannot_be_read_is_refused_to_a_reader_without_the_key() {
    let at = tempfile::tempdir().expect("a directory");
    let file = project(at.path());
    let key = PrivateKey::generate().expect("a key");
    vaulted(&file, &key, &[(SEED, &[7; 32][..])]);
    let verifier = directory(&file).join(VERIFIER);
    std::fs::create_dir_all(&verifier).expect("in the way");
    let refused = super::held(&file, Sight::Unopened, &Output::kept(false).0)
        .map(|_| ())
        .expect_err("unread");
    assert!(refused.downcast_ref::<Lost>().is_none(), "{refused:?}");
    assert!(
        atomos_error::said(refused.as_ref()).starts_with(&format!(
            "reading {}, the register's verifier",
            verifier.display()
        )),
        "{refused:?}"
    );
}

/// Verifies: decision 0379 (the lock of an infrastructure machine
/// confirmed by its site); review 2 of registerbegunsealed, finding 2.
/// Technique: decision-table. Oracle: specification.
///
/// Where the names the vault keeps in the clear could not tell before
/// the key was asked whether a register was begun -- so that nothing
/// was confirmed then -- and the register the vault then opens names
/// the machine an infrastructure one, begun meanwhile, its lock is held
/// to the confirmation by its name all the same: refused under `--yes`
/// without it, taken with it; and a name given for a decision nothing
/// confirms refused. Where the early read told, it was confirmed there,
/// and is not asked again.
#[test]
fn a_lock_after_an_untold_early_read_is_confirmed_on_the_register_the_key_opened() {
    let at = tempfile::tempdir().expect("a directory");
    let file = project(at.path());
    let mut kept = begun_beside(&file);
    let anna = PrivateKey::generate().expect("a key");
    let public = anna.public().expect("public");
    let limits = atomos_brake::limits::Limits::default();
    let gw = atomos_register::identity::Id::of(
        "office",
        atomos_register::identity::Subject::Device,
        b"gw",
    );
    let acts = [
        atomos_register::act::Act {
            project: "office".to_owned(),
            kind: atomos_register::act::Kind::Grant,
            id: atomos_register::act::ActId([1; 32]),
            subject: atomos_register::identity::Subject::Administrator,
            about: kept.register().key_id(&public),
            body: atomos_register::act::Body::Grant {
                person: atomos_register::act::Person([1; 16]),
                key: public,
                seeded: seed_keys(),
                expires: "2099-12-31".parse().expect("a day"),
                rights: atomos_vault::administrator::rights::Grants::full().into(),
            },
        },
        atomos_register::act::Act {
            project: "office".to_owned(),
            kind: atomos_register::act::Kind::Admit,
            id: atomos_register::act::ActId([2; 32]),
            subject: atomos_register::identity::Subject::Device,
            about: gw,
            body: atomos_register::act::Body::Admission(atomos_register::act::Admission {
                identity: b"gw".to_vec(),
                name: Some("gw".to_owned()),
                site: Some("berlin".to_owned()),
                class: None,
                owner: None,
                role: atomos_register::act::Role::Infrastructure,
                checkpoint: None,
                device: None,
                keys: Vec::new(),
            }),
        },
    ];
    for act in acts {
        kept.offer(act.signed(&anna).expect("signed"), 1_000, &limits)
            .expect("logged");
    }
    let read = Project::read(&file).expect("the project");
    let output = Output::new(false);
    let performance = crate::vault::Performance::Performed(crate::vault::Asking::holding(
        PrivateKey::generate().expect("a key"),
    ));
    let lock = |told, yes| {
        after_the_key(
            &read,
            (told, Some(kept.read())),
            ("gw", &atomos_register::act::Kind::Lock),
            (yes, &performance),
            &output,
        )
    };
    let said = atomos_error::said(
        lock(Begun::Untold, (true, None))
            .map(|_| ())
            .expect_err("unconfirmed")
            .as_ref(),
    );
    assert!(
        said.starts_with("locking gw is confirmed by its name, under --yes as well: --yes=gw.")
            && said.ends_with("Nothing was locked"),
        "{said}"
    );
    let (about, held) = lock(Begun::Untold, (true, Some("gw"))).expect("confirmed");
    assert_eq!(about, gw);
    assert_eq!(
        held.admission.role,
        atomos_register::act::Role::Infrastructure
    );
    // Told early, it was confirmed before the key was asked.
    lock(Begun::Kept, (true, None)).expect("confirmed before");
    let said = atomos_error::said(
        after_the_key(
            &read,
            (Begun::Halfway, Some(kept.read())),
            ("gw", &atomos_register::act::Kind::Unlock),
            ((true, Some("gw")), &performance),
            &output,
        )
        .map(|_| ())
        .expect_err("a name nothing reads")
        .as_ref(),
    );
    assert!(
        said.starts_with("--yes=gw confirms the lock of an infrastructure machine"),
        "{said}"
    );
}

/// A project of two machines at one site, without a plane, in `at`.
fn project(at: &std::path::Path) -> std::path::PathBuf {
    let file = at.join("atomos.project.yaml");
    std::fs::write(
        &file,
        "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  \
             - name: gw\n    instances: one\n  - name: laptop\n    instances: one\n",
    )
    .expect("a project");
    for machine in ["gw", "laptop"] {
        std::fs::write(
            at.join(format!("{machine}.atomos.yaml")),
            format!("# {machine}, with nothing to build\n"),
        )
        .expect("a machine");
    }
    atomos_config::recommended::write(at).expect("its choices written");
    file
}

/// Verifies: D-20261225-0413-3. Technique: partition. Oracle:
/// specification.
///
/// Where whether the vault or the register's directory is there cannot
/// be told -- a link to itself in its place -- the register is refused
/// to a push and to the ledger, saying which, never read as none.
#[test]
fn a_vault_or_register_whose_presence_cannot_be_told_is_refused() {
    let at = tempfile::tempdir().expect("a directory");
    let file = project(at.path());
    let key = PrivateKey::generate().expect("a key");
    for (place, said) in [
        (crate::vault::beside(&file), "the project's vault"),
        (directory(&file), "the register's directory"),
    ] {
        std::os::unix::fs::symlink(&place, &place).expect("a loop");
        for refused in [
            super::pushable(&file, ("gw", &key), &Output::new(false)).expect_err("refused"),
            super::held(&file, Sight::Unopened, &Output::kept(false).0)
                .map(|_| ())
                .expect_err("refused"),
        ] {
            let text = atomos_error::said(refused.as_ref());
            assert!(
                text.starts_with(&format!("looking for {}, {said}", place.display())),
                "{text}"
            );
        }
        std::fs::remove_file(&place).expect("taken away");
    }
    super::pushable(&file, ("gw", &key), &Output::new(false)).expect("no register: pushed");
    let held = super::held(&file, Sight::Unopened, &Output::kept(false).0).expect("none");
    assert_eq!(held.told, Begun::NoVault);
}

/// Verifies: D-20261225-0413-3. Technique: partition. Oracle: the
/// coordinator's ruling of 2026-12-29 on decision 0349 -- the ledger's
/// entries go into the same protected list as the register's.
///
/// The vault's commands refuse to change the ledger's seed and its
/// highest checkpoint held as they refuse the register's seeds, each
/// said as its own; any other entry is anyone's.
#[test]
fn the_ledger_s_entries_in_the_vault_are_kept_as_the_register_s() {
    for (entry, said) in [
        (crate::ledger::SEED, "for the project ledger"),
        (crate::ledger::ORIGIN, "for the project ledger"),
        (crate::ledger::HELD, "for the project ledger"),
        (SEED, "for the project's register"),
        (BEGUN, "for the project's register"),
        (HELD, "for the project's register"),
    ] {
        assert!(super::ENTRIES.contains(&entry), "{entry}");
        let refused = super::untouched(entry).expect_err("kept");
        let text = atomos_error::said(refused.as_ref());
        assert!(
            text.starts_with(&format!("{entry:?}: atomos keeps this entry {said}")),
            "{text}"
        );
        assert!(text.ends_with("Nothing was written"), "{text}");
    }
    super::untouched("wlan-office").expect("anyone's");
}

mod pending {
    //! What becomes of an act pending in the register's directory.

    use super::super::taken_away_if_still;

    #[test]
    fn an_act_kept_anew_after_the_one_read_was_taken_away_is_left_to_its_command() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("pending");
        std::fs::write(&file, "one command's act").expect("kept");
        let opened = std::fs::File::open(&file).expect("opened");
        // Taken away by its own command, and another command's act kept
        // under the name meanwhile: left to it.
        std::fs::remove_file(&file).expect("taken away");
        std::fs::write(&file, "another command's act").expect("kept");
        taken_away_if_still(&file, &opened).expect("looked at");
        assert_eq!(
            std::fs::read_to_string(&file).expect("still there"),
            "another command's act"
        );
        // The name holding what was opened: taken away.
        let opened = std::fs::File::open(&file).expect("opened");
        taken_away_if_still(&file, &opened).expect("taken away");
        assert!(!file.exists());
        // Nothing there: nothing to take away.
        taken_away_if_still(&file, &opened).expect("nothing to take away");
    }
}

/// Technique: error guessing. Oracle: the form leaves an unsigned
/// statement's subject to its caller (decision 0349 as amended
/// 2026-12-31): what the register's commands could not sign is said
/// with the act it is, its kind -- here one the form refuses, an unknown
/// kind under a known kind's word.
#[test]
fn an_act_the_form_does_not_sign_is_said_with_the_act_it_is() {
    use atomos_register::act::{Body, Kind};
    use atomos_register::identity::{Id, Subject};

    let key = PrivateKey::generate().expect("a key");
    let act = super::act(
        "office",
        Kind::Unknown("lock".to_owned()),
        (Subject::Device, Id([7; 32])),
        Body::Fields(Vec::new()),
    )
    .expect("an act");
    let said = format!("{:#}", signed_by(act, &key).expect_err("refused"));
    assert!(
        said.starts_with(
            "signing the register's act `lock`: it is no statement of the one form: \
             \"atomos-register/lock\" is no namespace"
        ),
        "{said}"
    );
}

/// Verifies: decision 0379. Technique: partition. Oracle: specification.
///
/// Each right a register's grants name that this version does not know
/// is said once a run, by its words, the key and the entry, at the
/// warning level, however often the register is read: none where it
/// names none.
#[test]
fn each_right_this_version_does_not_know_is_said_once_a_run() {
    use atomos_register::act::{Act, ActId, Body, Kind, Person};
    use atomos_register::identity::{Id, Subject};
    use atomos_register::kept::{Read, UnknownGrant};
    use atomos_vault::administrator::rights::Grants;

    let key = PrivateKey::generate().expect("a key");
    let public = key.public().expect("public");
    let act = Act {
        project: "office".to_owned(),
        kind: Kind::Grant,
        id: ActId([3; 32]),
        subject: Subject::Administrator,
        about: Id([4; 32]),
        body: Body::Grant {
            person: Person([5; 16]),
            key: public.clone(),
            seeded: atomos_vault::administrator::seed::Seed::generate()
                .expect("a seed")
                .identity()
                .and_then(|identity| identity.public())
                .expect("its keys"),
            expires: atomos_vault::administrator::Day::at(4_102_444_800),
            rights: Grants::full().into(),
        },
    };
    let text = act.signed(&key).expect("signed").text().replacen(
        "right full\n",
        "right audit\nright administer images laptops\n",
        1,
    );
    let read = atomos_register::act::read(text.as_bytes()).expect("it reads");
    let rights = read.act().body.rights().expect("rights");
    let (output, kept) = Output::kept(false);
    let mut register = Read::empty("office");
    super::said_unknown(&register, &output);
    assert_eq!(kept.status(), "");
    register.unknown = rights
        .unknown()
        .map(|right| UnknownGrant {
            index: 7,
            act: read.act().id,
            key: public.clone(),
            right: right.clone(),
        })
        .collect();
    super::said_unknown(&register, &output);
    super::said_unknown(&register, &output);
    let fingerprint = public.fingerprint();
    assert_eq!(
        kept.status(),
        format!(
            "warning[register-right-unknown]: this version does not know the right `audit` \
             granted to {fingerprint} at entry 7; it gives nothing here\n\
             warning[register-right-unknown]: this version does not know the right \
             `administer images laptops` granted to {fingerprint} at entry 7; it gives \
             nothing here\n"
        )
    );
}

/// The table of standing of the project whose file is `file`, read as
/// the names its vault keeps in the clear tell whether its register was
/// begun.
fn unopened(file: &std::path::Path, output: &Output) -> Option<Vec<u8>> {
    super::standing(file, Sight::Unopened, output).expect("read")
}

/// Verifies: REQ-REVOCATION-34. Technique: partition. Oracle:
/// specification (0379 item 15 as amended on 2026-12-31: a project
/// without a plane carries the table of standing its command line
/// compiles, never the register's log or a list of administrators; a
/// project with a plane carries none).
///
/// A project that keeps no register carries no table, nor one whose
/// register stands no key and locks none; one whose register locked a
/// key carries the table that locks it, of the moment it was logged,
/// and no administrator's key in it; an entry of its log that does not
/// read refuses no build and is said by its place (the coordinator's
/// ruling 1 on the block's review: compiled per entry); the same
/// project with a plane carries none.
#[test]
fn the_image_carries_the_table_of_standing_of_a_project_without_a_plane() {
    let at = tempfile::tempdir().expect("a directory");
    let file = project(at.path());
    let output = Output::new(false);
    assert_eq!(unopened(&file, &output), None);
    // Begun as the vault says it: the seed kept, the register beside it.
    let admin = PrivateKey::generate().expect("a key");
    vaulted(&file, &admin, &[(SEED, &[7; 32])]);
    let root = directory(&file);
    std::fs::create_dir(&root).expect("made");
    let (key, verifier) = signer("office", &seed(7)).expect("the key");
    std::fs::write(root.join(VERIFIER), format!("{}\n", verifier.write())).expect("written");
    let mut kept = Kept::open(&root, key, "office").expect("begun");
    let anna = PrivateKey::generate().expect("a key");
    let public = anna.public().expect("public");
    let act = |kind, subject, about, body| atomos_register::act::Act {
        project: "office".to_owned(),
        kind,
        id: atomos_register::act::ActId::new().expect("an id"),
        subject,
        about,
        body,
    };
    let founding = act(
        atomos_register::act::Kind::Grant,
        atomos_register::identity::Subject::Administrator,
        kept.register().key_id(&public),
        atomos_register::act::Body::Grant {
            person: atomos_register::act::Person([1; 16]),
            key: public.clone(),
            seeded: atomos_vault::administrator::seed::Seed::generate()
                .expect("a seed")
                .identity()
                .and_then(|identity| identity.public())
                .expect("its keys"),
            expires: "2027-12-25".parse().expect("a day"),
            rights: atomos_vault::administrator::rights::Grants::full().into(),
        },
    );
    let limits = atomos_brake::limits::Limits::default();
    kept.offer(founding.signed(&anna).expect("signed"), 1_000, &limits)
        .expect("logged");
    drop(kept);
    assert_eq!(unopened(&file, &output), None, "nothing stands");
    let (key, _) = signer("office", &seed(7)).expect("the key");
    let mut kept = Kept::open(&root, key, "office").expect("opened");
    let digest = [0x70; 32];
    let key_subject = atomos_register::identity::Subject::Key;
    let lock = act(
        atomos_register::act::Kind::Lock,
        key_subject,
        atomos_register::identity::Id::of("office", key_subject, &digest),
        atomos_register::act::Body::Digest(digest),
    );
    kept.offer(lock.signed(&anna).expect("signed"), 2_000, &limits)
        .expect("logged");
    let table = atomos_register::answer::compile(kept.read(), u64::MAX)
        .expect("a table")
        .table;
    drop(kept);
    let carried = super::standing(&file, Sight::Unopened, &output)
        .expect("read")
        .expect("a table");
    assert_eq!(carried, table.write());
    assert_eq!(table.moment().0, 2_000);
    assert_eq!(table.rows(), []);
    let locked: Vec<[u8; 32]> = table.locked().iter().map(|locked| locked.digest).collect();
    assert_eq!(locked, [digest]);
    // An entry that does not read, appended past the writer's rule.
    let (key, _) = signer("office", &seed(7)).expect("the key");
    let mut log = atomos_ledger::log::Log::open(
        atomos_ledger::store::Directory::open(&root).expect("the store"),
        key,
        &super::origin("office"),
    )
    .expect("the log");
    log.append(&[b"atomos-register-entry\nlogged now\n".as_slice()], None)
        .expect("appended");
    drop(log);
    let (said, kept) = Output::kept(false);
    assert_eq!(unopened(&file, &said), Some(table.write()));
    let said = kept.status();
    assert!(
        said.contains(
            "entry 3 of the admission register of office, counted from one, counts for \
             nothing"
        ) && !said.contains("entry 2"),
        "{said}"
    );
    let planed = std::fs::read_to_string(&file).expect("read") + "plane: gw\n";
    std::fs::write(&file, planed).expect("written");
    assert_eq!(unopened(&file, &output), None);
}

/// Verifies: REQ-REVOCATION-34. Technique: equivalence. Oracle:
/// specification (the review's finding 4 of 2026-12-31: an entry is
/// said by its place counted from one, and the register's error, which
/// counts from nought, is never said beside it).
///
/// An entry the register's rule refuses is said by the rule's words
/// alone; any other error by its own. A cause said by the register's
/// error whole would name the entry's place a second time, from nought.
#[test]
fn a_refused_entry_is_said_by_its_cause_alone() {
    use atomos_register::kept;
    let refusal = atomos_register::standing::Refusal::Inapplicable {
        kind: "revoke".to_owned(),
        subject: atomos_register::identity::Subject::Key,
    };
    let rule = atomos_error::said(&refusal);
    let unruled = kept::Error::Unruled {
        index: 2,
        why: refusal,
    };
    assert_eq!(super::refused_cause(&unruled), rule);
    assert!(!rule.contains("entry 2"), "{rule}");
    let absent = kept::Error::Absent {
        path: "/nowhere".to_owned(),
    };
    assert_eq!(super::refused_cause(&absent), atomos_error::said(&absent));
}

/// Verifies: REQ-REVOCATION-34. Technique: partition. Oracle:
/// specification (0415 item 6 as amended 2026-12-29: the pinned key of
/// each machine's update receiver is a row of the table; simpler-r53-7:
/// for each machine without a plane whose receiver stands).
///
/// A named device whose build wrote its receiver's public key beside the
/// project is taken by the digest of that key; a device whose build
/// wrote none, and a subject without a name, by none; a file there that
/// is no public key refuses the build, naming how the key is made anew.
/// A reading that skipped a key it could not read would compile a table
/// without the receiver's row, and every push to it would be refused.
#[test]
fn each_device_s_receiver_is_taken_by_the_key_its_build_wrote() {
    use atomos_register::act::{Act, ActId, Admission, Body, Kind, Person, Role};
    use atomos_register::identity::{Id, Subject};
    let at = tempfile::tempdir().expect("a directory");
    let file = project(at.path());
    let root = directory(&file);
    std::fs::create_dir(&root).expect("made");
    let (key, _) = signer("office", &seed(7)).expect("the key");
    let mut kept = Kept::open(&root, key, "office").expect("begun");
    let anna = PrivateKey::generate().expect("a key");
    let public = anna.public().expect("public");
    let act = |kind, subject, about, body| Act {
        project: "office".to_owned(),
        kind,
        id: ActId::new().expect("an id"),
        subject,
        about,
        body,
    };
    let limits = atomos_brake::limits::Limits::default();
    let founding = act(
        Kind::Grant,
        Subject::Administrator,
        kept.register().key_id(&public),
        Body::Grant {
            person: Person([1; 16]),
            key: public.clone(),
            seeded: atomos_vault::administrator::seed::Seed::generate()
                .expect("a seed")
                .identity()
                .and_then(|identity| identity.public())
                .expect("its keys"),
            expires: "2027-12-25".parse().expect("a day"),
            rights: atomos_vault::administrator::rights::Grants::full().into(),
        },
    );
    kept.offer(founding.signed(&anna).expect("signed"), 1_000, &limits)
        .expect("logged");
    for (logged, name) in [(2_000, Some("gw")), (3_000, Some("laptop")), (4_000, None)] {
        let identity = format!("identity of {name:?}").into_bytes();
        let admission = Admission {
            identity: identity.clone(),
            name: name.map(str::to_owned),
            site: None,
            class: None,
            owner: None,
            role: Role::Endpoint,
            checkpoint: None,
            device: None,
            keys: Vec::new(),
        };
        let admit = act(
            Kind::Admit,
            Subject::Device,
            Id::of("office", Subject::Device, &identity),
            Body::Admission(admission),
        );
        kept.offer(admit.signed(&anna).expect("signed"), logged, &limits)
            .expect("logged");
    }
    let keys = crate::material::beside(&file);
    std::fs::create_dir_all(&keys).expect("the project's keys");
    let written = keys.join(atomos_config::schema::vault::receiver_public_file("gw"));
    let (_, made) = atomos_cryptography::tls::Identity::generated().expect("a key");
    std::fs::write(&written, &made).expect("written");
    let pin = atomos_cryptography::tls::Pin::read(&made).expect("a pin");
    assert_eq!(
        super::receivers(&file, kept.register()).expect("read"),
        [("gw".to_owned(), pin.digest())]
    );
    std::fs::write(&written, "ssh-ed25519 AAAAkey gw\n").expect("written");
    let refused = super::receivers(&file, kept.register()).expect_err("no public key");
    let said = atomos_error::said(refused.as_ref());
    assert!(
        said.starts_with(&format!(
            "{} is not the one public key the build writes: `atomos key rotate receiver --of \
             gw` makes the key anew",
            written.display()
        )),
        "{said}"
    );
}

/// Verifies: REQ-REVOCATION-34. Technique: partition. Oracle:
/// specification (simpler-r82-1; D-20261225-0413-3: whether a register
/// was begun is the vault's to say, never its directory's presence).
///
/// The table of standing is read as the vault says the register was
/// begun: a vault that keeps the seed beside no register's directory is
/// the register lost -- a build refused, the vault opened or not, never an
/// image without its table --, and the names it keeps in the clear tell it
/// ([`super::untold`] false); a vault that keeps no seed cannot be told
/// by its names from one whose seed's name was taken out, which a build
/// asks the opened vault, and the opened vault that keeps none carries no
/// table; a register's directory beside such a vault is refused.
#[test]
fn the_table_of_standing_is_read_as_the_vault_says_the_register_was_begun() {
    let at = tempfile::tempdir().expect("a directory");
    let file = project(at.path());
    let output = Output::new(false);
    let admin = PrivateKey::generate().expect("a key");
    vaulted(&file, &admin, &[(SEED, &[7; 32])]);
    assert!(!super::untold(&file).expect("told"));
    let opened = vault::opened_with(&file, &admin).expect("opened");
    for sight in [Sight::Unopened, Sight::Opened(&opened)] {
        let refused = super::standing(&file, sight, &output).expect_err("lost");
        let lost = refused.downcast_ref::<Lost>().expect("lost");
        assert_eq!(lost.missing, Missing::Directory);
    }
    vaulted(&file, &admin, &[]);
    assert!(super::untold(&file).expect("told"));
    assert_eq!(
        super::standing(&file, Sight::Unopened, &output).expect("none told"),
        None
    );
    let opened = vault::opened_with(&file, &admin).expect("opened");
    assert_eq!(
        super::standing(&file, Sight::Opened(&opened), &output).expect("none begun"),
        None
    );
    std::fs::create_dir(directory(&file)).expect("made");
    for sight in [Sight::Unopened, Sight::Opened(&opened)] {
        let refused = super::standing(&file, sight, &output).expect_err("unseeded");
        assert!(refused.downcast_ref::<Lost>().is_none(), "{refused:?}");
    }
}
