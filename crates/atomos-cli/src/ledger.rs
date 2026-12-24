// SPDX-License-Identifier: Apache-2.0

//! The project ledger as the project's replica holds it (decision 0349,
//! research `project-store.md` §6.14): `atomos ledger list`, every act in
//! order, and `atomos ledger verify`, the whole ledger verified and what it
//! says of the project now.
//!
//! Both read the replica beside the project's file and verify every entry
//! where it stands, as every replica does when it opens; neither writes. A
//! ledger put back under the checkpoint the replica verified last, a fork
//! of it, or an entry that does not hold is said as the refusal it is, and
//! nothing of it is listed.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_project_ledger::replica::{ENDING, Replica};
use atomos_project_ledger::rights::Admitter;
use atomos_project_ledger::verify::{Accepted, Party};
use atomos_vault::administrator::rights::Right;

use crate::command_line::arguments::Ledgers;
use crate::reading;

/// `atomos ledger <verb>`.
///
/// # Errors
///
/// As [`opened`].
pub(crate) fn command(what: &Ledgers) -> Result<(), Error> {
    let (project, said): (_, fn(&Path, &Replica) -> String) = match what {
        Ledgers::List { project } => (project, listed),
        Ledgers::Verify { project } => (project, verified),
    };
    let project = reading::found(project.as_deref())?;
    let replica = opened(&project)?;
    atomos_output::answer(&said(&replica_of(&project), &replica));
    Ok(())
}

/// The replica of the project whose file is `project`: beside it, its
/// ending [`ENDING`].
pub(crate) fn replica_of(project: &Path) -> PathBuf {
    crate::program::beside(project, ENDING)
}

/// The replica of the project whose file is `project`, opened and
/// verified whole.
///
/// # Errors
///
/// A project that keeps no ledger, and every refusal of the replica's.
fn opened(project: &Path) -> Result<Replica, Error> {
    let root = replica_of(project);
    anyhow::ensure!(
        root.is_dir(),
        "{} keeps no ledger: {} is not there. The administrators' acts are entries of it once \
         `atomos admin` writes them (roadmap M9.43)",
        project.display(),
        root.display()
    );
    Replica::open(&root).with_context(|| format!("{} does not verify", root.display()))
}

/// Who signed, for a person: an administrator by their admission's digest,
/// or the recovery key.
fn party(party: &Party) -> String {
    match party {
        Party::Administrator(id) => format!("the administrator {id}"),
        Party::Recovery => "the recovery key".to_owned(),
    }
}

/// One entry's lines: its position, day, kind and digest, then who signed.
fn entry(accepted: &Accepted) -> String {
    let mut text = format!(
        "{} {} {} {}\n",
        accepted.position,
        accepted.entry.day,
        accepted.entry.kind(),
        accepted.digest
    );
    for (place, signer) in accepted.signers.iter().enumerate() {
        let role = if place == 0 { "by" } else { "co-signed by" };
        let _ = writeln!(text, "  {role} {}", party(signer));
    }
    text
}

/// `count` entries, said as a person counts them.
fn entries(count: u64) -> String {
    if count == 1 {
        "1 entry".to_owned()
    } else {
        format!("{count} entries")
    }
}

/// `atomos ledger list`: the replica's heading, then every entry in order.
fn listed(root: &Path, replica: &Replica) -> String {
    let mut text = format!(
        "The project ledger in {}: {}, each verified where it stands (decision 0349).\n",
        root.display(),
        entries(replica.entries().len() as u64)
    );
    for accepted in replica.entries() {
        text.push_str(&entry(accepted));
    }
    text
}

/// `atomos ledger verify`: the checkpoint verified, then what the ledger
/// says of the project at its head.
fn verified(root: &Path, replica: &Replica) -> String {
    let checkpoint = replica.checkpoint();
    let state = replica.state();
    let rights = state.rights();
    let mut text = format!(
        "The project ledger in {} holds: {}, each verified where it stands, the tree's \
         root {} the checkpoint's, and the checkpoint the one verified last or an extension of \
         it (decision 0349).\n",
        root.display(),
        entries(checkpoint.size),
        hex::encode(checkpoint.root)
    );
    let _ = writeln!(
        text,
        "Administrators: {}, owners among them: {}.",
        rights.administrators().count(),
        rights.holding(Right::Full)
    );
    for administrator in rights.administrators() {
        let by = match administrator.admitted_by {
            Admitter::Itself => "admitted themselves".to_owned(),
            Admitter::Administrator(admitter) => format!("admitted by {admitter}"),
            Admitter::Recovery(position) => {
                format!("admitted by the recovery key at entry {position}")
            }
        };
        let rights = administrator.appointed.grants.said();
        let _ = writeln!(
            text,
            "  {}: {}, at entry {}; {}",
            administrator.id,
            by,
            administrator.admitted,
            rights.trim_end().replace('\n', "; ")
        );
    }
    match rights.recovery() {
        Some(recovery) => {
            let waiting = rights
                .uses()
                .iter()
                .filter(|used| used.acknowledged.is_none())
                .count();
            let _ = writeln!(
                text,
                "The recovery key {} was vouched for at entry {}; it signed {}, {} of them \
                 waiting for an owner's acknowledgement.",
                recovery.key.fingerprint(),
                recovery.vouched,
                entries(rights.uses().len() as u64),
                waiting
            );
        }
        None => text.push_str("No recovery key was vouched for.\n"),
    }
    match state.published() {
        Some(version) => {
            let _ = writeln!(text, "The version published: {version}.");
        }
        None => text.push_str("No version was published.\n"),
    }
    text
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use atomos_ledger::key::Composite;
    use atomos_project_ledger::entry::{Appointed, Body, Entry, Keyed};
    use atomos_project_ledger::replica::Writer;
    use atomos_secret::Key;
    use atomos_statement::{Digest, Signed};
    use atomos_vault::administrator::PrivateKey;
    use atomos_vault::administrator::rights::Grants;

    use super::{command, listed, opened, replica_of, verified};
    use crate::command_line::arguments::Ledgers;

    /// The project's people: its first owner, a second, a third the
    /// recovery key let in, and the recovery key.
    struct People {
        first: PrivateKey,
        second: PrivateKey,
        third: PrivateKey,
        recovery: PrivateKey,
    }

    /// A key's days: made 2026-12-01, good for a year.
    fn keyed(key: &PrivateKey) -> Keyed {
        Keyed {
            key: key.public().expect("a key"),
            created: "2026-12-01".parse().expect("a day"),
            expires: "2027-12-01".parse().expect("a day"),
        }
    }

    /// An owner's admission of `key`.
    fn owner(key: &PrivateKey) -> Body {
        Body::Admission {
            key: keyed(key),
            person: Digest::of(
                "atomos test",
                key.public().expect("a key").to_string().as_bytes(),
            ),
            appointed: Appointed {
                external: false,
                grants: Grants::full(),
            },
        }
    }

    /// `body` appended at the writer's head, signed by `signers`: its digest.
    fn appended(writer: &mut Writer<Composite>, body: Body, signers: &[&PrivateKey]) -> Digest {
        let entry = Entry {
            day: "2026-12-24".parse().expect("a day"),
            after: writer.state().seen(),
            body,
        };
        let mut signed =
            Signed::made(entry.statement().expect("a statement"), signers[0]).expect("signed");
        for signer in &signers[1..] {
            signed.cosign(signer).expect("co-signed");
        }
        writer.append(&signed.bytes()).expect("appended").digest
    }

    /// A project in `directory` whose replica holds its first owner's
    /// admission and, where `whole`, the recovery key, a second owner, a
    /// third the recovery key let in, and a version proposed, approved and
    /// published: its file.
    fn project(directory: &Path, whole: bool) -> PathBuf {
        let file = directory.join(atomos_config::project::FILE);
        fs::write(&file, "").expect("a project's file");
        let signer = Composite::new("atomos-project/office", &Key::new(Box::new([1; 32])))
            .expect("a composite key");
        let mut writer =
            Writer::create(&replica_of(&file), "atomos-project/office", signer).expect("made");
        let people = People {
            first: PrivateKey::generate().expect("a key"),
            second: PrivateKey::generate().expect("a key"),
            third: PrivateKey::generate().expect("a key"),
            recovery: PrivateKey::generate().expect("a key"),
        };
        appended(&mut writer, owner(&people.first), &[&people.first]);
        if whole {
            let recovery = Body::RecoveryKey {
                key: keyed(&people.recovery).key,
                created: keyed(&people.recovery).created,
            };
            appended(&mut writer, recovery, &[&people.first]);
            appended(
                &mut writer,
                owner(&people.second),
                &[&people.first, &people.recovery],
            );
            appended(&mut writer, owner(&people.third), &[&people.recovery]);
            let plan = Digest::of("atomos test", b"a plan");
            let version = Body::Version {
                parent: None,
                tree: Digest::of("atomos test", b"a tree"),
                message: "a version".to_owned(),
            };
            let version = appended(&mut writer, version, &[&people.first]);
            // The third owner approves: the second, whom the first added
            // today, is no second pair of eyes for the first's acts.
            let approval = appended(
                &mut writer,
                Body::Approval { version, plan },
                &[&people.third],
            );
            let publish = Body::Publish {
                version,
                plan,
                approvals: vec![approval],
            };
            appended(&mut writer, publish, &[&people.first]);
        }
        file
    }

    #[test]
    fn the_list_says_every_entry_in_order_with_who_signed_it() {
        // Technique: example; oracle: research `project-store.md` §6.14 --
        // `ledger list`, "the acts" -- each by its position, day, kind,
        // digest and signers.
        let directory = tempfile::tempdir().expect("a directory");
        let file = project(directory.path(), true);
        let replica = opened(&file).expect("it opens");
        let text = listed(&replica_of(&file), &replica);
        let lines: Vec<&str> = text.lines().collect();
        assert!(
            lines[0].ends_with("7 entries, each verified where it stands (decision 0349)."),
            "{text}"
        );
        assert!(
            lines[1].starts_with("0 2026-12-24 admin.admit sha512:"),
            "{text}"
        );
        assert!(
            lines[2].starts_with("  by the administrator sha512:"),
            "{text}"
        );
        assert!(
            lines[3].starts_with("1 2026-12-24 recovery.key sha512:"),
            "{text}"
        );
        assert!(
            lines[7].starts_with("  co-signed by the recovery key"),
            "{text}"
        );
        assert!(lines[9].starts_with("  by the recovery key"), "{text}");
        assert!(text.contains("\n6 2026-12-24 publish sha512:"), "{text}");
    }

    #[test]
    fn verify_says_the_checkpoint_the_administrators_and_the_recovery_key() {
        // Technique: example; oracle: research `project-store.md` §6.14 --
        // `ledger verify`, "verify the whole ledger" -- and decision 0096's
        // list of who holds what.
        let directory = tempfile::tempdir().expect("a directory");
        let file = project(directory.path(), true);
        let replica = opened(&file).expect("it opens");
        let text = verified(&replica_of(&file), &replica);
        assert!(
            text.contains("holds: 7 entries, each verified where it stands"),
            "{text}"
        );
        assert!(
            text.contains("Administrators: 3, owners among them: 3."),
            "{text}"
        );
        assert!(
            text.contains(": admitted themselves, at entry 0; right: full"),
            "{text}"
        );
        assert!(text.contains(": admitted by sha512:"), "{text}");
        assert!(
            text.contains(": admitted by the recovery key at entry 3, at entry 3"),
            "{text}"
        );
        assert!(
            text.contains("was vouched for at entry 1; it signed 2 entries, 2 of them waiting"),
            "{text}"
        );
        assert!(text.contains("The version published: sha512:"), "{text}");
        let alone = tempfile::tempdir().expect("a directory");
        let file = project(alone.path(), false);
        let text = verified(&replica_of(&file), &opened(&file).expect("it opens"));
        assert!(text.contains("holds: 1 entry, each verified"), "{text}");
        assert!(text.contains("No recovery key was vouched for."), "{text}");
        assert!(text.contains("No version was published."), "{text}");
    }

    #[test]
    fn both_verbs_read_the_project_named_and_write_nothing() {
        // Technique: example through the command's own entry; oracle:
        // CLI-010 -- `list` and `verify` change no state.
        let directory = tempfile::tempdir().expect("a directory");
        let file = project(directory.path(), false);
        let before = fs::read(replica_of(&file).join("ledger.verified")).expect("kept");
        for what in [
            Ledgers::List {
                project: Some(directory.path().to_owned()),
            },
            Ledgers::Verify {
                project: Some(file.clone()),
            },
        ] {
            command(&what).expect("it says");
        }
        assert_eq!(
            fs::read(replica_of(&file).join("ledger.verified")).expect("kept"),
            before
        );
    }

    #[test]
    fn a_project_without_a_replica_is_said_to_keep_no_ledger() {
        // Technique: equivalence class (no replica); oracle: decision 0349
        // -- the replica beside the project's file, its absence said.
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join(atomos_config::project::FILE);
        fs::write(&file, "").expect("a project's file");
        let said = atomos_error::said(opened(&file).expect_err("no ledger").as_ref());
        assert!(said.contains("keeps no ledger"), "{said}");
        fs::create_dir(replica_of(&file)).expect("an empty directory");
        let said = atomos_error::said(opened(&file).expect_err("no trust").as_ref());
        assert!(said.contains("does not verify"), "{said}");
    }
}
