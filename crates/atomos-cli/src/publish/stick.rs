// SPDX-License-Identifier: Apache-2.0

//! A version signed for a machine's installer stick (Q-471): the one way
//! of decision 0098 a machine with no network takes, signed by the same
//! steps a publication signs each hop by -- the administrator's key, the
//! velocity brake's count and its approval, the store of the versions
//! given -- so that the writer under atomos Setup holds it to what a
//! pushed version is held to.

use std::path::Path;

use anyhow::{Context as _, Error};
use atomos_output::Output;
use atomos_update::push::OnQuorum;
use atomos_vault::administrator::{Day, PrivateKey};

use super::store::{self, Store};
use super::{Carrier, Publishing, signed_for, signer};
use crate::reading;

/// The days a version on a stick is good for at least, written: a
/// manifest signed before with fewer left is signed anew for the stick --
/// approved again where an approval is wanted -- rather than carried to a
/// machine that refuses it before the stick is used (the coordinator,
/// 2026-12-30).
pub(crate) const DAYS_LEFT: i64 = 14;

/// A version signed for a machine's installer stick, as [`for_the_stick`]
/// signs it: the manifest, and the approval kept beside it where one names
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Signed {
    /// The manifest, signed.
    pub(crate) manifest: Vec<u8>,
    /// The last day the machine takes it on.
    pub(crate) expires: Day,
    /// The approval of it, by its file's name as the writer asks for it
    /// (`approval.<SHA-256>`), where the store keeps one.
    pub(crate) approval: Option<(String, Vec<u8>)>,
}

/// The finished build at `uki` of the machine `place` names -- held to its
/// record and its db certificate already -- signed with `key` for the
/// machine's installer stick (Q-471): kept in the machine's store beside
/// `keys` as a publication keeps it -- and pruned as one prunes it -- and signed as each hop of one is
/// ([`super::signed_for`]) -- counted by the velocity brake against the one
/// published before, recorded, and held back until approved where the
/// brake wants an approval -- for the version the stick carries, which a
/// machine at any version takes as the last hop of its chain
/// ([`store::carried`]). Nothing reaches a machine here: the writer it is
/// written by is the machine's, under atomos Setup started from the stick.
///
/// # Errors
///
/// A key the project does not admit, a machine the admission register
/// locked, wiped or revoked, a store another command holds, a build that
/// cannot be kept, a version older than one kept of a newer
/// release, a manifest held back until approved, or one that cannot be
/// signed or kept.
pub(crate) fn for_the_stick(
    place: &reading::Place,
    (uki, keys): (&Path, &Path),
    key: &PrivateKey,
    output: &Output,
) -> Result<Signed, Error> {
    let reading::Place::Machine { project, name, .. } = place else {
        anyhow::bail!("a version is signed for a machine of a project: name the machine's file");
    };
    let project_name = project.project().name.value.clone();
    let administrator = signer(project, key)?;
    // The admission register before every version signed for a machine,
    // pushed or carried (decision 0379 item 15).
    crate::register::pushable(project.file(), (name, key), output)
        .with_context(|| format!("no version is signed for the stick of {name}"))?;
    let store = Store::at(keys.join(store::DIRECTORY), store::LOCK_WAIT)?;
    // No stick takes a machine back: a version newer than this one kept --
    // published or laid on a stick before -- may run there already. Asked
    // before it is kept, as what is kept is a barrier's candidate.
    let record_at = uki.with_extension("manifest.json");
    let version = std::fs::read_to_string(&record_at)
        .ok()
        .and_then(|record| atomos_engine::manifest::version(&record))
        .with_context(|| format!("{} names no version", record_at.display()))?;
    let (before, _) = store.kept()?;
    if let Some(newer) = before
        .iter()
        .map(|one| &one.version)
        .max()
        .filter(|newest| **newest > version)
    {
        anyhow::bail!(
            "{version} is older than {newer}, which {name} was given before: a machine is never \
             taken back to an older version (decision 0078), and nothing has been written -- \
             write the stick from the newest build"
        );
    }
    let target = store.keep(uki)?;
    let (kept, passed) = store.kept()?;
    for unread in &passed {
        let warning = store::passed_over(unread.as_ref());
        output.finding(warning.entry, &warning.text);
    }
    let hop = store::carried(&kept, &target.version)?;
    let signers = crate::admin::signers(project.display(), project.project());
    let publishing = Publishing {
        project: project.file(),
        whose: (&project_name, name),
        signers: &signers,
        administrator: &administrator,
        key,
        planned: false,
        on_quorum: OnQuorum::Kept,
        carrier: Carrier::Stick,
    };
    // It follows what this project gave the machine last, as its record
    // holds it: no machine is asked when a stick is written.
    let follows = super::following::recorded_last(project.file(), name)?;
    let (manifest, expires) = signed_for(&store, &publishing, (&hop, follows), output)?;
    output.note(&format!(
        "The stick holds {} of {name}, signed until {expires}",
        hop.version
    ));
    let file = atomos_update::source::Request::Approval {
        statement: atomos_cryptography::digest::content(&manifest),
    }
    .file();
    let approval = match std::fs::read(store.root().join(&file)) {
        Ok(approval) => Some((file, approval)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(Error::new(error)
                .context(format!("reading {}", store.root().join(&file).display())));
        }
    };
    // What a stick was written from before, behind this version, kept as
    // a publication prunes it: each generation's barrier and the newest.
    super::pruned(&store, name, &target.version, output);
    Ok(Signed {
        manifest,
        expires,
        approval,
    })
}

#[cfg(test)]
mod tests {
    //! The version signed for the stick, held to the machine's own
    //! verifier and to the brake as a publication is.

    use atomos_output::Output;
    use atomos_update::manifest::VALID_DAYS;
    use atomos_vault::administrator::Day;

    use super::super::tests::{Change, Project, Vaulting, approved_in, registered, vault_as};

    /// Verifies: REQ-UPDATE-160. Technique: scenario. Oracle: reference.
    #[test]
    fn a_version_signed_for_the_stick_is_one_the_machine_s_verifier_takes_and_held_as_a_push_is() {
        // The installer stick carries a version its machine's
        // writer takes (Q-471, REQ-UPDATE-160): signed with the key the
        // administrator publishes with, as a publication is -- counted by the
        // brake, held back until approved where it wants an approval, never
        // older than a version published before -- with no approval where
        // none is wanted. Technique: scenario. Oracle: the writer's own
        // verifier and reader of a manifest (decision 0067).
        let project = Project::new();
        let image = project.built("20240101t0000z", "13.1", 1);
        let output = Output::new(false);
        let signed = super::for_the_stick(
            &project.place(),
            (&image, &project.keys()),
            &project.key,
            &output,
        )
        .expect("signed");
        let verifier = atomos_update::verifier::Ed25519 {
            administrators: &project.administrators,
        };
        let manifest = atomos_update::written::verified_then_read(
            &signed.manifest,
            &verifier,
            Day::today(),
            |vouched| atomos_update::manifest::read(vouched).map(|read| read.manifest().clone()),
        )
        .expect("the machine's verifier takes it");
        assert_eq!(
            (manifest.project.as_str(), manifest.machine.as_str()),
            ("office", "gw")
        );
        assert_eq!(manifest.version, "20240101t0000z");
        assert_eq!(manifest.requires, None);
        assert_eq!(manifest.expires, Day::today().days_later(VALID_DAYS));
        // A lone administrator's publication is counted alone: no approval.
        assert_eq!(signed.approval, None);
        // Written again, the stick carries the very statement signed.
        let again = super::for_the_stick(
            &project.place(),
            (&image, &project.keys()),
            &project.key,
            &output,
        )
        .expect("signed");
        assert_eq!(again, signed);
        // An approval's place that does not read: said, nothing signed.
        let place = project.store().join(
            atomos_update::source::Request::Approval {
                statement: atomos_cryptography::digest::content(&signed.manifest),
            }
            .file(),
        );
        std::fs::create_dir(&place).expect("made");
        let unread = format!(
            "{:#}",
            super::for_the_stick(
                &project.place(),
                (&image, &project.keys()),
                &project.key,
                &output
            )
            .expect_err("not read")
        );
        assert!(
            unread.contains(&format!("reading {}", place.display())),
            "{unread}"
        );
        std::fs::remove_dir(&place).expect("taken away");
        // An older version than one published to it before: never signed.
        let older = project.built("20230601t0000z", "13.1", 2);
        let refused = format!(
            "{:#}",
            super::for_the_stick(
                &project.place(),
                (&older, &project.keys()),
                &project.key,
                &output
            )
            .expect_err("older")
        );
        assert!(
            refused.contains("20230601t0000z is older than 20240101t0000z"),
            "{refused}"
        );
    }

    /// Verifies: REQ-UPDATE-160. Technique: boundary. Oracle: specification.
    #[test]
    fn a_version_kept_with_fewer_than_fourteen_days_left_is_signed_anew_for_the_stick() {
        // A stick may lie in a drawer: what is carried is good for 14 days
        // at least, and the day is said.
        let project = Project::new();
        let image = project.built("20240101t0000z", "13.1", 1);
        let output = Output::new(false);
        let signed = || {
            super::for_the_stick(
                &project.place(),
                (&image, &project.keys()),
                &project.key,
                &output,
            )
            .expect("signed")
        };
        let first = signed();
        let full = Day::today().days_later(VALID_DAYS);
        assert_eq!(first.expires, full);
        let verifier = atomos_update::verifier::Ed25519 {
            administrators: &project.administrators,
        };
        let manifest = atomos_update::written::verified_then_read(
            &first.manifest,
            &verifier,
            Day::today(),
            |vouched| atomos_update::manifest::read(vouched).map(|read| read.manifest().clone()),
        )
        .expect("the machine's verifier takes it");
        // The one kept for the same version, as a push 16 and 17 days ago
        // left it: 14 days left, carried; 13, signed anew.
        let kept = |left: i64| {
            let signed = atomos_update::manifest::Manifest {
                expires: Day::today().days_later(left),
                ..manifest.clone()
            }
            .signed(&project.key)
            .expect("signed")
            .into_bytes();
            std::fs::write(project.store().join(super::store::MANIFEST), &signed).expect("written");
            signed
        };
        let fourteen = kept(super::DAYS_LEFT);
        let carried = signed();
        assert_eq!(carried.manifest, fourteen);
        assert_eq!(carried.expires, Day::today().days_later(super::DAYS_LEFT));
        kept(super::DAYS_LEFT - 1);
        let anew = signed();
        assert_eq!(anew.expires, full);
        assert_ne!(anew.manifest, fourteen);
    }

    /// Verifies: REQ-UPDATE-160. Technique: scenario. Oracle: specification.
    #[test]
    fn a_stick_s_version_wanting_an_approval_is_written_only_with_it_beside() {
        // The brake's approval is asked, and laid on the stick,
        // only where the project wants one (Q-471, decision 0097):
        // where several administrators are trusted, a publication wants
        // four eyes. Technique: scenario. Oracle: the refusal's words and
        // the approval the store keeps.
        let mut project = Project::new();
        let image = project.built("20240101t0000z", "13.1", 1);
        let output = Output::new(false);
        super::for_the_stick(
            &project.place(),
            (&image, &project.keys()),
            &project.key,
            &output,
        )
        .expect("signed");
        project.changed(Change::Admitted);
        let newer = project.built("20240201t0000z", "13.1", 3);
        let waiting = format!(
            "{:#}",
            super::for_the_stick(
                &project.place(),
                (&newer, &project.keys()),
                &project.key,
                &output
            )
            .expect_err("held back")
        );
        assert!(
            waiting.contains(
                "20240201t0000z of gw is held back until an approval names its acts: `atomos \
                 approve --machine gw` shows them and signs, and `atomos installer write` lays it \
                 on the stick once the approval is complete -- nothing is written before"
            ),
            "{waiting}"
        );
        let statement = approved_in(&project.store(), b"atomos-brake-approval\n");
        let signed = super::for_the_stick(
            &project.place(),
            (&newer, &project.keys()),
            &project.key,
            &output,
        )
        .expect("approved");
        assert_eq!(
            atomos_cryptography::digest::content(&signed.manifest),
            statement
        );
        assert_eq!(
            signed.approval,
            Some((
                atomos_update::source::Request::Approval { statement }.file(),
                b"atomos-brake-approval\n".to_vec()
            ))
        );
    }

    /// Verifies: REQ-UPDATE-160. Technique: fault-injection. Oracle: specification.
    #[test]
    fn what_holds_a_version_back_from_the_stick_is_said_and_a_generation_unread_passed_over() {
        let project = Project::new();
        let image = project.built("20240101t0000z", "13.1", 1);
        let output = Output::new(false);
        let signed = |place: &crate::reading::Place, image: &std::path::Path, output: &Output| {
            super::for_the_stick(place, (image, &project.keys()), &project.key, output)
        };
        let said = |refused: Result<super::Signed, anyhow::Error>| {
            atomos_error::said(refused.expect_err("refused").as_ref())
        };
        // No machine named: nothing is signed for a stick.
        assert_eq!(
            said(signed(
                &crate::reading::Place::File(project.file().with_file_name("gw.img")),
                &image,
                &output
            )),
            "a version is signed for a machine of a project: name the machine's file"
        );
        // A build whose record is not beside it names no version.
        let record = image.with_extension("manifest.json");
        let what_it_says = std::fs::read(&record).expect("recorded");
        std::fs::remove_file(&record).expect("taken away");
        assert_eq!(
            said(signed(&project.place(), &image, &output)),
            format!("{} names no version", record.display())
        );
        std::fs::write(&record, what_it_says).expect("written back");
        // A version kept whose generation does not read: the next stick
        // says it passes it over.
        signed(&project.place(), &image, &output).expect("signed");
        let kept = project
            .store()
            .join("20240101t0000z/20240101t0000z.manifest.json");
        let mut recorded: atomos_json::Value =
            atomos_json::from_str(&std::fs::read_to_string(&kept).expect("kept")).expect("json");
        recorded["packages"] = atomos_json::Value::Array(Vec::new());
        std::fs::write(&kept, recorded.to_string()).expect("written");
        let newer = project.built("20240201t0000z", "13.1", 2);
        let (told, status) = Output::kept(false);
        signed(&project.place(), &newer, &told).expect("signed");
        assert!(
            status.status().contains("passed over"),
            "{}",
            status.status()
        );
        // A register that does not read holds every version back: one the
        // project's vault says was begun, whose verifier is not the one
        // the vault's checkpoint key makes.
        vault_as(&project, Vaulting::Seeded);
        registered(&project, &[]);
        std::fs::write(
            crate::register::directory(&project.file()).join(crate::register::VERIFIER),
            "another+00000000+AAAA\n",
        )
        .expect("written over");
        let held = said(signed(&project.place(), &newer, &output));
        assert!(
            held.starts_with("no version is signed for the stick of gw: ")
                && held.contains("is not the verifier of the checkpoint key"),
            "{held}"
        );
    }
}
