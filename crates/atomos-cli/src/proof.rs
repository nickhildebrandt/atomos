// SPDX-License-Identifier: Apache-2.0

//! The manifest that proves the version a build built (decision 0078),
//! signed by the person who builds: no byte of a UKI says the version it is
//! (Q-325), so a machine that takes updates believes the name of the UKI it
//! started only where a manifest one of its project's administrators signed
//! lies beside it -- and no UKI is laid without one. The build of such a
//! machine opens the administrator's key, asked before the first step, and
//! signs the version once its UKI is signed for Secure Boot
//! ([`atomos_update::proof::of_a_build`]): a proof, signed as one and so
//! never taken as an update -- publishing a version stays `atomos
//! release`'s -- expiring the day it is signed, and proving the version
//! for good.
//!
//! What it signs is held at once to what the machine will ask of it
//! ([`atomos_update::proof::proves`]): the key one the project admits, on a
//! day it signs, whose days meet the version's -- refused here rather than
//! by a machine that then falls back.

use std::path::Path;

use anyhow::Result;
use atomos_config::schema::Config;
use atomos_config::schema::update::Published;
use atomos_cryptography::digest::sha256;
use atomos_engine::proof::{Built, Error, Prover};
use atomos_update::manifest::Held;
use atomos_vault::administrator::rights::Right;
use atomos_vault::administrator::{Admitted, Day, PrivateKey};

/// The administrator's key, open, and what a manifest it signs is held to.
pub(crate) struct Proving {
    key: PrivateKey,
    /// The project, and the machine as its project names it.
    whose: (String, String),
    /// What the version declares (decision 0097): the administrators the
    /// project admits, whom the machine takes, its recovery key and the
    /// velocity brake's limits -- what the image carries.
    declared: atomos_update::manifest::Declared,
    /// The day it signs on.
    today: Day,
}

impl std::fmt::Debug for Proving {
    /// By whose it is, never the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Proving")
            .field("whose", &self.whose)
            .finish_non_exhaustive()
    }
}

/// What signs the manifest of the version `config` builds, for a machine
/// of the project at `project` that takes updates; nothing for one that
/// takes none. The key is `asking`'s -- its passphrase asked now, before
/// the first step -- and refused unless the project admits it and it signs
/// `today`.
///
/// # Errors
///
/// Nobody there to ask, a key that does not open, one the project does not
/// admit, or one past its days.
pub(crate) fn of(
    config: &Config,
    (project, asking): (&Path, &crate::vault::Asking),
    today: Day,
) -> Result<Option<Proving>> {
    let Some(published) = &config.published else {
        return Ok(None);
    };
    asking.ready(&crate::vault::opening_asks(project))?;
    // The owners the version declares, whose signatures its machine takes
    // (decision 0096): each admitted with `full`, as the image lists them.
    let owners: Vec<Admitted> = published
        .administrators
        .iter()
        .cloned()
        .map(Admitted::owner)
        .collect();
    let (key, _) = crate::admin::signing(asking, &owners, (Right::Full, today), || {
        format!(
            "{}'s build signs the manifest that proves its version with the key of an owner {} \
             admits (decision 0078), which `atomos admin add --right full` grants",
            config.name.value, published.project
        )
    })?;
    Ok(Some(Proving {
        key,
        whose: (published.project.clone(), config.name.value.clone()),
        declared: declared(published),
        today,
    }))
}

/// What a version of a machine `published` declares (decision 0097): what
/// its image carries in `/etc/atomos` of whom it trusts and how it brakes.
#[must_use]
pub(crate) fn declared(published: &Published) -> atomos_update::manifest::Declared {
    atomos_update::manifest::Declared {
        administrators: published.administrators.clone(),
        recovery: published
            .recovery
            .as_ref()
            .map(|recovery| recovery.key.clone()),
        limits: published.brake.clone(),
    }
}

/// What a build is handed of `proving`: what signs the manifest of its
/// version, where the machine takes updates.
pub(crate) fn handed(proving: Option<&Proving>) -> Option<&dyn Prover> {
    proving.map(|proving| proving as &dyn Prover)
}

impl Prover for Proving {
    fn proof(&self, built: &Built<'_>) -> Result<String, Error> {
        let held = |bytes: &[u8]| Held {
            bytes: bytes.len() as u64,
            sha256: sha256(bytes),
        };
        let (project, machine) = (self.whose.0.as_str(), self.whose.1.as_str());
        let manifest = atomos_update::proof::of_a_build(
            (project, machine),
            built.version,
            built.root_hash,
            (
                [held(built.system), held(built.verity), held(built.uki)],
                built.requirements.clone(),
            ),
            &self.declared,
            self.today,
        );
        let signed = manifest.signed(&self.key)?;
        atomos_update::proof::proves(
            signed.as_bytes(),
            (built.version, Path::new("the manifest it signed")),
            (Path::new("the UKI it built"), built.uki),
            &atomos_update::verifier::Ed25519 {
                administrators: &self.declared.administrators,
            },
            (project, machine),
        )?;
        Ok(signed)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_config::schema::update::Published;
    use atomos_engine::proof::{Built, Prover as _};
    use atomos_vault::administrator::{Administrator, Day, PrivateKey, Refusal};

    use super::{declared, of};
    use crate::vault::Asking;

    /// A key, and the administrator `name` holding it from `created` to
    /// before `expires`.
    fn administrator(name: &str, created: &str, expires: &str) -> (PrivateKey, Administrator) {
        let key = PrivateKey::generate().expect("a key");
        let held = Administrator {
            name: name.to_owned(),
            key: key.public().expect("public"),
            created: created.parse().expect("a day"),
            expires: expires.parse().expect("a day"),
        };
        (key, held)
    }

    /// The machine `gw` of `office`, taking its updates and admitting
    /// `administrators`; or taking none.
    fn gw(administrators: Option<Vec<Administrator>>) -> atomos_config::schema::Config {
        let mut config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
        config.published = administrators.map(|administrators| Published {
            project: "office".to_owned(),
            at: atomos_config::error::Location { line: 1, column: 1 },
            administrators,
            recovery: None,
            brake: atomos_brake::limits::Limits::default(),
        });
        config
    }

    fn day(day: &str) -> Day {
        day.parse().expect("a day")
    }

    #[test]
    fn a_build_of_a_machine_that_takes_updates_signs_a_manifest_the_machine_takes_as_proof() {
        let (key, nick) = administrator("nick", "2026-12-01", "2027-12-01");
        let config = gw(Some(vec![nick.clone()]));
        let proving = of(
            &config,
            (Path::new("."), &Asking::holding(key)),
            day("2026-12-14"),
        )
        .expect("admitted")
        .expect("it takes updates");
        assert_eq!(
            format!("{proving:?}"),
            "Proving { whose: (\"office\", \"gw\"), .. }"
        );
        // A UKI whose command line names the root hash the build does.
        let uki = crate::slot::tests::a_uki_of(
            atomos_image::uki::Section::Cmdline,
            &format!("roothash={}", hex::encode([9; 32])),
        );
        let built = Built {
            version: "20261214T0517Z",
            root_hash: [9; 32],
            system: b"the system",
            verity: b"its verity",
            uki: &uki,
            requirements: &atomos_hardware::requirements::Requirements::default(),
        };
        // Handed to the build as what signs, and nothing where none signs.
        assert!(super::handed(None).is_none());
        let signed = super::handed(Some(&proving))
            .expect("handed")
            .proof(&built)
            .expect("signed");
        // What the machine reads beside the UKI: every part held to its
        // bytes, expired the day before its version, signed by nick.
        let read = atomos_update::manifest::read(signed.as_bytes()).expect("it reads");
        let manifest = read.manifest;
        assert_eq!(
            (manifest.project.as_str(), manifest.machine.as_str()),
            ("office", "gw")
        );
        assert_eq!(manifest.version, built.version);
        assert_eq!(manifest.root_hash, [9; 32]);
        assert_eq!(manifest.expires, day("2026-12-14"));
        // A proof, never an update (decision 0078).
        assert_eq!(manifest.purpose, atomos_update::manifest::Purpose::Proof);
        for (held, bytes) in [
            (manifest.system, built.system),
            (manifest.verity, built.verity),
            (manifest.uki, built.uki),
        ] {
            assert_eq!(held.bytes, bytes.len() as u64);
            assert_eq!(held.sha256, atomos_cryptography::digest::sha256(bytes));
        }
        let administrators = [nick];
        assert_eq!(
            atomos_update::proof::proves(
                signed.as_bytes(),
                (built.version, std::path::Path::new("gw.update-manifest")),
                (std::path::Path::new("gw.efi"), built.uki),
                &atomos_update::verifier::Ed25519 {
                    administrators: &administrators
                },
                ("office", "gw"),
            )
            .expect("proven"),
            "nick"
        );
        // A version asked of a day long before -- a build of an earlier
        // moment again -- by a key made since: proven all the same.
        proving
            .proof(&Built {
                version: "20260105T0000Z",
                ..built
            })
            .expect("proven");
        // One built after the key expired: never signed, the cause said.
        let undated = proving
            .proof(&Built {
                version: "20271203T0000Z",
                ..built
            })
            .expect_err("past the key's days");
        assert!(
            atomos_error::said(undated.as_ref())
                .contains("no writer took it while that key signed"),
            "{}",
            atomos_error::said(undated.as_ref())
        );
    }

    #[test]
    fn a_machine_that_takes_no_updates_is_signed_nothing_and_asks_nothing() {
        // Nobody asked: an Asking that holds no key and has nobody to ask.
        let proving = of(
            &gw(None),
            (Path::new("."), &Asking::new(true)),
            day("2026-12-14"),
        )
        .expect("nothing");
        assert!(proving.is_none());
    }

    /// Verifies: decision 0078, decision 0096. Technique: partition. Oracle: specification.
    /// Partition over the authorisation's refusals at the build: a key no
    /// owner the version declares holds, and an owner's past its days, are
    /// each refused with their own refusal before anything is built, under
    /// what the key was to sign. Oracle: decision 0078 (the manifest is an
    /// owner's signature) and Q-389.
    #[test]
    fn a_key_the_project_does_not_admit_or_past_its_days_is_refused_before_the_build() {
        let (key, nick) = administrator("nick", "2026-12-01", "2027-12-01");
        let (other, _) = administrator("eve", "2026-12-01", "2027-12-01");
        let refused = of(
            &gw(Some(vec![nick.clone()])),
            (Path::new("."), &Asking::holding(other.clone())),
            day("2026-12-14"),
        )
        .expect_err("not admitted");
        let fingerprint = other.public().expect("public").fingerprint();
        assert!(
            matches!(
                refused.downcast_ref::<Refusal>(),
                Some(Refusal::NotAdmitted { fingerprint: theirs }) if *theirs == fingerprint
            ),
            "{refused:?}"
        );
        assert!(
            atomos_error::said(refused.as_ref()).starts_with(
                "gw's build signs the manifest that proves its version with the key of an owner \
                 office admits (decision 0078)"
            ),
            "{refused:?}"
        );
        let expired = of(
            &gw(Some(vec![nick])),
            (Path::new("."), &Asking::holding(key)),
            day("2027-12-01"),
        )
        .expect_err("past its days");
        assert!(
            matches!(
                expired.downcast_ref::<Refusal>(),
                Some(Refusal::Expired { name, .. }) if name == "nick"
            ),
            "{expired:?}"
        );
    }

    #[test]
    fn what_a_version_declares_is_whom_its_image_trusts_and_how_it_brakes() {
        let (_, nick) = administrator("nick", "2026-12-01", "2027-12-01");
        let recovery = PrivateKey::generate()
            .expect("a key")
            .public()
            .expect("public");
        let mut config = gw(Some(vec![nick.clone()]));
        let published = config.published.as_mut().expect("published");
        assert_eq!(declared(published).recovery, None);
        published.recovery = Some(atomos_config::schema::update::RecoveryKey {
            key: recovery.clone(),
            at: atomos_config::error::Location { line: 9, column: 3 },
        });
        let declared = declared(published);
        assert_eq!(declared.administrators, vec![nick]);
        assert_eq!(declared.recovery, Some(recovery));
        assert_eq!(declared.limits, published.brake);
    }
}
