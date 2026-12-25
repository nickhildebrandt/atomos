// SPDX-License-Identifier: Apache-2.0

//! A manifest held to the machine it would be written on: whose signature
//! it carries, and whether what it brings is for this machine and newer than
//! what runs (decision 0067).
//!
//! Every check of decision 0057 a device makes of an image that this part of
//! the updater has the means for is here, in one place:
//!
//! - **the statement** is an update's: a build's proof of its version,
//!   signed as one ([`crate::manifest::Purpose::Proof`]), is never one
//!   (decision 0078);
//! - **the signatures** are the set the scheme requires, each over the
//!   manifest's lines, for the update's namespace, by a key one of the
//!   project's administrators holds as the image lists them, on a day it
//!   signs on -- the machine's today, as an expired key signs nothing new
//!   (Q-389); the [`Verifier`] says which, and checks them;
//! - **the project and the machine** are this one's, so that a manifest
//!   signed for another of an administrator's projects, or another machine,
//!   is none for this one;
//! - **the day** is no later than the one it expires on, which `atomos
//!   release` signs [`crate::manifest::VALID_DAYS`] ahead: an address that
//!   is frozen, or that offers some machines an older manifest than others,
//!   shows within a month, as a warning each time a machine asks -- the
//!   freshness TUF's timestamp role gives, at the cadence of releases rather
//!   than of a server that signs online;
//! - **the version** was built no later than tomorrow, so that one signed
//!   on a build host whose clock ran ahead -- `20991231T0000Z` -- is
//!   refused rather than taken and sorted above every release after it;
//! - **the system** is not the one that runs: a version whose root hash is
//!   the running one's is that system again, and nothing to write -- the
//!   slot holding it is the running slot, whichever version names it;
//! - **the version** is of the day of the minimum version the machine's TPM
//!   holds or later ([`crate::floor`], decision 0078): the version marked
//!   good is never gone back from, whatever version runs -- an older one
//!   put back on the ESP lowers no counter -- where the minimum is in
//!   force: one ahead of the clock is not ([`crate::floor::Minimum`]);
//! - **the version** is newer than the one running, by the moment it was
//!   built (Q-325): the same version is nothing to do, and an older one is
//!   refused -- the minute the TPM's day does not tell apart. Where the
//!   version that runs is not proven ([`crate::proof`]), no version is
//!   believed to run, and the minimum alone holds: what is written proves
//!   itself by its own manifest on its trial;
//! - **the version that runs** is no older than the one the manifest
//!   requires (decision 0098): a version past a barrier -- a component
//!   that steps one generation at a time -- is taken only from the barrier
//!   or later, so that a machine further behind takes the barrier first,
//!   each its own hop and its own trial. A machine whose version nobody
//!   proves takes no version that requires one;
//! - **the hardware** this machine has meets what the version needs at its
//!   minimum beyond what the version that runs needs
//!   ([`atomos_hardware::judged::for_an_update`], decision 0099): a version
//!   that asks more than the machine has is refused before anything is
//!   written, and the version that runs stays. What the version that runs
//!   needs as well, and the machine was read to lack, is no refusal -- the
//!   running version proves the machine has it, so a reader misread it or
//!   the platform changed (Secure Boot turned off) -- and is said at the
//!   highest priority as the version is written: refusing it would keep the
//!   machine on the version that misreads it, unpatched, for good. Below
//!   the recommended level alone it is written, and each shortfall said as
//!   a warning -- one the configuration acknowledged when the machine was
//!   installed, or one a newer version raised since, which nobody did.
//!
//! What it does not check yet, and where each goes (decision 0067): the
//! machine key's scope (M18.30) and the revocation list a Management Server
//! keeps (M18.27). Each is one more refusal here, before anything is
//! written.

use atomos_vault::administrator::Day;

use crate::manifest::{Manifest, Signed};
use crate::settings::Settings;
use crate::verifier::Verifier;

/// What runs: its version, the root hash its signed command line names, and
/// the minimum version the TPM holds.
#[derive(Debug, Clone, Copy)]
pub struct Running<'a> {
    /// The version, where it is believed: none where the manifest beside its
    /// UKI refuses it ([`crate::proof::Unproven`]), and a manifest is held
    /// to the minimum alone.
    pub version: Option<&'a str>,
    /// The root hash.
    pub root_hash: &'a [u8; 32],
    /// The day of the minimum version, where it is in force: none where
    /// it is ahead of the clock ([`crate::floor::Minimum::Ahead`]), and a
    /// manifest is held to the version that runs alone.
    pub floor: Option<Day>,
    /// The hardware the machine has, as it was read where it can be seen
    /// ([`crate::machine::Machine::hardware`]): none where it was not.
    pub hardware: Option<&'a atomos_hardware::inventory::Inventory>,
    /// What the version that runs needs at its minimum, as the manifest that
    /// proves it signs it: none where nothing proves it, and a version is
    /// then held to the machine as it was read alone.
    pub proven: Option<&'a atomos_hardware::requirements::Level>,
}

/// What a manifest brings this machine, once it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// A newer version, signed by the administrator named.
    Newer {
        /// What to write.
        manifest: Box<Manifest>,
        /// Who signed it.
        signer: String,
        /// Where this machine falls short of the level it recommends, and
        /// what it was read to lack of what runs: said as it is written.
        hardware: atomos_hardware::judged::Update,
    },
    /// The version that runs: nothing to do.
    Running,
}

/// Why a manifest is refused.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    /// The signature is not over these lines, or not for an update.
    #[error("the manifest's signature does not hold, and nothing is written")]
    Tampered(#[source] atomos_vault::administrator::Error),
    /// Signed with a key no administrator of the image holds, or one that
    /// does not sign today.
    #[error(
        "the manifest is not signed by an administrator of the project, and nothing is written"
    )]
    Signer(#[source] atomos_vault::administrator::Error),
    /// Signed with other schemes than the ones required, or with none.
    #[error(
        "the manifest is signed as {signed:?}, and an update is taken signed as {required:?}: \
         nothing is written"
    )]
    Schemes {
        /// The schemes it is signed with, in order.
        signed: String,
        /// The ones required.
        required: String,
    },
    /// For another project or machine.
    #[error(
        "the manifest is for the machine {machine} of the project {project}, and this is \
         {own_machine} of {own_project}: nothing is written"
    )]
    Elsewhere {
        /// The project it names.
        project: String,
        /// The machine it names.
        machine: String,
        /// This machine's project.
        own_project: String,
        /// This machine.
        own_machine: String,
    },
    /// Past the day it expires on.
    #[error(
        "the manifest expired on {expires}, and today is {today}: whoever offered it offered \
         none signed since, so its source is not kept, frozen, or showing this machine an older \
         one than others -- nothing is written"
    )]
    Expired {
        /// The day it expired on.
        expires: Day,
        /// Today.
        today: Day,
    },
    /// Built after tomorrow.
    #[error(
        "the manifest brings {version}, built after {tomorrow}: its build host's clock ran \
         ahead, and a version from the future would sort above every release after it -- \
         nothing is written"
    )]
    Future {
        /// The version it brings.
        version: String,
        /// The day after the machine's today.
        tomorrow: Day,
    },
    /// Of a day before the minimum version the TPM holds.
    #[error(
        "the manifest brings {version}, built before {floor}, the day of the minimum version \
         this machine's TPM holds: a version marked good here is never gone back from, and \
         nothing is written"
    )]
    Floor {
        /// The version it brings.
        version: String,
        /// The minimum version's day.
        floor: Day,
    },
    /// A build's proof of its version, which proves a version that runs and
    /// is no update.
    #[error(
        "the manifest of {version} is a build's proof of its version, signed as one, and no \
         update: a version is published as an update by `atomos publish`, and nothing is \
         written (decision 0078)"
    )]
    Proof {
        /// The version it proves.
        version: String,
    },
    /// Past a barrier the version that runs has not crossed.
    #[error(
        "the manifest brings {version}, which is taken only from {requires} or later, and \
         {running} runs: a component steps one generation at a time, so {requires} is written \
         first, and marked good, before {version} -- nothing is written (decision 0098)"
    )]
    Requires {
        /// The version it brings.
        version: String,
        /// The oldest version it is taken from.
        requires: String,
        /// The version that runs, or what is said of it where none is
        /// proven.
        running: String,
    },
    /// More than this machine's hardware has, at the minimum.
    #[error(
        "the manifest brings {version}, which needs more than this machine has -- {shortfalls} \
         -- so it would not run here: the version that runs stays, and nothing is written"
    )]
    Hardware {
        /// The version it brings.
        version: String,
        /// Each shortfall, said.
        shortfalls: String,
    },
    /// Older than what runs.
    #[error(
        "the manifest brings {version}, which is older than {running}, the version that runs: \
         a machine is never taken back to an older version, and nothing is written"
    )]
    Older {
        /// The version it brings.
        version: String,
        /// The version that runs.
        running: String,
    },
}

/// What `signed` brings the machine `settings` describe, which runs
/// `running`, judged on `today`, its signatures held by `verifier`.
///
/// Past its day, a manifest is refused as [`Refusal::Expired`]: the one
/// refusal a machine says as a warning rather than an error, as nothing on
/// it is wrong.
///
/// # Errors
///
/// [`Refusal`], the first check that does not hold, in the order the module
/// says them: the signatures before anything they vouch for is believed.
pub fn judged(
    signed: &Signed,
    verifier: &impl Verifier,
    (settings, running): (&Settings, Running<'_>),
    today: Day,
) -> Result<Verdict, Refusal> {
    let manifest = &signed.manifest;
    let administrator =
        verifier.signer(manifest.statement().as_bytes(), &signed.signatures, today)?;
    if manifest.purpose != crate::manifest::Purpose::Update {
        return Err(Refusal::Proof {
            version: manifest.version.clone(),
        });
    }
    if manifest.project != settings.project || manifest.machine != settings.machine {
        return Err(Refusal::Elsewhere {
            project: manifest.project.clone(),
            machine: manifest.machine.clone(),
            own_project: settings.project.clone(),
            own_machine: settings.machine.clone(),
        });
    }
    if today > manifest.expires {
        return Err(Refusal::Expired {
            expires: manifest.expires,
            today,
        });
    }
    let tomorrow = today.days_later(1);
    let Some(built) = crate::floor::day_of(&manifest.version).filter(|built| *built <= tomorrow)
    else {
        return Err(Refusal::Future {
            version: manifest.version.clone(),
            tomorrow,
        });
    };
    if let Some(floor) = running.floor.filter(|floor| built < *floor) {
        return Err(Refusal::Floor {
            version: manifest.version.clone(),
            floor,
        });
    }
    if manifest.root_hash == *running.root_hash {
        return Ok(Verdict::Running);
    }
    let newer = || {
        let hardware = atomos_hardware::judged::for_an_update(
            &manifest.requirements,
            running.hardware,
            running
                .proven
                .unwrap_or(&atomos_hardware::requirements::Level::default()),
        );
        if hardware.judgement.refuses() {
            return Err(Refusal::Hardware {
                version: manifest.version.clone(),
                shortfalls: hardware.judgement.said(),
            });
        }
        Ok(Verdict::Newer {
            manifest: Box::new(manifest.clone()),
            signer: administrator.name.clone(),
            hardware,
        })
    };
    if let Some(requires) = &manifest.requires
        && running
            .version
            .is_none_or(|running| running < requires.as_str())
    {
        return Err(Refusal::Requires {
            version: manifest.version.clone(),
            requires: requires.clone(),
            running: running
                .version
                .unwrap_or("a version nothing proves")
                .to_owned(),
        });
    }
    let Some(version) = running.version else {
        return newer();
    };
    // A version is written so that it sorts as it reads (Q-325).
    match manifest.version.as_str().cmp(version) {
        std::cmp::Ordering::Greater => newer(),
        std::cmp::Ordering::Equal => Ok(Verdict::Running),
        std::cmp::Ordering::Less => Err(Refusal::Older {
            version: manifest.version.clone(),
            running: version.to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use atomos_hardware::inventory::Inventory;
    use atomos_hardware::requirements::{Level, Requirements};
    use atomos_vault::administrator::{Administrator, Day, PrivateKey, PublicKey};

    use super::{Refusal, Running, Verdict};
    use crate::manifest::{Held, Manifest, Purpose, read};
    use crate::settings::Settings;
    use crate::verifier::Ed25519;

    /// The key of the administrator every manifest here declares.
    const DECLARED: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJJmPa8WJJ4fQ5STTIVImBqZ1dBE7k/Gdqh8Vfvwc4PW";

    /// The root hash of the system that runs.
    const RUNNING_ROOT: [u8; 32] = [0x11; 32];

    /// The machine judged on: two gibibytes and two processors.
    static MACHINE: Inventory = Inventory {
        memory: 2 << 30,
        cores: 2,
        capabilities: std::collections::BTreeSet::new(),
        secure_boot: atomos_hardware::sysfs::SecureBoot::Absent,
        disks: Vec::new(),
        ports: Vec::new(),
    };

    /// The day of the minimum version the TPM holds: the version that runs,
    /// `20261201T0800Z`, was marked good.
    const FLOOR: &str = "2026-12-01";

    /// [`super::judged`], its signatures held to `administrators`, the
    /// running system's root hash [`RUNNING_ROOT`].
    fn judged(
        signed: &crate::manifest::Signed,
        administrators: &[Administrator],
        (settings, version): (&Settings, &str),
        today: Day,
    ) -> Result<Verdict, Refusal> {
        let running = Running {
            version: Some(version),
            root_hash: &RUNNING_ROOT,
            floor: Some(FLOOR.parse().expect("a day")),
            hardware: Some(&MACHINE),
            proven: None,
        };
        super::judged(
            signed,
            &Ed25519 { administrators },
            (settings, running),
            today,
        )
    }

    fn manifest(version: &str) -> Manifest {
        let held = Held {
            bytes: 4096,
            sha256: [7; 32],
        };
        Manifest {
            project: "office".to_owned(),
            machine: "gw".to_owned(),
            version: version.to_owned(),
            requires: None,
            root_hash: [9; 32],
            system: held,
            verity: held,
            uki: held,
            requirements: Requirements::new(
                &Level {
                    memory: 1 << 30,
                    cores: 1,
                    ..Level::default()
                },
                &Level::default(),
            ),
            expires: "2027-01-12".parse().expect("a day"),
            declared: crate::manifest::Declared::administrators(vec![Administrator {
                name: "nick".to_owned(),
                key: PublicKey::read(DECLARED).expect("a key"),
                created: "2026-12-01".parse().expect("a day"),
                expires: "2027-12-01".parse().expect("a day"),
            }]),
            purpose: Purpose::Update,
        }
    }

    fn settings() -> Settings {
        Settings {
            project: "office".to_owned(),
            machine: "gw".to_owned(),
        }
    }

    fn administrator(name: &str, key: &PrivateKey) -> Administrator {
        Administrator {
            name: name.to_owned(),
            key: key.public().expect("public"),
            created: "2026-12-01".parse().expect("a day"),
            expires: "2027-12-01".parse().expect("a day"),
        }
    }

    fn today() -> Day {
        "2026-12-13".parse().expect("a day")
    }

    /// `manifest` as `key` signs it, read back.
    fn signed(manifest: &Manifest, key: &PrivateKey) -> crate::manifest::Signed {
        read(manifest.signed(key).expect("signed").as_bytes()).expect("read")
    }

    /// Verifies: REQ-SIGN-90, REQ-UPDATE-20. Technique: partition. Oracle: specification.
    #[test]
    fn a_newer_version_an_administrator_signed_is_written() {
        let key = PrivateKey::generate().expect("a key");
        let other = PrivateKey::generate().expect("a key");
        let list = [administrator("ann", &other), administrator("nick", &key)];
        let verdict = judged(
            &signed(&manifest("20261213T1200Z"), &key),
            &list,
            (&settings(), "20261201T0800Z"),
            today(),
        )
        .expect("judged");
        assert_eq!(
            verdict,
            Verdict::Newer {
                manifest: Box::new(manifest("20261213T1200Z")),
                signer: "nick".to_owned(),
                hardware: atomos_hardware::judged::Update::default(),
            }
        );
        // The version that runs is nothing to do.
        let running = judged(
            &signed(&manifest("20261213T1200Z"), &key),
            &list,
            (&settings(), "20261213T1200Z"),
            today(),
        )
        .expect("judged");
        assert_eq!(running, Verdict::Running);
    }

    /// Verifies: REQ-SIGN-89. Technique: partition. Oracle: specification.
    #[test]
    fn a_manifest_changed_after_it_was_signed_is_refused_as_tampered() {
        let key = PrivateKey::generate().expect("a key");
        let mut read_back = signed(&manifest("20261213T1200Z"), &key);
        // A part's hash changed on the way: the signature is over the one
        // that was signed.
        read_back.manifest.system.sha256 = [8; 32];
        let refused = judged(
            &read_back,
            &[administrator("nick", &key)],
            (&settings(), "20261201T0800Z"),
            today(),
        )
        .expect_err("tampered");
        assert!(
            matches!(refused, Refusal::Tampered(_)),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(
            refused.to_string(),
            "the manifest's signature does not hold, and nothing is written"
        );
    }

    /// Verifies: REQ-SIGN-90. Technique: partition. Oracle: specification.
    #[test]
    fn a_signer_who_is_no_administrator_or_signs_no_more_is_refused() {
        let key = PrivateKey::generate().expect("a key");
        let stranger = PrivateKey::generate().expect("a key");
        let list = [administrator("nick", &key)];
        let refused = judged(
            &signed(&manifest("20261213T1200Z"), &stranger),
            &list,
            (&settings(), "20261201T0800Z"),
            today(),
        )
        .expect_err("a stranger");
        assert!(
            matches!(refused, Refusal::Signer(_)),
            "{}",
            atomos_error::said(&refused)
        );
        let fingerprint = stranger.public().expect("public").fingerprint();
        assert!(
            atomos_error::said(&refused).contains(&fingerprint),
            "{}",
            atomos_error::said(&refused)
        );
        // The administrator's key, on a day after it expired.
        let late = judged(
            &signed(&manifest("20261213T1200Z"), &key),
            &list,
            (&settings(), "20261201T0800Z"),
            "2027-12-02".parse().expect("a day"),
        )
        .expect_err("expired");
        assert!(
            atomos_error::said(&late).contains("expired key signs nothing new"),
            "{}",
            atomos_error::said(&late)
        );
    }

    /// Verifies: REQ-UPDATE-124, REQ-UPDATE-19. Technique: boundary, partition.
    /// Oracle: specification.
    #[test]
    fn a_version_past_a_barrier_is_taken_only_from_the_barrier_on() {
        let key = PrivateKey::generate().expect("a key");
        let list = [administrator("nick", &key)];
        let barred = Manifest {
            requires: Some("20261205T0900Z".to_owned()),
            ..manifest("20261213T1200Z")
        };
        let refused = judged(
            &signed(&barred, &key),
            &list,
            (&settings(), "20261201T0800Z"),
            today(),
        )
        .expect_err("behind the barrier");
        assert!(
            matches!(refused, Refusal::Requires { .. }),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(
            refused.to_string(),
            "the manifest brings 20261213T1200Z, which is taken only from 20261205T0900Z or \
             later, and 20261201T0800Z runs: a component steps one generation at a time, so \
             20261205T0900Z is written first, and marked good, before 20261213T1200Z -- \
             nothing is written (decision 0098)"
        );
        // From the barrier itself, and from after it, taken.
        for running in ["20261205T0900Z", "20261206T0000Z"] {
            assert!(matches!(
                judged(
                    &signed(&barred, &key),
                    &list,
                    (&settings(), running),
                    today()
                ),
                Ok(Verdict::Newer { .. })
            ));
        }
        // A version nobody proves is behind every barrier.
        let unproven = super::judged(
            &signed(&barred, &key),
            &Ed25519 {
                administrators: &list,
            },
            (
                &settings(),
                Running {
                    version: None,
                    root_hash: &RUNNING_ROOT,
                    floor: Some(FLOOR.parse().expect("a day")),
                    hardware: Some(&MACHINE),
                    proven: None,
                },
            ),
            today(),
        )
        .expect_err("unproven");
        let said = atomos_error::said(&unproven);
        assert!(said.contains("and a version nothing proves runs"), "{said}");
        // The system that runs is nothing to do, barrier or not.
        let same = Manifest {
            root_hash: RUNNING_ROOT,
            ..barred
        };
        assert_eq!(
            judged(
                &signed(&same, &key),
                &list,
                (&settings(), "20261201T0800Z"),
                today()
            )
            .expect("judged"),
            Verdict::Running
        );
    }

    /// Verifies: REQ-SIGN-96, REQ-UPDATE-20. Technique: partition, boundary.
    /// Oracle: specification.
    #[test]
    fn a_manifest_for_another_machine_or_an_older_version_is_refused() {
        let key = PrivateKey::generate().expect("a key");
        let list = [administrator("nick", &key)];
        let mut theirs = manifest("20261213T1200Z");
        theirs.machine = "nas".to_owned();
        let refused = judged(
            &signed(&theirs, &key),
            &list,
            (&settings(), "20261201T0800Z"),
            today(),
        )
        .expect_err("another machine's");
        assert_eq!(
            refused.to_string(),
            "the manifest is for the machine nas of the project office, and this is gw of \
             office: nothing is written"
        );
        let mut elsewhere = manifest("20261213T1200Z");
        elsewhere.project = "home".to_owned();
        assert!(matches!(
            judged(
                &signed(&elsewhere, &key),
                &list,
                (&settings(), "20261201T0800Z"),
                today()
            ),
            Err(Refusal::Elsewhere { .. })
        ));
        // Older by the minute, on the minimum's day: the version that runs
        // tells them apart.
        let older = judged(
            &signed(&manifest("20261201T0759Z"), &key),
            &list,
            (&settings(), "20261201T0800Z"),
            today(),
        )
        .expect_err("older");
        assert!(
            matches!(older, Refusal::Older { .. }),
            "{}",
            atomos_error::said(&older)
        );
        assert!(
            older
                .to_string()
                .contains("20261201T0759Z, which is older than 20261201T0800Z"),
            "{}",
            atomos_error::said(&older)
        );
    }

    /// Verifies: REQ-UPDATE-22, REQ-UPDATE-25. Technique: boundary, partition.
    /// Oracle: specification.
    #[test]
    fn a_version_of_a_day_before_the_minimum_is_refused_whatever_runs() {
        // The gap the minimum closes: a version a month older than the one
        // marked good runs -- put back on the ESP. A release between the two
        // is newer than the version that runs, and older than the minimum
        // the TPM holds.
        let key = PrivateKey::generate().expect("a key");
        let list = [administrator("nick", &key)];
        let refused = judged(
            &signed(&manifest("20261130T2359Z"), &key),
            &list,
            (&settings(), "20261101T0000Z"),
            today(),
        )
        .expect_err("below the minimum");
        assert!(
            matches!(refused, Refusal::Floor { .. }),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(
            refused.to_string(),
            "the manifest brings 20261130T2359Z, built before 2026-12-01, the day of the minimum \
             version this machine's TPM holds: a version marked good here is never gone back \
             from, and nothing is written"
        );
        // Of the minimum's day itself: taken, as newer than the name.
        assert!(
            judged(
                &signed(&manifest("20261201T0000Z"), &key),
                &list,
                (&settings(), "20261101T0000Z"),
                today(),
            )
            .is_ok()
        );
        // A minimum ahead of the clock, not enforced: the same release held
        // to the version that runs alone, and taken.
        let running = Running {
            version: Some("20261101T0000Z"),
            root_hash: &RUNNING_ROOT,
            floor: None,
            hardware: Some(&MACHINE),
            proven: None,
        };
        assert!(matches!(
            super::judged(
                &signed(&manifest("20261130T2359Z"), &key),
                &Ed25519 {
                    administrators: &list
                },
                (&settings(), running),
                today(),
            ),
            Ok(Verdict::Newer { .. })
        ));
    }

    /// Verifies: REQ-UPDATE-147. Technique: partition. Oracle: specification.
    #[test]
    fn a_version_this_machine_falls_short_of_is_refused_and_one_it_carries_warned() {
        let key = PrivateKey::generate().expect("a key");
        let list = [administrator("nick", &key)];
        let mut larger = manifest("20261213T1200Z");
        larger.requirements = Requirements::new(
            &Level {
                memory: 4 << 30,
                cores: 4,
                ..Level::default()
            },
            &Level::default(),
        );
        let refused = judged(
            &signed(&larger, &key),
            &list,
            (&settings(), "20261201T0800Z"),
            today(),
        )
        .expect_err("refused");
        assert!(matches!(refused, Refusal::Hardware { .. }), "{refused:?}");
        assert_eq!(
            refused.to_string(),
            "the manifest brings 20261213T1200Z, which needs more than this machine has -- \
             memory: 4096 MiB at the minimum, and the machine has 2048 MiB; processors: 4 \
             processors at the minimum, and the machine has 2 processors -- so it would not run \
             here: the version that runs stays, and nothing is written"
        );
        // Below the recommended level alone: written, each shortfall kept to
        // be said.
        let mut recommends = manifest("20261213T1200Z");
        recommends.requirements = Requirements::new(
            &Level::default(),
            &Level {
                memory: 8 << 30,
                ..Level::default()
            },
        );
        let Verdict::Newer { hardware, .. } = judged(
            &signed(&recommends, &key),
            &list,
            (&settings(), "20261201T0800Z"),
            today(),
        )
        .expect("written") else {
            panic!("a newer version");
        };
        assert_eq!(hardware.judgement.shortfalls.len(), 1);
        assert_eq!(
            hardware.judgement.shortfalls[0].to_string(),
            "memory: 8192 MiB at the recommended, and the machine has 2048 MiB"
        );
        assert_eq!(hardware.contradicted, []);
        // The version that runs needs as much as the larger one: the
        // machine is proven to have it, the reader is contradicted, and the
        // larger one is written -- refused for nothing it does not add.
        let proven = larger.requirements.minimum.clone();
        let running = Running {
            version: Some("20261201T0800Z"),
            root_hash: &RUNNING_ROOT,
            floor: Some(FLOOR.parse().expect("a day")),
            hardware: Some(&MACHINE),
            proven: Some(&proven),
        };
        let Ok(Verdict::Newer { hardware, .. }) = super::judged(
            &signed(&larger, &key),
            &Ed25519 {
                administrators: &list,
            },
            (&settings(), running),
            today(),
        ) else {
            panic!("written");
        };
        assert_eq!(hardware.contradicted.len(), 2, "{hardware:?}");
        // Its hardware not read: held to what runs, and written.
        let unread = Running {
            hardware: None,
            ..running
        };
        assert!(matches!(
            super::judged(
                &signed(&larger, &key),
                &Ed25519 {
                    administrators: &list,
                },
                (&settings(), unread),
                today(),
            ),
            Ok(Verdict::Newer { .. })
        ));
        // The version that runs, whatever it needs, is nothing to write.
        larger.root_hash = RUNNING_ROOT;
        assert!(matches!(
            judged(
                &signed(&larger, &key),
                &list,
                (&settings(), "20261201T0800Z"),
                today(),
            ),
            Ok(Verdict::Running)
        ));
    }

    /// Verifies: REQ-SIGN-97, REQ-SIGN-99. Technique: boundary, partition.
    /// Oracle: specification.
    #[test]
    fn a_manifest_past_its_day_or_from_a_build_ahead_of_time_is_refused() {
        let key = PrivateKey::generate().expect("a key");
        let list = [administrator("nick", &key)];
        let on = |manifest: &Manifest, today: &str| {
            judged(
                &signed(manifest, &key),
                &list,
                (&settings(), "20261201T0800Z"),
                today.parse().expect("a day"),
            )
        };
        let newer = manifest("20261213T1200Z");
        assert!(on(&newer, "2027-01-12").is_ok(), "taken on its last day");
        let late = on(&newer, "2027-01-13").expect_err("expired");
        assert!(
            matches!(late, Refusal::Expired { .. }),
            "{}",
            atomos_error::said(&late)
        );
        assert!(
            late.to_string()
                .starts_with("the manifest expired on 2027-01-12, and today is 2027-01-13"),
            "{}",
            atomos_error::said(&late)
        );
        // Built tomorrow, by a clock a little ahead, is taken; later is not.
        assert!(on(&manifest("20261214T2359Z"), "2026-12-13").is_ok());
        let ahead = on(&manifest("20991231T0000Z"), "2026-12-13").expect_err("ahead");
        assert!(
            matches!(ahead, Refusal::Future { .. }),
            "{}",
            atomos_error::said(&ahead)
        );
        assert!(
            ahead.to_string().contains("built after 2026-12-14"),
            "{}",
            atomos_error::said(&ahead)
        );
        // A moment of no day at all.
        let nonsense = on(&manifest("20261399T0000Z"), "2026-12-13").expect_err("no day");
        assert!(
            matches!(nonsense, Refusal::Future { .. }),
            "{}",
            atomos_error::said(&nonsense)
        );
    }

    /// Verifies: REQ-UPDATE-19. Technique: partition. Oracle: specification.
    #[test]
    fn a_version_of_the_running_system_is_nothing_to_write() {
        // A newer version that is the same system -- its root hash the
        // running one's -- lies in the running slot already: written into
        // the free one, two slots would be that system, and the machine
        // would write it again and start it again on every pass.
        let key = PrivateKey::generate().expect("a key");
        let list = [administrator("nick", &key)];
        let mut again = manifest("20261213T1200Z");
        again.root_hash = RUNNING_ROOT;
        let verdict = judged(
            &signed(&again, &key),
            &list,
            (&settings(), "20261201T0800Z"),
            today(),
        )
        .expect("judged");
        assert_eq!(verdict, Verdict::Running);
    }

    /// Verifies: REQ-SIGN-106. Technique: partition. Oracle: specification.
    #[test]
    fn a_build_s_proof_is_no_update_whoever_signed_it() {
        // Review 3, minor 4: a build an administrator signs -- a test's
        // among them -- proves its version, and is taken by no machine of
        // its name as an update, on its signing day or any other.
        let key = PrivateKey::generate().expect("a key");
        let list = [administrator("nick", &key)];
        let proof = Manifest {
            purpose: Purpose::Proof,
            ..manifest("20261213T1200Z")
        };
        let refused = judged(
            &signed(&proof, &key),
            &list,
            (&settings(), "20261201T0800Z"),
            today(),
        )
        .expect_err("a proof");
        assert!(
            matches!(&refused, Refusal::Proof { version } if version == "20261213T1200Z"),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(
            refused
                .to_string()
                .starts_with("the manifest of 20261213T1200Z is a build's proof of its version"),
            "{}",
            atomos_error::said(&refused)
        );
        // After its signature: a proof signed by a stranger is refused as
        // unsigned, not as a proof.
        let stranger = PrivateKey::generate().expect("a key");
        assert!(matches!(
            judged(
                &signed(&proof, &stranger),
                &list,
                (&settings(), "20261201T0800Z"),
                today(),
            ),
            Err(Refusal::Signer(_))
        ));
    }

    /// Verifies: REQ-UPDATE-20, REQ-UPDATE-22. Technique: boundary, partition.
    /// Oracle: specification.
    #[test]
    fn where_the_version_that_runs_is_not_proven_the_minimum_alone_holds() {
        // Review 3, major 2: no version believed to run -- its manifest
        // refused -- and a manifest held to the minimum the TPM holds alone:
        // an older release than the name says is taken, one below the
        // minimum is not, and the running system is still nothing to write.
        let key = PrivateKey::generate().expect("a key");
        let list = [administrator("nick", &key)];
        let unproven = |manifest: &Manifest| {
            super::judged(
                &signed(manifest, &key),
                &Ed25519 {
                    administrators: &list,
                },
                (
                    &settings(),
                    Running {
                        version: None,
                        root_hash: &RUNNING_ROOT,
                        floor: Some(FLOOR.parse().expect("a day")),
                        hardware: Some(&MACHINE),
                        proven: None,
                    },
                ),
                today(),
            )
        };
        assert!(matches!(
            unproven(&manifest("20261201T0000Z")),
            Ok(Verdict::Newer { .. })
        ));
        assert!(matches!(
            unproven(&manifest("20261130T2359Z")),
            Err(Refusal::Floor { .. })
        ));
        let mut again = manifest("20261213T1200Z");
        again.root_hash = RUNNING_ROOT;
        assert_eq!(unproven(&again).expect("judged"), Verdict::Running);
    }
}
