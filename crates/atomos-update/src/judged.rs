// SPDX-License-Identifier: Apache-2.0

//! A manifest held to the machine it would be written on: whose signature
//! it carries, and whether what it brings is for this machine and newer than
//! what runs (decision 0067).
//!
//! Every check of decision 0057 a device makes of an image that this part of
//! the updater has the means for is here, in one place -- but for the
//! signatures, which are checked before the manifest is read at all
//! ([`crate::written::verified_then_read`]), and whose proof the one kind of
//! manifest judged here carries ([`Signed`]):
//!
//! - **the signatures** are the set the scheme requires, each over the
//!   manifest's lines as raw bytes, for the update's namespace, by a key
//!   one of the project's administrators holds as the image lists them, on
//!   a day it signs on -- the machine's today, as an expired key signs
//!   nothing new (Q-389); the [`crate::verifier::Verifier`] says which, and
//!   checks them before any line is read: a [`Signed`] manifest is one
//!   [`crate::manifest::read`] read from what the verifier vouched for
//!   (REQ-SIGN-215), its signer the administrator it named, whose key is
//!   held to the day here again, as a verifier may vouch whatever the day;
//! - **the project and the machine** are this one's, so that a manifest
//!   signed for another of an administrator's projects, or another machine,
//!   is none for this one;
//! - **the day** is no later than the one it expires on, which `atomos
//!   release` signs [`crate::manifest::VALID_DAYS`] ahead: an address that
//!   is frozen, or that offers some machines an older manifest than others,
//!   shows within a month, as a warning each time a machine asks -- the
//!   freshness TUF's timestamp role gives, at the cadence of releases rather
//!   than of a server that signs online;
//! - **the day it expires on** is no later than
//!   [`crate::manifest::VALID_DAYS`] after tomorrow -- the day a publisher
//!   whose clock runs a day ahead signs on, the allowance the version's own
//!   day is given below: the month is the machine's bound, not only the
//!   publisher's, so that a manifest signed to last until 2099 by whoever
//!   holds an administrator's key is refused rather than taken for as long
//!   as that key lasts, and a frozen address shows within the month all the
//!   same (CONTRIBUTING §12, C-KEPT-1);
//! - **the version** was built no later than tomorrow, so that one signed
//!   on a build host whose clock ran ahead -- `20991231t0000z` -- is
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
//!   built (Q-325): the system that runs is nothing to do, another system
//!   under the same version is refused -- two images of one moment are told
//!   apart by nothing a machine orders by -- and an older one is refused --
//!   the minute the TPM's day does not tell apart. The version that runs is
//!   the one its image says ([`crate::release`]);
//! - **the version that runs** is no older than the one the manifest
//!   requires (decision 0098): a version past a barrier -- a component
//!   that steps one generation at a time -- is taken only from the barrier
//!   or later, so that a machine further behind takes the barrier first,
//!   each its own hop and its own trial;
//! - **the hardware** this machine has, as it was read, meets what the
//!   version needs at its minimum ([`atomos_hardware::judged::judged`],
//!   decision 0099, amended 2026-12-23): a version that asks more than the
//!   machine has is refused before anything is written, and the version
//!   that runs stays, the refusal naming the graphics cards the record
//!   lists where it lacks graphics atomos draws on (decision 0407); a
//!   machine whose hardware was not read is held to nothing it has
//!   ([`atomos_hardware::judged::judged_level`]). Below the recommended
//!   level alone it is written, and each shortfall said as a warning -- one
//!   the configuration acknowledged when the machine was installed, or one
//!   a newer version raised since, which nobody did.
//!
//! What it does not check yet, and where each goes (decision 0067): the
//! machine key's scope (M18.30) and the revocation list a Management Server
//! keeps (M18.27). Each is one more refusal here, before anything is
//! written.

use atomos_vault::administrator::Day;

use crate::manifest::{Manifest, Signed};
use crate::settings::Settings;

/// What runs: its version, the root hash its signed command line names, and
/// the minimum version the TPM holds.
#[derive(Debug, Clone, Copy)]
pub struct Running<'a> {
    /// The version, as its image says it
    /// ([`crate::machine::Machine::version`]).
    pub version: &'a str,
    /// The root hash.
    pub root_hash: &'a [u8; 32],
    /// The day of the minimum version, where it is in force: none where
    /// it is ahead of the clock ([`crate::floor::Minimum::Ahead`]), and a
    /// manifest is held to the version that runs alone.
    pub floor: Option<Day>,
    /// The hardware the machine has, as it was read where it can be seen
    /// ([`crate::machine::Machine::hardware`]): none where it was not.
    pub hardware: Option<&'a atomos_hardware::inventory::Inventory>,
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
        /// Where this machine falls short of the level it recommends: said
        /// as it is written.
        hardware: atomos_hardware::judged::Judgement,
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
    /// Signed to be taken for longer than a manifest is.
    #[error(
        "the manifest is signed to be taken until {expires}, after {latest}: a manifest is \
         signed for thirty days, and a day more is allowed a clock ahead, so the publishing \
         host's clock ran ahead, this machine's runs behind, or it was signed to last longer \
         -- to be taken for as long as its signer's key lasts, and keep a frozen source from \
         showing -- and nothing is written"
    )]
    Overlong {
        /// The day it expires on.
        expires: Day,
        /// The latest day a manifest signed by tomorrow expires on.
        latest: Day,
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
        /// The version that runs.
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
    /// Another system than the one that runs, under the same version: two
    /// images of one moment of their inputs.
    #[error(
        "the manifest brings {version}, another system than the one that runs under the same \
         version: two images of the same inputs' moment are told apart by nothing a machine \
         orders by, so nothing is written; a configuration changed alone gets a version of its \
         own once the configuration is a locked input (M9.78)"
    )]
    Twin {
        /// The version it brings, and the one that runs.
        version: String,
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

/// What `signed` -- a manifest read from what a verifier vouched for, and
/// the administrator who signed it -- brings the machine `settings`
/// describe, which runs `running`, judged on `today`. Only a [`Signed`]
/// manifest is judged, which [`crate::manifest::read`] alone makes.
///
/// Its signer's key is held to `today` here, whatever the verifier held it
/// to: a verifier vouches for a signature whatever the day where the
/// project reads a publication it keeps
/// ([`crate::verifier::Verifier::authenticated`]), and an expired key signs
/// nothing new (Q-389) however the manifest was read.
///
/// Past its day, a manifest is refused as [`Refusal::Expired`]: the one
/// refusal a machine says as a warning rather than an error, as nothing on
/// it is wrong.
///
/// # Errors
///
/// [`Refusal`], the first check that does not hold, in the order the module
/// says them: the signer's key on `today` first, as the signatures over the
/// lines held before the manifest was read.
pub fn judged(
    signed: &Signed<'_>,
    (settings, running): (&Settings, Running<'_>),
    today: Day,
) -> Result<Verdict, Refusal> {
    signed.signer().signs_on(today).map_err(Refusal::Signer)?;
    let manifest = signed.manifest();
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
    let latest = tomorrow.days_later(crate::manifest::VALID_DAYS);
    if manifest.expires > latest {
        return Err(Refusal::Overlong {
            expires: manifest.expires,
            latest,
        });
    }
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
        // The machine as it was read, its graphics cards with it, so that
        // a refusal names them (decision 0407); nothing where it was not.
        let hardware =
            atomos_hardware::judged::judged_level(&manifest.requirements, running.hardware);
        if hardware.refuses() {
            return Err(Refusal::Hardware {
                version: manifest.version.clone(),
                shortfalls: hardware.said(),
            });
        }
        Ok(Verdict::Newer {
            manifest: Box::new(manifest.clone()),
            signer: signed.signer().name.clone(),
            hardware,
        })
    };
    if let Some(requires) = &manifest.requires
        && running.version < requires.as_str()
    {
        return Err(Refusal::Requires {
            version: manifest.version.clone(),
            requires: requires.clone(),
            running: running.version.to_owned(),
        });
    }
    let version = running.version;
    // A version is written so that it sorts as it reads (Q-325).
    match manifest.version.as_str().cmp(version) {
        std::cmp::Ordering::Greater => newer(),
        // The system that runs was told apart by its root hash above:
        // this is another under its version.
        std::cmp::Ordering::Equal => Err(Refusal::Twin {
            version: version.to_owned(),
        }),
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
    use proptest::strategy::Strategy as _;

    use super::{Refusal, Running, Verdict};
    use crate::manifest::{Held, Manifest, read};
    use crate::settings::Settings;
    use crate::verifier::{Ed25519, Verifier as _};
    use crate::written::verified_then_read;

    /// The key of the administrator every manifest here declares.
    const DECLARED: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJJmPa8WJJ4fQ5STTIVImBqZ1dBE7k/Gdqh8Vfvwc4PW";

    /// The root hash of the system that runs.
    const RUNNING_ROOT: [u8; 32] = [0x11; 32];

    /// The machine judged on: two gibibytes and two processors.
    static MACHINE: std::sync::LazyLock<Inventory> = std::sync::LazyLock::new(|| Inventory {
        memory: 2 << 30,
        cores: 2,
        ..Inventory::default()
    });

    /// The day of the minimum version the TPM holds: the version that runs,
    /// `20261201t0800z`, was marked good.
    const FLOOR: &str = "2026-12-01";

    /// [`super::judged`], the running system's root hash [`RUNNING_ROOT`]:
    /// see [`judged_on`].
    fn judged(
        written: &str,
        administrators: &[Administrator],
        (settings, version): (&Settings, &str),
        today: Day,
    ) -> Result<Verdict, Refusal> {
        let running = Running {
            version,
            root_hash: &RUNNING_ROOT,
            floor: Some(FLOOR.parse().expect("a day")),
            hardware: Some(&MACHINE),
        };
        judged_on(written, administrators, (settings, running), today)
    }

    /// [`super::judged`] of the manifest `written`, as the writer comes to
    /// it: its signatures held to `administrators` over its lines' raw
    /// bytes, and only then its lines read.
    fn judged_on(
        written: &str,
        administrators: &[Administrator],
        (settings, running): (&Settings, Running<'_>),
        today: Day,
    ) -> Result<Verdict, Refusal> {
        let verifier = Ed25519 { administrators };
        let signed = match verified_then_read(written.as_bytes(), &verifier, today, read) {
            Ok(signed) => signed,
            Err(crate::written::Error::Refused(refused)) => return Err(refused),
            Err(error) => panic!("read: {}", atomos_error::said(&error)),
        };
        super::judged(&signed, (settings, running), today)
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
        }
    }

    fn settings() -> Settings {
        Settings {
            project: "office".to_owned(),
            machine: "gw".to_owned(),
            cluster: None,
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

    /// `manifest` as `key` signs it.
    fn signed(manifest: &Manifest, key: &PrivateKey) -> String {
        manifest.signed(key).expect("signed")
    }

    /// Verifies: REQ-SIGN-90, REQ-UPDATE-20. Technique: partition. Oracle: specification.
    #[test]
    fn a_newer_version_an_administrator_signed_is_written() {
        let key = PrivateKey::generate().expect("a key");
        let other = PrivateKey::generate().expect("a key");
        let list = [administrator("ann", &other), administrator("nick", &key)];
        let verdict = judged(
            &signed(&manifest("20261213t1200z"), &key),
            &list,
            (&settings(), "20261201t0800z"),
            today(),
        )
        .expect("judged");
        assert_eq!(
            verdict,
            Verdict::Newer {
                manifest: Box::new(manifest("20261213t1200z")),
                signer: "nick".to_owned(),
                hardware: atomos_hardware::judged::Judgement::default(),
            }
        );
        // The system that runs, under its version, is nothing to do.
        let mut runs = manifest("20261213t1200z");
        runs.root_hash = RUNNING_ROOT;
        let running = judged(
            &signed(&runs, &key),
            &list,
            (&settings(), "20261213t1200z"),
            today(),
        )
        .expect("judged");
        assert_eq!(running, Verdict::Running);
    }

    /// Verifies: REQ-SIGN-89. Technique: partition. Oracle: specification.
    #[test]
    fn a_manifest_changed_after_it_was_signed_is_refused_as_tampered() {
        let key = PrivateKey::generate().expect("a key");
        let written = signed(&manifest("20261213t1200z"), &key);
        // A part's hash changed on the way: the signature is over the one
        // that was signed.
        let changed = written.replacen(
            &atomos_hexadecimal::encode([7; 32]),
            &atomos_hexadecimal::encode([8; 32]),
            1,
        );
        assert_ne!(changed, written);
        let refused = judged(
            &changed,
            &[administrator("nick", &key)],
            (&settings(), "20261201t0800z"),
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
            &signed(&manifest("20261213t1200z"), &stranger),
            &list,
            (&settings(), "20261201t0800z"),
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
            &signed(&manifest("20261213t1200z"), &key),
            &list,
            (&settings(), "20261201t0800z"),
            "2027-12-02".parse().expect("a day"),
        )
        .expect_err("expired");
        assert!(
            atomos_error::said(&late).contains("expired key signs nothing new"),
            "{}",
            atomos_error::said(&late)
        );
        // Read however a verifier vouched for it -- whatever the day, as the
        // project reads a publication it keeps -- a manifest valid until
        // after the key is judged by the key's days all the same.
        let lasting = Manifest {
            expires: "2027-12-31".parse().expect("a day"),
            ..manifest("20261213t1200z")
        };
        let written = signed(&lasting, &key);
        let verifier = Ed25519 {
            administrators: &list,
        };
        let apart = crate::manifest::separated(written.as_bytes()).expect("held apart");
        let vouched = verifier
            .authenticated(&apart)
            .expect("nick's, whatever the day");
        let whenever = read(&vouched).expect("read");
        let running = Running {
            version: "20261201t0800z",
            root_hash: &RUNNING_ROOT,
            floor: Some(FLOOR.parse().expect("a day")),
            hardware: Some(&MACHINE),
        };
        let late = super::judged(
            &whenever,
            (&settings(), running),
            "2027-12-02".parse().expect("a day"),
        )
        .expect_err("expired");
        assert!(
            matches!(
                late,
                Refusal::Signer(atomos_vault::administrator::Error::Expired { .. })
            ),
            "{}",
            atomos_error::said(&late)
        );
        // Within the key's days, and within the month a manifest is taken
        // for, the same manifest is newer.
        assert!(matches!(
            super::judged(
                &whenever,
                (&settings(), running),
                "2027-11-30".parse().expect("a day")
            ),
            Ok(Verdict::Newer { .. })
        ));
    }

    /// Verifies: REQ-UPDATE-124, REQ-UPDATE-19. Technique: boundary, partition.
    /// Oracle: specification.
    #[test]
    fn a_version_past_a_barrier_is_taken_only_from_the_barrier_on() {
        let key = PrivateKey::generate().expect("a key");
        let list = [administrator("nick", &key)];
        let barred = Manifest {
            requires: Some("20261205t0900z".to_owned()),
            ..manifest("20261213t1200z")
        };
        let refused = judged(
            &signed(&barred, &key),
            &list,
            (&settings(), "20261201t0800z"),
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
            "the manifest brings 20261213t1200z, which is taken only from 20261205t0900z or \
             later, and 20261201t0800z runs: a component steps one generation at a time, so \
             20261205t0900z is written first, and marked good, before 20261213t1200z -- \
             nothing is written (decision 0098)"
        );
        // From the barrier itself, and from after it, taken.
        for running in ["20261205t0900z", "20261206t0000z"] {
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
        // The system that runs is nothing to do, barrier or not.
        let same = Manifest {
            root_hash: RUNNING_ROOT,
            ..barred
        };
        assert_eq!(
            judged(
                &signed(&same, &key),
                &list,
                (&settings(), "20261201t0800z"),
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
        let mut theirs = manifest("20261213t1200z");
        theirs.machine = "nas".to_owned();
        let refused = judged(
            &signed(&theirs, &key),
            &list,
            (&settings(), "20261201t0800z"),
            today(),
        )
        .expect_err("another machine's");
        assert_eq!(
            refused.to_string(),
            "the manifest is for the machine nas of the project office, and this is gw of \
             office: nothing is written"
        );
        let mut elsewhere = manifest("20261213t1200z");
        elsewhere.project = "home".to_owned();
        assert!(matches!(
            judged(
                &signed(&elsewhere, &key),
                &list,
                (&settings(), "20261201t0800z"),
                today()
            ),
            Err(Refusal::Elsewhere { .. })
        ));
        // Older by the minute, on the minimum's day: the version that runs
        // tells them apart.
        let older = judged(
            &signed(&manifest("20261201t0759z"), &key),
            &list,
            (&settings(), "20261201t0800z"),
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
                .contains("20261201t0759z, which is older than 20261201t0800z"),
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
            &signed(&manifest("20261130t2359z"), &key),
            &list,
            (&settings(), "20261101t0000z"),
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
            "the manifest brings 20261130t2359z, built before 2026-12-01, the day of the minimum \
             version this machine's TPM holds: a version marked good here is never gone back \
             from, and nothing is written"
        );
        // Of the minimum's day itself: taken, as newer than the name.
        assert!(
            judged(
                &signed(&manifest("20261201t0000z"), &key),
                &list,
                (&settings(), "20261101t0000z"),
                today(),
            )
            .is_ok()
        );
        // A minimum ahead of the clock, not enforced: the same release held
        // to the version that runs alone, and taken.
        let running = Running {
            version: "20261101t0000z",
            root_hash: &RUNNING_ROOT,
            floor: None,
            hardware: Some(&MACHINE),
        };
        assert!(matches!(
            judged_on(
                &signed(&manifest("20261130t2359z"), &key),
                &list,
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
        let mut larger = manifest("20261213t1200z");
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
            (&settings(), "20261201t0800z"),
            today(),
        )
        .expect_err("refused");
        assert!(matches!(refused, Refusal::Hardware { .. }), "{refused:?}");
        assert_eq!(
            refused.to_string(),
            "the manifest brings 20261213t1200z, which needs more than this machine has -- \
             memory: 4096 MiB at the minimum, and the machine has 2048 MiB; processors: 4 \
             processors at the minimum, and the machine has 2 processors -- so it would not run \
             here: the version that runs stays, and nothing is written"
        );
        // Below the recommended level alone: written, each shortfall kept to
        // be said.
        let mut recommends = manifest("20261213t1200z");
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
            (&settings(), "20261201t0800z"),
            today(),
        )
        .expect("written") else {
            panic!("a newer version");
        };
        assert_eq!(hardware.shortfalls.len(), 1);
        assert_eq!(
            hardware.shortfalls[0].to_string(),
            "memory: 8192 MiB at the recommended, and the machine has 2048 MiB"
        );
        // Its hardware not read: held to nothing it has, so the larger one
        // is refused, and one that asks nothing of the machine written.
        let unread = |manifest: &Manifest| {
            judged_on(
                &signed(manifest, &key),
                &list,
                (
                    &settings(),
                    Running {
                        version: "20261201t0800z",
                        root_hash: &RUNNING_ROOT,
                        floor: Some(FLOOR.parse().expect("a day")),
                        hardware: None,
                    },
                ),
                today(),
            )
        };
        assert!(matches!(unread(&larger), Err(Refusal::Hardware { .. })));
        let modest = Manifest {
            requirements: Requirements::default(),
            ..manifest("20261213t1200z")
        };
        assert!(matches!(unread(&modest), Ok(Verdict::Newer { .. })));
        // The version that runs, whatever it needs, is nothing to write.
        larger.root_hash = RUNNING_ROOT;
        assert!(matches!(
            judged(
                &signed(&larger, &key),
                &list,
                (&settings(), "20261201t0800z"),
                today(),
            ),
            Ok(Verdict::Running)
        ));
    }

    /// Verifies: REQ-PLANE-30. Technique: partition. Oracle: specification.
    #[test]
    fn a_version_drawn_on_a_screen_is_refused_a_machine_of_nvidia_s_cards_naming_them() {
        let key = PrivateKey::generate().expect("a key");
        let list = [administrator("nick", &key)];
        let drawn = Manifest {
            requirements: Requirements::new(
                &Level {
                    capabilities: [atomos_hardware::capability::Capability::Graphics].into(),
                    ..Level::default()
                },
                &Level::default(),
            ),
            ..manifest("20261213t1200z")
        };
        // The machine as its record says it: NVIDIA's card alone, which a
        // record lists by its identifiers.
        let recorded = atomos_hardware::inventory::read(
            "memory 2147483648\ncores 2\ncapabilities none\ncapabilities-not-known none\n\
             secure-boot absent\nflaws known\ngraphics 0000:01:00.0 10de:2520\n",
        )
        .expect("a record");
        let refused = judged_on(
            &signed(&drawn, &key),
            &list,
            (
                &settings(),
                Running {
                    version: "20261201t0800z",
                    root_hash: &RUNNING_ROOT,
                    floor: Some(FLOOR.parse().expect("a day")),
                    hardware: Some(&recorded),
                },
            ),
            today(),
        )
        .expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "the manifest brings 20261213t1200z, which needs more than this machine has -- This \
             computer has only an NVIDIA graphics card (10de:2520). atomos 1.0 does not support \
             NVIDIA cards, so it cannot show a desktop or a kiosk here. -- so it would not run \
             here: the version that runs stays, and nothing is written"
        );
    }

    #[test]
    fn a_manifest_past_its_day_or_from_a_build_ahead_of_time_is_refused() {
        let key = PrivateKey::generate().expect("a key");
        let list = [administrator("nick", &key)];
        let on = |manifest: &Manifest, today: &str| {
            judged(
                &signed(manifest, &key),
                &list,
                (&settings(), "20261201t0800z"),
                today.parse().expect("a day"),
            )
        };
        let newer = manifest("20261213t1200z");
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
        assert!(on(&manifest("20261214t2359z"), "2026-12-13").is_ok());
        let ahead = on(&manifest("20991231t0000z"), "2026-12-13").expect_err("ahead");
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
        let nonsense = on(&manifest("20261399t0000z"), "2026-12-13").expect_err("no day");
        assert!(
            matches!(nonsense, Refusal::Future { .. }),
            "{}",
            atomos_error::said(&nonsense)
        );
    }

    /// Verifies: REQ-SIGN-232. Technique: boundary, three values of the
    /// day a manifest expires on against the machine's today -- thirty,
    /// thirty-one and thirty-two days on -- and the latest day its written
    /// form holds. Oracle: CONTRIBUTING §12 (C-KEPT-1): a manifest is
    /// signed for [`crate::manifest::VALID_DAYS`] days, and a clock a day
    /// ahead is allowed as [`Refusal::Future`] allows it.
    #[test]
    fn a_manifest_signed_to_last_past_thirty_days_after_tomorrow_is_refused() {
        let key = PrivateKey::generate().expect("a key");
        let list = [administrator("nick", &key)];
        let on = |expires: &str| {
            let mut offered = manifest("20261213t1200z");
            offered.expires = expires.parse().expect("a day");
            judged(
                &signed(&offered, &key),
                &list,
                (&settings(), "20261201t0800z"),
                today(),
            )
        };
        assert!(on("2027-01-12").is_ok(), "thirty days on, as published");
        assert!(on("2027-01-13").is_ok(), "signed by a clock a day ahead");
        for (expires, said) in [
            (
                "2027-01-14",
                "the manifest is signed to be taken until 2027-01-14, after 2027-01-13: a \
                 manifest is signed for thirty days, and a day more is allowed a clock ahead, so \
                 the publishing host's clock ran ahead, this machine's runs behind, or it was \
                 signed to last longer",
            ),
            (
                "9999-12-31",
                "the manifest is signed to be taken until 9999-12-31, after 2027-01-13",
            ),
        ] {
            let refused = on(expires).expect_err("overlong");
            assert!(
                matches!(refused, Refusal::Overlong { .. }),
                "{}",
                atomos_error::said(&refused)
            );
            assert!(
                refused.to_string().starts_with(said),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    /// The key every offer of [`offers_are_taken_by_their_days`] is signed
    /// with: the administrator's, of which the adversary holds a copy.
    static KEY: std::sync::LazyLock<PrivateKey> =
        std::sync::LazyLock::new(|| PrivateKey::generate().expect("a key"));

    /// The version built at noon on `day`.
    fn built_on(day: Day) -> String {
        format!("{}t1200z", day.to_string().replace('-', ""))
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-SIGN-232, REQ-SIGN-97. Technique: property,
        /// state-based (CONTRIBUTING §7a rule 11, C-KEPT-1): a series of
        /// days, on each a manifest offered for a version of that day --
        /// the project's release, signed to expire
        /// [`crate::manifest::VALID_DAYS`] on, or an adversary's, signed
        /// with a copy of the same key to expire past the bound, at the
        /// latest day its form holds among them -- the version that runs
        /// moving with what is taken. Oracle: invariant: no adversary's
        /// manifest is ever taken, and every release is, whatever was
        /// offered before it.
        #[test]
        fn offers_are_taken_by_their_days(
            steps in proptest::collection::vec(
                (
                    1i64..=40,
                    proptest::prop_oneof![
                        proptest::strategy::Just(None),
                        (1i64..=400).prop_map(Some),
                        proptest::strategy::Just(Some(i64::MAX)),
                    ],
                ),
                1..8,
            ),
        ) {
            let list = [administrator("nick", &KEY)];
            let mut today = today();
            let mut running = "20261201t0800z".to_owned();
            for (days, past) in steps {
                today = today.days_later(days);
                let version = built_on(today);
                let mut offered = manifest(&version);
                let latest = today.days_later(1 + crate::manifest::VALID_DAYS);
                offered.expires = match past {
                    None => today.days_later(crate::manifest::VALID_DAYS),
                    Some(i64::MAX) => "9999-12-31".parse().expect("a day"),
                    Some(past) => latest.days_later(past),
                };
                let verdict = judged(&signed(&offered, &KEY), &list, (&settings(), &running), today);
                match (past, verdict) {
                    (None, Ok(Verdict::Newer { manifest, .. })) => running = manifest.version,
                    (Some(_), Err(Refusal::Overlong { expires, latest: said })) => {
                        proptest::prop_assert_eq!(expires, offered.expires);
                        proptest::prop_assert_eq!(said, latest);
                    }
                    (past, verdict) => proptest::prop_assert!(false, "{past:?}: {verdict:?}"),
                }
            }
        }
    }

    /// Requirement: two images of the same moment are told apart by
    /// nothing a machine orders by: the system that runs, under its
    /// version, is nothing to do, and another system under that version is
    /// refused. Technique: the same version with the same root hash and
    /// with another. Oracle: Q-325 and roadmap M9.78.
    #[test]
    fn another_system_under_the_version_that_runs_is_refused() {
        let key = PrivateKey::generate().expect("a key");
        let list = [administrator("nick", &key)];
        let mut same = manifest("20261201t0800z");
        same.root_hash = RUNNING_ROOT;
        assert_eq!(
            judged(
                &signed(&same, &key),
                &list,
                (&settings(), "20261201t0800z"),
                today(),
            )
            .expect("judged"),
            Verdict::Running
        );
        let twin = judged(
            &signed(&manifest("20261201t0800z"), &key),
            &list,
            (&settings(), "20261201t0800z"),
            today(),
        )
        .expect_err("another system");
        assert!(
            matches!(&twin, Refusal::Twin { version } if version == "20261201t0800z"),
            "{}",
            atomos_error::said(&twin)
        );
        assert_eq!(
            twin.to_string(),
            "the manifest brings 20261201t0800z, another system than the one that runs under the \
             same version: two images of the same inputs' moment are told apart by nothing a \
             machine orders by, so nothing is written; a configuration changed alone gets a \
             version of its own once the configuration is a locked input (M9.78)"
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
        let mut again = manifest("20261213t1200z");
        again.root_hash = RUNNING_ROOT;
        let verdict = judged(
            &signed(&again, &key),
            &list,
            (&settings(), "20261201t0800z"),
            today(),
        )
        .expect("judged");
        assert_eq!(verdict, Verdict::Running);
    }
}
