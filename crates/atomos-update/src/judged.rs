// SPDX-License-Identifier: Apache-2.0

//! A manifest held to the machine it would be written on: whose signature
//! it carries, and whether what it brings is for this machine and newer than
//! what runs (decision 0067).
//!
//! Every check of decision 0057 a device makes of an image that this part of
//! the updater has the means for is here, in one place:
//!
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
//! - **the version** is newer than the one running, by the moment it was
//!   built (Q-325): the same version is nothing to do, and an older one is
//!   refused -- the stand-in for the TPM-anchored minimum version, which a
//!   version older than the running one never passes either.
//!
//! What it does not check yet, and where each goes (decision 0067): the
//! machine key's scope (M18.30), the TPM-anchored minimum version (M9.19),
//! and the revocation list a Management Server keeps (M18.27). Each is one
//! more refusal here, before anything is written.

use atomos_vault::administrator::Day;

use crate::manifest::{Manifest, Signed};
use crate::settings::Settings;
use crate::verifier::Verifier;

/// What runs: its version, and the root hash its signed command line names.
#[derive(Debug, Clone, Copy)]
pub struct Running<'a> {
    /// The version.
    pub version: &'a str,
    /// The root hash.
    pub root_hash: &'a [u8; 32],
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
        "the manifest expired on {expires}, and today is {today}: the update address has \
         offered no manifest signed since, so it is not kept, frozen, or showing this machine an \
         older one than others -- nothing is written"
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
    if built_on(&manifest.version).is_none_or(|built| built > tomorrow) {
        return Err(Refusal::Future {
            version: manifest.version.clone(),
            tomorrow,
        });
    }
    if manifest.root_hash == *running.root_hash {
        return Ok(Verdict::Running);
    }
    let running = running.version;
    // A version is written so that it sorts as it reads (Q-325).
    match manifest.version.as_str().cmp(running) {
        std::cmp::Ordering::Greater => Ok(Verdict::Newer {
            manifest: Box::new(manifest.clone()),
            signer: administrator.name.clone(),
        }),
        std::cmp::Ordering::Equal => Ok(Verdict::Running),
        std::cmp::Ordering::Less => Err(Refusal::Older {
            version: manifest.version.clone(),
            running: running.to_owned(),
        }),
    }
}

/// The day `version`, `20261213T1200Z`, was built on.
fn built_on(version: &str) -> Option<Day> {
    let digits = version.get(..8)?;
    format!("{}-{}-{}", &digits[..4], &digits[4..6], &digits[6..])
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use atomos_vault::administrator::{Administrator, Day, PrivateKey};

    use super::{Refusal, Running, Verdict};
    use crate::manifest::{Held, Manifest, read};
    use crate::settings::Settings;
    use crate::verifier::Ed25519;

    /// The root hash of the system that runs.
    const RUNNING_ROOT: [u8; 32] = [0x11; 32];

    /// [`super::judged`], its signatures held to `administrators`, the
    /// running system's root hash [`RUNNING_ROOT`].
    fn judged(
        signed: &crate::manifest::Signed,
        administrators: &[Administrator],
        (settings, version): (&Settings, &str),
        today: Day,
    ) -> Result<Verdict, Refusal> {
        let running = Running {
            version,
            root_hash: &RUNNING_ROOT,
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
            root_hash: [9; 32],
            system: held,
            verity: held,
            uki: held,
            expires: "2027-01-12".parse().expect("a day"),
        }
    }

    fn settings() -> Settings {
        Settings {
            project: "office".to_owned(),
            machine: "gw".to_owned(),
            from: "https://images.example.net/office/".to_owned(),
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
            atomos_journal::said(&refused)
        );
        assert_eq!(
            refused.to_string(),
            "the manifest's signature does not hold, and nothing is written"
        );
    }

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
            atomos_journal::said(&refused)
        );
        let fingerprint = stranger.public().expect("public").fingerprint();
        assert!(
            atomos_journal::said(&refused).contains(&fingerprint),
            "{}",
            atomos_journal::said(&refused)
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
            atomos_journal::said(&late).contains("expired key signs nothing new"),
            "{}",
            atomos_journal::said(&late)
        );
    }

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
        let older = judged(
            &signed(&manifest("20261130T2359Z"), &key),
            &list,
            (&settings(), "20261201T0800Z"),
            today(),
        )
        .expect_err("older");
        assert!(
            matches!(older, Refusal::Older { .. }),
            "{}",
            atomos_journal::said(&older)
        );
        assert!(
            older
                .to_string()
                .contains("20261130T2359Z, which is older than 20261201T0800Z"),
            "{}",
            atomos_journal::said(&older)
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
            atomos_journal::said(&late)
        );
        assert!(
            late.to_string()
                .starts_with("the manifest expired on 2027-01-12, and today is 2027-01-13"),
            "{}",
            atomos_journal::said(&late)
        );
        // Built tomorrow, by a clock a little ahead, is taken; later is not.
        assert!(on(&manifest("20261214T2359Z"), "2026-12-13").is_ok());
        let ahead = on(&manifest("20991231T0000Z"), "2026-12-13").expect_err("ahead");
        assert!(
            matches!(ahead, Refusal::Future { .. }),
            "{}",
            atomos_journal::said(&ahead)
        );
        assert!(
            ahead.to_string().contains("built after 2026-12-14"),
            "{}",
            atomos_journal::said(&ahead)
        );
        // A moment of no day at all.
        let nonsense = on(&manifest("20261399T0000Z"), "2026-12-13").expect_err("no day");
        assert!(
            matches!(nonsense, Refusal::Future { .. }),
            "{}",
            atomos_journal::said(&nonsense)
        );
    }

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
}
