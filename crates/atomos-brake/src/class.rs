// SPDX-License-Identifier: Apache-2.0

//! The classes of security-critical acts, a closed catalogue (decision
//! 0097): what one act of each is, the limits it is held to unless the
//! project lowers or raises them, and where it is counted.
//!
//! The defaults are absolute, never shares of a fleet (the owner,
//! 2026-12-16): about a hundred a day where persons and devices come and go,
//! and very few for what takes away the way back -- backups deleted, their
//! keeping cut, a target removed, a deletion's lock lifted -- as real
//! attacks begin there (ATT&CK T1490; Code Spaces, 2014). The hour's limit
//! catches a burst, the day's the slow and steady. Each class is held to
//! two limits: one actor's, and the project's -- every actor's acts
//! together, set higher -- so that acts spread over many names, or over a
//! name renamed, are counted all the same (decision 0097).

use std::fmt;
use std::str::FromStr;

use atomos_gettext::Message;

use crate::limits::{Limit, Scope};

/// A class of security-critical acts: what is counted together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// An administrator added, a key admitted for one, a key's days
    /// extended, an administrator's rights changed, or the recovery key
    /// named or replaced: the doors a rogue makes themselves (T1098,
    /// T1136).
    AdministratorGrants,
    /// An administrator removed or suspended, another's key replaced, a
    /// key's days cut, or the recovery key removed: the legitimate ones
    /// locked out (T1531).
    AdministratorRemovals,
    /// A version published for machines: what a signature puts on every
    /// machine in its scope (Q-381, IR-11). Each wants four eyes where the
    /// executor trusts several administrators, as an image is its own
    /// executor (decision 0097).
    Publications,
    /// A device, a guest, a plane instance, an issuing authority or a
    /// service admitted to the register, or admitted anew in place of
    /// another.
    DeviceAdmissions,
    /// A device or a guest locked, revoked or wiped: the fleet cut off
    /// (T1531, T1489).
    DeviceLocks,
    /// What is no device's locked, suspended or revoked: a plane instance,
    /// an issuing authority, a service (T1489).
    CertificateRevocations,
    /// A shell certificate issued to a person for a machine, counted per
    /// machine (T1021.004).
    ShellAccess,
    /// A secret of the vault read through a service (T1555, T1552).
    SecretReads,
    /// A secret of the vault replaced, rotated or removed (T1485).
    SecretChanges,
    /// An entry that keeps a workload's data -- a database cluster, a
    /// database, a key-value store, a bucket, a volume, a workload's mount
    /// of one -- taken out of the version a machine runs (T1485).
    Deletions,
    /// What takes away the way back: a backup deleted outside its keeping,
    /// its keeping cut, a backup's target removed, a deletion's lock lifted
    /// (T1490).
    BackupReductions,
    /// A limit of this brake raised, a lock, a revoke or a suspension
    /// ended, or an act of a kind the register does not know (T1562).
    Weakenings,
    /// A person added, disabled or removed, a credential reset, a role
    /// handed out or taken (T1531, T1098).
    IdentityChanges,
    /// A machine, device or network contained after an intrusion: a
    /// response, which strengthens -- counted, so that its alerts say a mass
    /// containment (F25), and never blocked, as braking the defenders helps
    /// only the intruder ([`Class::is_response`]).
    Containment,
}

impl Class {
    /// Every class, in the catalogue's order: the order every list of them
    /// is written in.
    pub const ALL: [Self; 14] = [
        Self::AdministratorGrants,
        Self::AdministratorRemovals,
        Self::Publications,
        Self::DeviceAdmissions,
        Self::DeviceLocks,
        Self::CertificateRevocations,
        Self::ShellAccess,
        Self::SecretReads,
        Self::SecretChanges,
        Self::Deletions,
        Self::BackupReductions,
        Self::Weakenings,
        Self::IdentityChanges,
        Self::Containment,
    ];

    /// The word the project's `brake` block, the image's limits, the ledger
    /// and the metrics write it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::AdministratorGrants => "administrator_grants",
            Self::AdministratorRemovals => "administrator_removals",
            Self::Publications => "publications",
            Self::DeviceAdmissions => "device_admissions",
            Self::DeviceLocks => "device_locks",
            Self::CertificateRevocations => "certificate_revocations",
            Self::ShellAccess => "shell_access",
            Self::SecretReads => "secret_reads",
            Self::SecretChanges => "secret_changes",
            Self::Deletions => "deletions",
            Self::BackupReductions => "backup_reductions",
            Self::Weakenings => "weakenings",
            Self::IdentityChanges => "identity_changes",
            Self::Containment => "containment",
        }
    }

    /// What one act of it is, said for a person: every act the machine
    /// (`atomos-update`'s `braked::acts`) and the register
    /// (`atomos-register`'s `brake::class_of`) count in it today, and no
    /// act of it that no built counter counts yet; a class none counts yet,
    /// what it is to count.
    #[must_use]
    pub fn act(self) -> &'static str {
        match self {
            Self::AdministratorGrants => {
                "an administrator added, a key admitted for one or its days extended, an \
                 administrator's rights changed, or the recovery key named or replaced"
            }
            Self::AdministratorRemovals => {
                "an administrator removed or suspended, another's key replaced, a key's days cut, \
                 or the recovery key removed"
            }
            Self::Publications => "a version published for a machine",
            Self::DeviceAdmissions => {
                "a device, a guest, a plane instance, an issuing authority or a service admitted, \
                 or one admitted anew in place of another"
            }
            Self::DeviceLocks => "a device or a guest locked, revoked or wiped",
            Self::CertificateRevocations => {
                "a plane instance, an issuing authority or a service locked, suspended or revoked"
            }
            Self::ShellAccess => "a shell certificate issued for a machine",
            Self::SecretReads => "a secret of the vault read through a service",
            Self::SecretChanges => "a secret of the vault replaced, rotated or removed",
            Self::Deletions => {
                "a database cluster, a database, a key-value store, a bucket, a volume or a \
                 workload's mount of one taken out of the version a machine runs"
            }
            Self::BackupReductions => {
                "a backup deleted outside its keeping, its keeping cut, a target removed or a \
                 deletion's lock lifted"
            }
            Self::Weakenings => {
                "a limit of the brake raised, a lock, a revoke or a suspension ended, or an act of \
                 a kind the register does not know"
            }
            Self::IdentityChanges => {
                "a person added, disabled or removed, a credential reset, a role handed out or \
                 taken"
            }
            Self::Containment => "a machine, device or network contained",
        }
    }

    /// `count` of its acts, with its noun in the count's plural: "1
    /// publication", "3 administrator grants".
    #[must_use]
    pub fn counted(self, count: u64) -> String {
        self.acts().english_counted(count)
    }

    /// A count of its acts, as a message whose plural the count chooses.
    const fn acts(self) -> Message {
        match self {
            Self::AdministratorGrants => {
                Message::counted("%s administrator grant", "%s administrator grants")
            }
            Self::AdministratorRemovals => {
                Message::counted("%s administrator removal", "%s administrator removals")
            }
            Self::Publications => Message::counted("%s publication", "%s publications"),
            Self::DeviceAdmissions => {
                Message::counted("%s device admission", "%s device admissions")
            }
            Self::DeviceLocks => Message::counted("%s device lock", "%s device locks"),
            Self::CertificateRevocations => {
                Message::counted("%s certificate revocation", "%s certificate revocations")
            }
            Self::ShellAccess => Message::counted("%s shell access", "%s shell accesses"),
            Self::SecretReads => Message::counted("%s secret read", "%s secret reads"),
            Self::SecretChanges => Message::counted("%s secret change", "%s secret changes"),
            Self::Deletions => Message::counted("%s deletion", "%s deletions"),
            Self::BackupReductions => {
                Message::counted("%s backup reduction", "%s backup reductions")
            }
            Self::Weakenings => Message::counted("%s weakening", "%s weakenings"),
            Self::IdentityChanges => Message::counted("%s identity change", "%s identity changes"),
            Self::Containment => Message::counted("%s containment", "%s containments"),
        }
    }

    /// The limits atomos holds it to where the project says nothing: the
    /// most one actor makes in an hour and in a day, and the most every
    /// actor together makes -- twice one actor's, so that one actor alone
    /// never reaches the project's limit, and a second pair of hands or a
    /// name renamed does not double what passes.
    #[must_use]
    pub fn default_limit(self, scope: Scope) -> Limit {
        let (hour, day) = match self {
            Self::AdministratorGrants => (3, 5),
            Self::AdministratorRemovals | Self::Weakenings | Self::Containment => (5, 10),
            Self::Publications => (5, 20),
            Self::DeviceAdmissions | Self::DeviceLocks | Self::IdentityChanges => (50, 100),
            Self::CertificateRevocations | Self::ShellAccess | Self::SecretChanges => (20, 50),
            Self::SecretReads => (50, 200),
            Self::Deletions => (10, 20),
            Self::BackupReductions => (2, 3),
        };
        let times = match scope {
            Scope::Actor => 1,
            Scope::Project => 2,
        };
        Limit {
            hour: hour * times,
            day: day * times,
        }
    }

    /// Where its acts take effect, and so where they are counted: never in
    /// the actor's own command line.
    #[must_use]
    pub fn counted_by(self) -> &'static [Executor] {
        match self {
            Self::AdministratorGrants | Self::AdministratorRemovals => &[
                Executor::Machine,
                Executor::CertificateAuthority,
                Executor::ManagementServer,
            ],
            Self::Publications | Self::Weakenings => {
                &[Executor::Machine, Executor::ManagementServer]
            }
            Self::DeviceAdmissions
            | Self::DeviceLocks
            | Self::CertificateRevocations
            | Self::ShellAccess => &[Executor::CertificateAuthority],
            Self::SecretReads | Self::SecretChanges => &[Executor::ManagementServer],
            Self::Deletions => &[Executor::Machine, Executor::BackupHub],
            Self::BackupReductions => &[Executor::BackupHub],
            Self::IdentityChanges => &[Executor::Identity],
            Self::Containment => &[Executor::Containment],
        }
    }

    /// Whether each of its acts is a response to an intrusion: counted and
    /// alerted, and never blocked by its count (decision 0097).
    #[must_use]
    pub fn is_response(self) -> bool {
        self == Self::Containment
    }

    /// Whether an executor that counts it is built: a class none counts yet
    /// is configured all the same, and said to be unenforced.
    #[must_use]
    pub fn is_enforced(self) -> bool {
        self.counted_by().iter().any(|executor| executor.is_built())
    }
}

impl fmt::Display for Class {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.word().replace('_', " "))
    }
}

impl FromStr for Class {
    type Err = Unknown;

    fn from_str(word: &str) -> Result<Self, Unknown> {
        Self::ALL
            .into_iter()
            .find(|class| class.word() == word)
            .ok_or_else(|| Unknown {
                written: word.to_owned(),
            })
    }
}

/// A word that names no class.
#[derive(Debug, thiserror::Error)]
#[error("{written:?} is no class of the velocity brake")]
pub struct Unknown {
    /// What was written.
    pub written: String,
}

/// A component that makes an act take effect, and so counts it: what the
/// actor cannot rewrite with their key alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Executor {
    /// Every machine that takes its updates (`atomos-update`): what a
    /// publish does to the administrators it trusts, and to the entries
    /// that keep its workloads' data.
    Machine,
    /// The certificate authority's hosts (Q-345).
    CertificateAuthority,
    /// The management server's interface and its push hook (Q-319, Q-354).
    ManagementServer,
    /// Each backup hub, for its own copy (decision 0058).
    BackupHub,
    /// Identity, for its own plane (Q-346).
    Identity,
    /// The containment engine (F25).
    Containment,
}

impl Executor {
    /// Every executor, in the catalogue's order.
    pub const ALL: [Self; 6] = [
        Self::Machine,
        Self::CertificateAuthority,
        Self::ManagementServer,
        Self::BackupHub,
        Self::Identity,
        Self::Containment,
    ];

    /// Whether it counts today: the machine's updater does; the others
    /// count once they are built, each through this crate.
    #[must_use]
    pub fn is_built(self) -> bool {
        matches!(self, Self::Machine)
    }
}

impl fmt::Display for Executor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Machine => "every machine that takes its updates",
            Self::CertificateAuthority => "the certificate authority",
            Self::ManagementServer => "the management server",
            Self::BackupHub => "each backup hub",
            Self::Identity => "Identity",
            Self::Containment => "the containment engine",
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{Class, Executor};
    use crate::limits::Scope;

    #[test]
    fn a_count_of_acts_takes_its_noun_in_the_count_s_plural() {
        assert_eq!(Class::Publications.counted(1), "1 publication");
        assert_eq!(Class::Publications.counted(0), "0 publications");
        assert_eq!(
            Class::AdministratorGrants.counted(12),
            "12 administrator grants"
        );
        assert_eq!(Class::ShellAccess.counted(2), "2 shell accesses");
        for class in Class::ALL {
            assert!(class.counted(1).starts_with("1 "), "{class}");
            assert_ne!(
                class.counted(1),
                class.counted(2).replacen('2', "1", 1),
                "{class}"
            );
        }
    }

    #[test]
    fn every_class_reads_back_from_its_word_and_no_other_word_reads() {
        let words: BTreeSet<&str> = Class::ALL.iter().map(|class| class.word()).collect();
        assert_eq!(words.len(), Class::ALL.len());
        for class in Class::ALL {
            assert_eq!(class.word().parse::<Class>().expect("its word"), class);
            assert_eq!(class.to_string(), class.word().replace('_', " "));
            assert_ne!(class.act(), "");
        }
        let refused = "admin_grants".parse::<Class>().expect_err("no class");
        assert_eq!(refused.written, "admin_grants");
        assert_eq!(
            refused.to_string(),
            "\"admin_grants\" is no class of the velocity brake"
        );
    }

    #[test]
    fn a_single_act_never_brakes_and_the_hour_holds_no_more_than_the_day() {
        for class in Class::ALL {
            let [actor, project] = Scope::ALL.map(|scope| class.default_limit(scope));
            assert!(actor.hour >= 2, "{class}: a single act never brakes");
            assert!(actor.hour <= actor.day, "{class}");
            // The project's limit is set above one actor's.
            assert!(
                project.hour > actor.hour && project.day > actor.day,
                "{class}"
            );
        }
    }

    #[test]
    fn the_defaults_are_the_owner_s_absolute_numbers() {
        // About a hundred a day where persons and devices come and go.
        for class in [
            Class::DeviceAdmissions,
            Class::DeviceLocks,
            Class::IdentityChanges,
        ] {
            assert_eq!(class.default_limit(Scope::Actor).day, 100, "{class}");
        }
        // Very few for what takes away the way back: the fewest of all.
        let reductions = Class::BackupReductions.default_limit(Scope::Actor);
        assert_eq!((reductions.hour, reductions.day), (2, 3));
        assert!(Class::ALL.iter().all(|class| {
            let limit = class.default_limit(Scope::Actor);
            limit.hour >= reductions.hour && limit.day >= reductions.day
        }));
        // Administrators added: a class of low limits, the actor's and the
        // project's.
        let grants = Class::AdministratorGrants;
        assert_eq!(
            Scope::ALL.map(|scope| {
                let limit = grants.default_limit(scope);
                (limit.hour, limit.day)
            }),
            [(3, 5), (6, 10)]
        );
        assert_eq!(Class::Publications.default_limit(Scope::Actor).day, 20);
        assert_eq!(Class::SecretReads.default_limit(Scope::Actor).day, 200);
        assert_eq!(Class::Deletions.default_limit(Scope::Project).hour, 20);
        assert_eq!(Class::ShellAccess.default_limit(Scope::Actor).day, 50);
    }

    #[test]
    fn only_the_classes_a_built_executor_counts_are_enforced() {
        let enforced: Vec<Class> = Class::ALL
            .into_iter()
            .filter(|class| class.is_enforced())
            .collect();
        assert_eq!(
            enforced,
            [
                Class::AdministratorGrants,
                Class::AdministratorRemovals,
                Class::Publications,
                // An entry that keeps a workload's data taken out of the
                // version a machine runs (roadmap M5.87); a dataset a backup
                // hub removes waits for the hub.
                Class::Deletions,
                // A limit of the brake raised, on the machine; a warning
                // acknowledged waits for the Management Server.
                Class::Weakenings,
            ]
        );
        assert_eq!(
            Class::Deletions.counted_by(),
            [Executor::Machine, Executor::BackupHub].as_slice()
        );
        // Every executor counts some class, and only the machine is built.
        for executor in Executor::ALL {
            assert!(
                Class::ALL
                    .iter()
                    .any(|class| class.counted_by().contains(&executor)),
                "{executor}"
            );
            assert_eq!(executor.is_built(), executor == Executor::Machine);
            assert_ne!(executor.to_string(), "");
        }
        assert_eq!(
            Class::Containment.counted_by(),
            [Executor::Containment].as_slice()
        );
        assert_eq!(
            Class::IdentityChanges.counted_by(),
            [Executor::Identity].as_slice()
        );
        assert_eq!(
            Class::BackupReductions.counted_by(),
            [Executor::BackupHub].as_slice()
        );
        assert_eq!(
            Class::SecretReads.counted_by(),
            [Executor::ManagementServer].as_slice()
        );
        assert_eq!(
            Class::DeviceLocks.counted_by(),
            [Executor::CertificateAuthority].as_slice()
        );
    }
}
