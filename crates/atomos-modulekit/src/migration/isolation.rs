// SPDX-License-Identifier: Apache-2.0

//! How a unit leaves service for a migration and comes back, for each role
//! it holds (atomos-migrations §2.6, "What isolated means precisely").
//!
//! No request arriving is necessary for a unit to be isolated, but not
//! sufficient: a drained node still holds leases, replication roles and
//! jobs. So a unit is isolated when, for each role it holds, that role's
//! isolation has completed and been verified, and it counts again only once
//! its rejoin is verified too. The module that owns a role declares this
//! row of it as data ([`Isolation`]); the executor admits the unit, runs
//! the isolation and checks both (M16.7), and the isolations themselves
//! are roadmap M16.9's.
//!
//! The rows §2.6 names, as the modules that hold the roles will declare
//! them:
//!
//! | Role | Isolate | Verified by | Rejoin |
//! | --- | --- | --- | --- |
//! | Kubernetes node | [`Isolate::Drain`] | no evictable pod left | `Ready`, its claims hold |
//! | CloudNativePG primary | [`Isolate::CnpgSwitchover`] | the replica promoted | streams with no lag |
//! | S3 storage server | [`Isolate::S3Drain`] | no write in flight | its inventory reconciled |
//! | etcd member | [`Isolate::EtcdLeadershipTransfer`] | another member leads | healthy, caught up |
//! | Lease holder | [`Isolate::LeaseRelease`] | another holder | -- |
//! | VRRP router | [`Isolate::VrrpDemote`] | its partner is master | -- |
//! | VM-set instance | [`Isolate::Replace`] | the replacement ready | -- |
//! | VM with a zvol | [`Isolate::Move`] | it runs on the target | -- |

use std::panic::Location;

use crate::migration::declaration::Check;
use crate::migration::names::Name;

/// What takes a unit out of a role's service: one of the isolations atomos
/// implements and tests once (M16.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Isolate {
    /// The node cordoned and drained through the Eviction API, its
    /// disruption budgets honoured and its daemon pods kept.
    Drain,
    /// The `CloudNativePG` primary handed to the replica with no lag, the
    /// node's pooler holding queries across it.
    CnpgSwitchover,
    /// No new placement on the storage server, and its writes in flight
    /// finished; reads go to the other copies.
    S3Drain,
    /// The etcd leadership moved to another member, where the unit leads.
    EtcdLeadershipTransfer,
    /// A Kubernetes Lease released through the service's own election.
    LeaseRelease,
    /// The router's VRRP priority lowered, so that its partner takes over.
    VrrpDemote,
    /// The instance replaced elsewhere, never migrated with a disk.
    Replace,
    /// The VM stopped, its zvol's last increment sent, and the VM started on
    /// the target, where it stays.
    Move,
}

impl Isolate {
    /// The word a declaration's canonical form writes.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Drain => "drain",
            Self::CnpgSwitchover => "cnpg.switchover",
            Self::S3Drain => "s3.drain",
            Self::EtcdLeadershipTransfer => "etcd.leadership_transfer",
            Self::LeaseRelease => "lease.release",
            Self::VrrpDemote => "vrrp.demote",
            Self::Replace => "replace",
            Self::Move => "move",
        }
    }
}

/// One role's isolation, as the module that owns the role declares it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Isolation {
    /// The role a unit holds, unique across every module.
    role: Name,
    /// What takes the unit out of the role's service.
    isolate: Isolate,
    /// What shows the isolation completed.
    verified: Check,
    /// What shows the unit may count in the role again; none where it
    /// does not come back -- replaced, or moved for good.
    rejoin: Option<Check>,
    /// Where the module declared it.
    at: &'static Location<'static>,
}

impl Isolation {
    /// The role `role`, isolated by `isolate` as `verified` shows, and
    /// counted again once `rejoin` holds, declared at the caller's line.
    #[must_use]
    #[track_caller]
    pub fn new(role: Name, isolate: Isolate, verified: Check, rejoin: Option<Check>) -> Self {
        Self {
            role,
            isolate,
            verified,
            rejoin,
            at: Location::caller(),
        }
    }

    /// The role.
    #[must_use]
    pub fn role(&self) -> Name {
        self.role
    }

    /// What takes the unit out of the role's service.
    #[must_use]
    pub fn isolate(&self) -> Isolate {
        self.isolate
    }

    /// What shows the isolation completed.
    #[must_use]
    pub fn verified(&self) -> Check {
        self.verified
    }

    /// What shows the unit may count in the role again, where it comes
    /// back.
    #[must_use]
    pub fn rejoin(&self) -> Option<Check> {
        self.rejoin
    }

    /// The line it was declared at.
    #[must_use]
    pub fn at(&self) -> &'static Location<'static> {
        self.at
    }
}

#[cfg(test)]
mod tests {
    use super::{Isolate, Isolation};
    use crate::migration::declaration::Check;
    use crate::migration::names::Name;

    /// Verifies: REQ-MIGRATIONS-19. Technique: partition. Oracle: specification.
    #[test]
    fn a_role_keeps_its_isolation_verification_rejoin_and_line() {
        // Partition: a role that rejoins, and one that does not; oracle:
        // section 2.6's table.
        let primary = Isolation::new(
            Name::new("cnpg-primary"),
            Isolate::CnpgSwitchover,
            Check::Claim(Name::new("replica-promoted")),
            Some(Check::Invariant(Name::new("streams-with-no-lag"))),
        );
        let line = line!() - 6;
        assert_eq!(primary.role(), Name::new("cnpg-primary"));
        assert_eq!(primary.isolate(), Isolate::CnpgSwitchover);
        assert_eq!(
            primary.verified(),
            Check::Claim(Name::new("replica-promoted"))
        );
        assert_eq!(
            primary.rejoin(),
            Some(Check::Invariant(Name::new("streams-with-no-lag")))
        );
        assert_eq!((primary.at().file(), primary.at().line()), (file!(), line));
        let replaced = Isolation::new(
            Name::new("vm-set-instance"),
            Isolate::Replace,
            Check::Claim(Name::new("replacement-ready")),
            None,
        );
        assert_eq!(replaced.rejoin(), None);
    }

    /// Verifies: REQ-MIGRATIONS-19. Technique: exhaustive. Oracle: specification.
    #[test]
    fn every_isolation_is_written_with_its_word() {
        // Oracle: the isolations of section 2.6 and roadmap M16.9, each
        // variant once.
        let words = [
            Isolate::Drain,
            Isolate::CnpgSwitchover,
            Isolate::S3Drain,
            Isolate::EtcdLeadershipTransfer,
            Isolate::LeaseRelease,
            Isolate::VrrpDemote,
            Isolate::Replace,
            Isolate::Move,
        ]
        .map(Isolate::word);
        assert_eq!(
            words,
            [
                "drain",
                "cnpg.switchover",
                "s3.drain",
                "etcd.leadership_transfer",
                "lease.release",
                "vrrp.demote",
                "replace",
                "move",
            ]
        );
    }
}
