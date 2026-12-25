// SPDX-License-Identifier: Apache-2.0

//! What names the units, groups, leases and writes of a rollout.

use std::fmt;

/// A unit of the plan -- a machine, a pod, a VM instance -- by the number
/// the plan gives it (atomos-migrations §2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Unit(pub u32);

impl fmt::Display for Unit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "u{}", self.0)
    }
}

/// A consistency group of the plan -- a `CloudNativePG` cluster, an etcd
/// membership, an S3 store, a VRRP pair, a service's replicas -- by the
/// number the plan gives it (§2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Group(pub u32);

impl fmt::Display for Group {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "g{}", self.0)
    }
}

/// One life of a reconciler: a reconciler started again is another
/// incarnation, and holds the rollout's lease only once it has taken it
/// again (§2.7, fenced effects).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Incarnation(pub u64);

impl fmt::Display for Incarnation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "i{}", self.0)
    }
}

/// The generation of the rollout's lease: raised by the world each time
/// another incarnation takes it, so that a write fenced by an older one is
/// refused (§2.7; a fencing token).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LeaseGeneration(pub u64);

impl fmt::Display for LeaseGeneration {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "l{}", self.0)
    }
}

/// The version of an object of the world as it was observed -- a unit, a
/// group, the table of admissions -- raised by the world with every change
/// of it: what an optimistic write names (Kubernetes' `resourceVersion`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version(pub u64);

impl fmt::Display for Version {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "v{}", self.0)
    }
}

/// The digest of the signed plan (roadmap M9.16 takes it), which fences
/// every effect: a write made for another plan is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlanDigest(pub [u8; 32]);

#[cfg(test)]
mod tests {
    use super::{Group, Incarnation, LeaseGeneration, Unit, Version};

    /// Verifies: REQ-MIGRATIONS-33. Technique: partition. Oracle: specification.
    #[test]
    fn each_name_of_a_rollout_is_written_with_its_own_letter() {
        assert_eq!(Unit(3).to_string(), "u3");
        assert_eq!(Group(4).to_string(), "g4");
        assert_eq!(Incarnation(5).to_string(), "i5");
        assert_eq!(LeaseGeneration(6).to_string(), "l6");
        assert_eq!(Version(7).to_string(), "v7");
    }
}
