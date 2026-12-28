// SPDX-License-Identifier: Apache-2.0

//! Who sees what on the status socket (decision 0302, as decision 0136's
//! table does it for the Network Manager): a table compiled in, looked up
//! by the uid the kernel says the peer had when it connected
//! (`SO_PEERCRED`, through `atomos-peer`, decision 0216), never by what a
//! caller says or by its process -- a process's number is reused.
//!
//! - **The socket** is mode 0666: every account of the machine connects,
//!   so that a person's `atomos status`, Settings' About and the session's
//!   notices read it without being given anything (roadmap M17.40).
//! - **Root** sees every value, and alone has the checks made now:
//!   `run0 atomos status --check`.
//! - **Anyone else** sees every verdict, and the values of its tier
//!   ([`Tier::Anyone`]); asking for a check now, it is answered with the
//!   last evaluation, so that no person's call makes root's work run.
//!
//! There is no third row (Q-392): a desktop account is never a project's
//! administrator, who reads a machine as root, at it or through its
//! attested report.

use atomos_status::Tier;

/// What a caller may do on the socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    /// The tier of the values it is told.
    pub tier: Tier,
    /// Whether its call of `Check` has the checks made now.
    pub checks: bool,
}

/// What anyone may do: read its tier's view, and be answered a check with
/// the last evaluation.
pub const ANYONE: Grant = Grant {
    tier: Tier::Anyone,
    checks: false,
};

/// What root may do: read every value, and have the checks made now.
pub const ROOT: Grant = Grant {
    tier: Tier::Root,
    checks: true,
};

/// What the caller whose uid the kernel names `uid` may do.
#[must_use]
pub fn of(uid: u32) -> Grant {
    match uid {
        0 => ROOT,
        _ => ANYONE,
    }
}

#[cfg(test)]
mod tests {
    use atomos_status::Tier;

    use super::{ANYONE, Grant, ROOT, of};

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-STATUS-17. Technique: property over every uid but
        /// root's. Oracle: specification -- two tiers (Q-392).
        #[test]
        fn every_account_but_root_reads_the_tier_of_anyone(uid in 1_u32..) {
            proptest::prop_assert_eq!(of(uid), ANYONE);
        }
    }

    /// Verifies: REQ-STATUS-17. Technique: partition. Oracle: specification.
    #[test]
    fn root_alone_reads_every_value_and_has_the_checks_made() {
        assert_eq!(of(0), ROOT);
        assert_eq!(
            ROOT,
            Grant {
                tier: Tier::Root,
                checks: true
            }
        );
        assert_eq!(
            ANYONE,
            Grant {
                tier: Tier::Anyone,
                checks: false
            }
        );
    }
}
