// SPDX-License-Identifier: MIT OR Apache-2.0

//! Whose account is a person's, by its user id, as the two published rules
//! atomos meets count one, each written once (§5d rule 28): the reader of
//! the databases applies neither, and each caller says at its call which
//! one its place asks.
//!
//! - [`Rule::Debian`] -- `UID_MIN` 1000 to `UID_MAX` 59999, as Debian's
//!   `/etc/login.defs` sets them: the ids `adduser` and `useradd` give a
//!   person's account.
//! - [`Rule::Systemd`] -- 1000 to 60513, as systemd counts a person's
//!   account (decision 0122): the regular users, then the 60001 to 60513
//!   `systemd-homed` gives the homes it manages.
//!
//! By neither is `nobody` (65534) a person, nor systemd's users of the
//! moment (61184 to 65519).

/// A published rule of whose account is a person's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Rule {
    /// Debian's `UID_MIN` to `UID_MAX`.
    Debian,
    /// systemd's regular and `systemd-homed` users.
    Systemd,
}

impl Rule {
    /// The first id the rule counts a person's: `UID_MIN` for both.
    #[must_use]
    pub const fn first(self) -> u32 {
        match self {
            Self::Debian | Self::Systemd => 1000,
        }
    }

    /// The last id the rule counts a person's.
    #[must_use]
    pub const fn last(self) -> u32 {
        match self {
            Self::Debian => 59_999,
            Self::Systemd => 60_513,
        }
    }

    /// Whether the rule counts the account of `id` a person's.
    #[must_use]
    pub const fn counts(self, id: u32) -> bool {
        self.first() <= id && id <= self.last()
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::Rule;

    // Technique: boundary values of both ranges, and the ids named in the
    // rules' texts; oracle: login.defs(5)'s defaults on Debian and
    // systemd's UIDS-GIDS.md.

    #[test]
    fn each_rule_counts_its_range_and_neither_counts_nobody() {
        for (id, debian, systemd) in [
            (0, false, false),
            (999, false, false),
            (1000, true, true),
            (59_999, true, true),
            (60_000, false, true),
            (60_001, false, true),
            (60_513, false, true),
            (60_514, false, false),
            (61_184, false, false),
            (65_534, false, false),
            (u32::MAX, false, false),
        ] {
            assert_eq!(Rule::Debian.counts(id), debian, "{id}");
            assert_eq!(Rule::Systemd.counts(id), systemd, "{id}");
        }
        assert_eq!((Rule::Debian.first(), Rule::Debian.last()), (1000, 59_999));
        assert_eq!(
            (Rule::Systemd.first(), Rule::Systemd.last()),
            (1000, 60_513)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Whatever the id, a rule counts it a person's where its range
        /// holds it, and Debian's persons are systemd's too.
        #[test]
        fn a_rule_counts_what_its_range_holds(id in any::<u32>()) {
            // Oracle: Debian's adduser.conf (FIRST_UID 1000, LAST_UID
            // 59999) and systemd's UIDS-GIDS.md as decision 0122 counts a
            // person (1000 to 60513).
            for (rule, range) in [(Rule::Debian, 1000..=59_999), (Rule::Systemd, 1000..=60_513)] {
                prop_assert_eq!(rule.counts(id), range.contains(&id));
            }
            if Rule::Debian.counts(id) {
                prop_assert!(Rule::Systemd.counts(id));
            }
        }
    }
}
