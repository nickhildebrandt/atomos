// SPDX-License-Identifier: Apache-2.0

//! What a member of a router pair tells its partner of itself, and the
//! interval it tells it every (decision 0151).
//!
//! A life sign is RFC 9568's advertisement with what a pair has no use for
//! taken out: no virtual router's id or addresses -- every group of a
//! member moves together, and both members are configured with the same
//! groups --, no checksum and no time to live, as it travels only through
//! the members' own tunnels. What remains is what the state machine of
//! section 6.4 decides by: whether the sender holds the addresses, its
//! priority, and the interval it sends at. Both members tell their
//! standing every interval, the backup as well, so that each hears the
//! other alive both ways (the study vrrpauth, section 4).
//!
//! The bytes a life sign travels in, its freshness and its authentication
//! are not this crate's: the tunnels' heartbeat reads them, and hands the
//! router a [`LifeSign`] only once it is authenticated and fresh
//! (roadmap M21.11, the block `pairlifesigns`).

use std::fmt;
use std::time::Duration;

/// The time between a member's life signs, in centiseconds: 1 to 4095,
/// the range of RFC 9568's `Max Adver Int` (section 5.2.7), whose timers
/// the router keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Interval(u16);

impl Interval {
    /// A second: the protocol's default (RFC 9568, section 6.1).
    pub const SECOND: Self = Self(100);

    /// The longest, 40.95 seconds.
    pub const LONGEST: Self = Self(0x0fff);

    /// `centiseconds`, where it is 1 to [`Interval::LONGEST`]'s.
    #[must_use]
    pub fn new(centiseconds: u16) -> Option<Self> {
        (1..=Self::LONGEST.0)
            .contains(&centiseconds)
            .then_some(Self(centiseconds))
    }

    /// The interval in centiseconds.
    #[must_use]
    pub fn centiseconds(self) -> u16 {
        self.0
    }

    /// The interval as a duration.
    #[must_use]
    pub fn duration(self) -> Duration {
        Duration::from_millis(u64::from(self.0) * 10)
    }
}

impl fmt::Display for Interval {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{:02} s", self.0 / 100, self.0 % 100)
    }
}

/// A priority a member says: 1 to 254 (RFC 9568, section 5.2.4). The
/// RFC's nought is a leaving, said as [`Standing::Leaving`], and its 255
/// belongs to the owner of the addresses, which a pair has none of: no
/// standing says either.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Priority(u8);

impl Priority {
    /// What a member says while it cannot serve what it would hold: the
    /// lowest a priority is (decision 0151).
    pub const INELIGIBLE: Self = Self(1);

    /// `value`, where it is 1 to 254.
    #[must_use]
    pub const fn new(value: u8) -> Option<Self> {
        if value >= Self::INELIGIBLE.0 && value < u8::MAX {
            Some(Self(value))
        } else {
            None
        }
    }

    /// The priority as its number.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

impl fmt::Display for Priority {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// What a member says of itself: RFC 9568's state and priority, in one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Standing {
    /// It waits, and holds none of the pair's addresses: its own priority,
    /// or [`Priority::INELIGIBLE`].
    Backup(Priority),
    /// It holds the pair's addresses: its own priority, or
    /// [`Priority::INELIGIBLE`].
    Active(Priority),
    /// It held the addresses and stops: RFC 9568's priority of nought.
    Leaving,
}

/// A life sign of the partner's, as the tunnels' heartbeat hands it on:
/// authenticated and fresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LifeSign {
    /// What the partner says of itself.
    pub standing: Standing,
    /// The interval the partner says one every.
    pub interval: Interval,
}
