// SPDX-License-Identifier: Apache-2.0

//! The budgets the ingress program holds frames to: for each [`Class`] of
//! frame, a [`Rate`] per source, per port and in total, and one for the
//! records of new sources made per port ([`Scope`]).
//!
//! Each is tuning, atomos's own value and no field (`docs/schema/rules.md`,
//! the kinds table): high enough that nothing in ordinary use meets it, and
//! a ceiling all the same (§12). Why each is what it is is said beside it;
//! the router's hardware measures them in stage 3 (roadmap M5.49).
//!
//! The program counts a budget by the generic cell rate algorithm (ITU-T
//! I.371): a frame advances the budget's theoretical arrival time by the
//! emission interval -- a second over the rate -- and is refused once that
//! time runs ahead of now by more than the burst tolerance, the interval
//! times one less than the burst. [`Rate::limit`] is that pair, as the
//! program reads it.

use std::fmt;

/// A class of frame the program counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// A DHCP message from a client that holds a lease on its port, as
    /// Kea's lease file says.
    Dhcp,
    /// A DHCP message from any other hardware address: a new client, or
    /// one of a flood of made-up addresses. It stays a newcomer however
    /// often it is seen, until it holds a lease.
    Newcomer,
    /// A frame to the broadcast address.
    Broadcast,
    /// A frame to a multicast address.
    Multicast,
}

impl Class {
    /// Every class, in the program's order.
    pub const ALL: [Self; 4] = [Self::Dhcp, Self::Newcomer, Self::Broadcast, Self::Multicast];

    /// How many there are, as the program counts them.
    pub const COUNT: u32 = 4;

    /// The word the documentation and the journal write it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Dhcp => "dhcp",
            Self::Newcomer => "dhcp-newcomer",
            Self::Broadcast => "broadcast",
            Self::Multicast => "multicast",
        }
    }

    /// Its number in the program (`CLASS_*` in `ingress.c`).
    #[must_use]
    pub const fn number(self) -> u32 {
        match self {
            Self::Dhcp => 0,
            Self::Newcomer => 1,
            Self::Broadcast => 2,
            Self::Multicast => 3,
        }
    }
}

/// Where a budget is counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scope {
    /// Per hardware address, on the port it came in by.
    Source,
    /// Per port: the interface the program is attached to.
    Port,
    /// Over every port of the machine.
    Total,
    /// The records of new sources made per port: how fast a flood of
    /// made-up addresses may fill a table.
    Record,
}

impl Scope {
    /// Every scope, in the program's order.
    pub const ALL: [Self; 4] = [Self::Source, Self::Port, Self::Total, Self::Record];

    /// How many there are, as the program counts them.
    pub const COUNT: u32 = 4;

    /// The word the documentation and the journal write it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Port => "port",
            Self::Total => "total",
            Self::Record => "new record",
        }
    }

    /// Its number in the program (`SCOPE_*` in `ingress.c`).
    #[must_use]
    pub const fn number(self) -> u32 {
        match self {
            Self::Source => 0,
            Self::Port => 1,
            Self::Total => 2,
            Self::Record => 3,
        }
    }
}

/// A budget: a class, counted in a scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Budget {
    /// What it counts.
    pub class: Class,
    /// Where.
    pub scope: Scope,
}

impl Budget {
    /// Its index in the program's `limits`, `totals` and reasons:
    /// `BUDGET(class, scope)` in `ingress.c`.
    #[must_use]
    pub const fn index(self) -> u32 {
        self.class.number() * Scope::COUNT + self.scope.number()
    }
}

impl fmt::Display for Budget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} per {}", self.class.word(), self.scope.word())
    }
}

/// How many budgets the program has: one for each class in each scope.
pub const BUDGETS: u32 = Class::COUNT * Scope::COUNT;

/// A rate: so many frames in so many seconds, and how many may come at
/// once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Rate {
    /// Frames let through over [`Rate::seconds`], once the burst is spent.
    pub frames: u64,
    /// The seconds they are counted over.
    pub seconds: u64,
    /// How many may come at once.
    pub burst: u64,
}

/// A nanosecond's share of a second.
const NANOSECONDS: u64 = 1_000_000_000;

impl Rate {
    /// So many a second, and so many at once.
    #[must_use]
    pub const fn per_second(frames: u64, burst: u64) -> Self {
        Self {
            frames,
            seconds: 1,
            burst,
        }
    }

    /// The program's parameters for it, in nanoseconds: the emission
    /// interval and the burst tolerance.
    #[must_use]
    pub const fn limit(self) -> [u64; 2] {
        let interval = self.seconds * NANOSECONDS / self.frames;
        [interval, interval * self.burst.saturating_sub(1)]
    }
}

impl fmt::Display for Rate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.seconds {
            1 => write!(formatter, "{}/second", self.frames)?,
            60 => write!(formatter, "{}/minute", self.frames)?,
            seconds => write!(formatter, "{}/{seconds} seconds", self.frames)?,
        }
        write!(formatter, ", {} at once", self.burst)
    }
}

/// The rate of `budget`, or none where it counts nothing.
///
/// - **DHCP from a client that holds a lease, per source**: the ruleset's
///   own limit on a client, 60 a minute and nftables' burst of five
///   (`atomos_config::openings::DHCP`, which atomos-modules' firewall test
///   holds to this), so that the program gives Kea the limit the ruleset
///   meant to: a client asks four times in a whole exchange, and RFC 2131
///   has it retransmit no sooner than after four seconds.
/// - **DHCP from clients that hold a lease, per port and in total**: 64 and
///   256 a second, 256 and 1,024 at once -- every client of a full /24
///   coming back at once after an outage, through one port, within a few
///   seconds.
/// - **Newcomers**: 30 a minute per source, four at once -- a whole
///   exchange and a retransmission; four a second per port, sixteen at
///   once, and sixteen a second in total, 64 at once. A client takes a
///   lease with two messages (RFC 2131, 3.1: a discovery and a request), so
///   a port lets newcomers take at most eight leases at once and two a
///   second after: a flood of made-up addresses empties no pool faster
///   than that, whatever it sends, and spends nothing a client with a
///   lease needs. A real new client meanwhile competes with the flood for
///   the newcomers' share. Their records need no budget of their own: one
///   is made only for a message let through.
/// - **Broadcast**: 100 a second per source, 200 at once -- an ARP sweep of
///   a /24 passes -- 1,000 per port and 4,000 in total, twice that at once;
///   256 new sources a second per port, 1,024 at once, so that a flood of
///   made-up sources turns a table of 65,536 over in no less than four
///   minutes.
/// - **Multicast**: twice broadcast's: discovery protocols (mDNS, SSDP,
///   IGMP's reports) speak in bursts.
#[must_use]
#[expect(
    clippy::match_same_arms,
    reason = "each budget is decided on its own; two that agree today are two decisions"
)]
pub const fn rate(budget: Budget) -> Option<Rate> {
    match (budget.class, budget.scope) {
        (Class::Dhcp, Scope::Source) => Some(Rate {
            frames: 60,
            seconds: 60,
            burst: 5,
        }),
        (Class::Dhcp, Scope::Port) => Some(Rate::per_second(64, 256)),
        (Class::Dhcp, Scope::Total) => Some(Rate::per_second(256, 1_024)),
        (Class::Dhcp | Class::Newcomer, Scope::Record) => None,
        (Class::Newcomer, Scope::Source) => Some(Rate {
            frames: 30,
            seconds: 60,
            burst: 4,
        }),
        (Class::Newcomer, Scope::Port) => Some(Rate::per_second(4, 16)),
        (Class::Newcomer, Scope::Total) => Some(Rate::per_second(16, 64)),
        (Class::Broadcast, Scope::Source) => Some(Rate::per_second(100, 200)),
        (Class::Broadcast, Scope::Port) => Some(Rate::per_second(1_000, 2_000)),
        (Class::Broadcast, Scope::Total) => Some(Rate::per_second(4_000, 8_000)),
        (Class::Broadcast, Scope::Record) => Some(Rate::per_second(256, 1_024)),
        (Class::Multicast, Scope::Source) => Some(Rate::per_second(200, 400)),
        (Class::Multicast, Scope::Port) => Some(Rate::per_second(2_000, 4_000)),
        (Class::Multicast, Scope::Total) => Some(Rate::per_second(8_000, 16_000)),
        (Class::Multicast, Scope::Record) => Some(Rate::per_second(512, 2_048)),
    }
}

/// Every budget, in the program's order.
#[must_use]
pub fn all() -> Vec<Budget> {
    Class::ALL
        .into_iter()
        .flat_map(|class| {
            Scope::ALL
                .into_iter()
                .map(move |scope| Budget { class, scope })
        })
        .collect()
}

/// What the loader writes into the program's `limits`: each budget's
/// parameters at its index, `[0, 0]` for one that counts nothing.
#[must_use]
pub fn limits() -> Vec<[u64; 2]> {
    all()
        .into_iter()
        .map(|budget| rate(budget).map_or([0, 0], Rate::limit))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{BUDGETS, Budget, Class, Rate, Scope, all, limits, rate};

    #[test]
    fn each_budget_has_the_index_the_program_counts_it_at() {
        assert_eq!(usize::try_from(Class::COUNT).ok(), Some(Class::ALL.len()));
        assert_eq!(usize::try_from(Scope::COUNT).ok(), Some(Scope::ALL.len()));
        let indices: Vec<u32> = all().into_iter().map(Budget::index).collect();
        assert_eq!(indices, (0..BUDGETS).collect::<Vec<_>>());
        assert_eq!(
            Budget {
                class: Class::Multicast,
                scope: Scope::Total
            }
            .index(),
            14
        );
        assert_eq!(BUDGETS, 16);
    }

    #[test]
    fn a_rate_is_the_interval_and_tolerance_the_program_reads() {
        assert_eq!(
            Rate::per_second(64, 256).limit(),
            [15_625_000, 3_984_375_000]
        );
        let per_minute = Rate {
            frames: 60,
            seconds: 60,
            burst: 5,
        };
        assert_eq!(per_minute.limit(), [1_000_000_000, 4_000_000_000]);
        assert_eq!(Rate::per_second(4, 0).limit(), [250_000_000, 0]);
    }

    #[test]
    fn a_rate_is_said_per_second_or_minute() {
        assert_eq!(
            Rate::per_second(16, 64).to_string(),
            "16/second, 64 at once"
        );
        let per_minute = Rate {
            frames: 60,
            seconds: 60,
            burst: 5,
        };
        assert_eq!(per_minute.to_string(), "60/minute, 5 at once");
        let per_ten = Rate {
            frames: 3,
            seconds: 10,
            burst: 1,
        };
        assert_eq!(per_ten.to_string(), "3/10 seconds, 1 at once");
    }

    #[test]
    fn a_budget_is_said_by_its_class_and_scope() {
        let said: Vec<String> = all().into_iter().map(|budget| budget.to_string()).collect();
        assert_eq!(said[0], "dhcp per source");
        assert_eq!(said[5], "dhcp-newcomer per port");
        assert_eq!(said[10], "broadcast per total");
        assert_eq!(said[11], "broadcast per new record");
        assert_eq!(said[12], "multicast per source");
    }

    #[test]
    fn only_dhcp_s_records_have_no_budget_of_their_own() {
        let unbounded: Vec<Budget> = all()
            .into_iter()
            .filter(|budget| rate(*budget).is_none())
            .collect();
        assert_eq!(
            unbounded,
            [
                Budget {
                    class: Class::Dhcp,
                    scope: Scope::Record
                },
                Budget {
                    class: Class::Newcomer,
                    scope: Scope::Record
                }
            ]
        );
        let written = limits();
        assert_eq!(written.len(), 16);
        assert_eq!(written[3], [0, 0]);
        assert_eq!(written[7], [0, 0]);
        assert_eq!(written[0], [1_000_000_000, 4_000_000_000]);
        assert_eq!(written[4], [2_000_000_000, 6_000_000_000]);
    }

    #[test]
    fn a_wider_scope_never_lets_through_less_than_a_narrower_one() {
        for class in Class::ALL {
            let each: Vec<u64> = [Scope::Source, Scope::Port, Scope::Total]
                .into_iter()
                .filter_map(|scope| rate(Budget { class, scope }))
                .map(|rate| rate.frames * 60 / rate.seconds)
                .collect();
            assert!(
                each.windows(2).all(|pair| pair[0] <= pair[1]),
                "{class:?}: {each:?}"
            );
        }
        for scope in [Scope::Port, Scope::Total] {
            let newcomer = rate(Budget {
                class: Class::Newcomer,
                scope,
            });
            let known = rate(Budget {
                class: Class::Dhcp,
                scope,
            });
            assert!(newcomer < known, "newcomers share less than known clients");
        }
        assert_eq!(Class::Newcomer.word(), "dhcp-newcomer");
        // A new record per port never comes faster than its port lets the
        // class through.
        for class in [Class::Broadcast, Class::Multicast] {
            let record = rate(Budget {
                class,
                scope: Scope::Record,
            });
            let port = rate(Budget {
                class,
                scope: Scope::Port,
            });
            assert!(record < port, "{class:?}");
        }
    }
}
