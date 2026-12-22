// SPDX-License-Identifier: Apache-2.0

//! Which source a position comes from, for what an application was granted
//! and asked: one pure function of what the service knows at a moment
//! ([`next`]), which says either the position to give, the lookup to make
//! first, or that there is none.
//!
//! **Positioning alone.** A position given an application is measured where
//! the machine is now, never written down beforehand: the access points
//! around, looked up, and the public address, looked up, as the last resort
//! (the owner, 2026-12-22, decision 0201's amendment). The project's site,
//! its rooms and the site's timezone are the project's own data, for
//! managing its machines -- the fleet, the risk analysis, physical security
//! -- and say where a machine was meant to stand, not where it is: a
//! portable machine that left its site would be placed there, and an
//! application would be told a place the machine is not. None of them
//! reaches the service.
//!
//! The ranking is asked only where the project chose a service to look
//! positions up with: where it chose none, nothing can ever measure where
//! the machine is, and the service refuses a session at once
//! ([`crate::service::Unwatched::NoSource`]).
//!
//! **A precise grant** (the application asked above a city):
//! 1. a fix from the access points around, looked up and still held
//!    ([`Looked::holds`]);
//! 2. else that lookup, where at least two access points may leave
//!    ([`crate::access_point::selected`]);
//! 3. else what an approximate grant gets, at its honest radius.
//!
//! **An approximate grant**, or a precise one that asked for no more than
//! a city -- coarsened afterwards by [`crate::coarsening`]: the public
//! address's position, looked up and still held, or that lookup -- no
//! access point ever leaves for it (P-2).
//!
//! An approximate grant never takes a fix of the access points, even one a
//! precise session caused: its position would change the moment another
//! application's lookup answered, and tell it when that was.
//!
//! **What is asked again, and when.** A lookup's answer holds for its own
//! time ([`Looked::hold`]) -- [`HELD`] for a position, or for none where
//! the service knows none; a failure's backs off from a minute
//! ([`crate::service`]) -- and no longer once the access points around have
//! moved ([`crate::access_point::apart`]), though never for less than
//! [`SOONEST`]: the same neighbourhood is not told again while it is the
//! same, nor more than once a minute while it moves. The service never
//! invents a position: where no lookup has found one yet, there is none,
//! and the session waits.

use std::fmt;
use std::time::Duration;

use crate::access_point::{self, AccessPoint};
use crate::accuracy::{Accuracy, Grant};
use crate::position::Position;

/// How long a lookup's answer holds while the access points around stay
/// the same: a machine that stands still is looked up once an hour at most.
pub const HELD: Duration = Duration::from_secs(3_600);

/// The least a lookup's answer holds, however far the access points around
/// moved: a machine on the move is looked up once a minute at most.
pub const SOONEST: Duration = Duration::from_secs(60);

/// Where a position came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Source {
    /// The access points around, looked up.
    Wireless,
    /// The public address, looked up.
    Address,
}

impl Source {
    /// The word it is written with on atomos's own interface.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Wireless => "wireless",
            Self::Address => "address",
        }
    }
}

impl fmt::Display for Source {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// The last lookup of one kind: what it found, how long ago, how long it
/// holds, and whether the access points around have moved since.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Looked {
    /// The position it found; none where the service knew none or failed.
    pub found: Option<Position>,
    /// How long ago it was made.
    pub age: Duration,
    /// How long it holds while the access points stay.
    pub hold: Duration,
    /// Whether the access points around now are apart from those around
    /// when it was made ([`crate::access_point::apart`]).
    pub apart: bool,
}

impl Looked {
    /// Whether it still holds: younger than its hold, and the access points
    /// the same -- or moved, but younger than [`SOONEST`].
    #[must_use]
    pub fn holds(&self) -> bool {
        self.age < self.hold && (!self.apart || self.age < SOONEST)
    }
}

/// What the service knows at a moment.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Known<'a> {
    /// The access points the last scan saw.
    pub seen: &'a [AccessPoint],
    /// The last lookup of the access points, if any.
    pub wireless: Option<Looked>,
    /// The last lookup of the public address, if any.
    pub address: Option<Looked>,
}

/// A lookup to make.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Ask {
    /// Of the access points [`crate::access_point::selected`] lets leave.
    Wireless,
    /// Of the public address alone.
    Address,
}

/// What to do next.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Step {
    /// Give this position, from this source, found this long ago --
    /// coarsened first where the level allowed is a city or a country.
    Give(Position, Source, Duration),
    /// Make this lookup, then decide again.
    Ask(Ask),
    /// There is no position.
    Nothing,
}

/// What a lookup known says: its position and age where it holds and
/// found one; that it must be made where it is missing or no longer holds;
/// that it was made and found none where it holds and is empty.
enum Lookup {
    Found(Position, Duration),
    Due,
    Empty,
}

/// What the last lookup `looked` says.
fn lookup(looked: Option<Looked>) -> Lookup {
    match looked {
        Some(looked) if looked.holds() => looked.found.map_or(Lookup::Empty, |position| {
            Lookup::Found(position, looked.age)
        }),
        _ => Lookup::Due,
    }
}

/// What to do next for an application granted `grant` that asked for
/// `asked`, knowing `known`.
#[must_use]
pub fn next(grant: Grant, asked: Accuracy, known: &Known<'_>) -> Step {
    let allowed = grant.allows(asked);
    if allowed == Accuracy::None {
        return Step::Nothing;
    }
    if allowed > Accuracy::City {
        match lookup(known.wireless) {
            Lookup::Found(position, age) => return Step::Give(position, Source::Wireless, age),
            Lookup::Due if !access_point::selected(known.seen).is_empty() => {
                return Step::Ask(Ask::Wireless);
            }
            Lookup::Due | Lookup::Empty => {}
        }
    }
    match lookup(known.address) {
        Lookup::Found(position, age) => Step::Give(position, Source::Address, age),
        Lookup::Due => Step::Ask(Ask::Address),
        Lookup::Empty => Step::Nothing,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Ask, HELD, Known, Looked, SOONEST, Source, Step, next};
    use crate::access_point::AccessPoint;
    use crate::accuracy::{Accuracy, Grant};
    use crate::position::Position;

    fn at(latitude: f64) -> Position {
        Position::new(latitude, 13.0, 100.0).expect("a position")
    }

    fn points() -> Vec<AccessPoint> {
        (1..=3)
            .map(|last| AccessPoint {
                bssid: [0x00, 0x1a, 0x2b, 0x3c, 0x4d, last],
                ssid: b"office".to_vec(),
                signal: -60,
                age: Duration::ZERO,
                hotspot: false,
            })
            .collect()
    }

    fn nothing() -> Known<'static> {
        Known {
            seen: &[],
            wireless: None,
            address: None,
        }
    }

    fn found(latitude: f64, age: Duration) -> Looked {
        Looked {
            found: Some(at(latitude)),
            age,
            hold: HELD,
            apart: false,
        }
    }

    fn empty() -> Looked {
        Looked {
            found: None,
            age: Duration::ZERO,
            hold: HELD,
            apart: false,
        }
    }

    #[test]
    fn nothing_is_given_where_nothing_is_allowed_or_found() {
        let seen = points();
        let everything = Known {
            seen: &seen,
            wireless: Some(found(5.0, Duration::ZERO)),
            address: Some(found(3.0, Duration::ZERO)),
        };
        let unfound = Known {
            wireless: Some(empty()),
            address: Some(empty()),
            ..nothing()
        };
        for grant in [Grant::Approximate, Grant::Precise] {
            assert_eq!(next(grant, Accuracy::None, &everything), Step::Nothing);
            for asked in Accuracy::ALL {
                assert_eq!(next(grant, asked, &unfound), Step::Nothing, "{asked:?}");
            }
        }
    }

    #[test]
    fn an_answer_holds_for_its_time_among_the_same_access_points() {
        let second = Duration::from_secs(1);
        assert!(found(1.0, HELD.saturating_sub(second)).holds());
        // Up to its end, and not at it.
        assert!(!found(1.0, HELD).holds());
        // Moved, it holds for a minute still, and not after.
        let moved = |age| Looked {
            apart: true,
            ..found(1.0, age)
        };
        assert!(moved(SOONEST.saturating_sub(second)).holds());
        assert!(!moved(SOONEST).holds());
        // A shorter hold, a failure's: over at its end.
        let failed = |age| Looked {
            hold: SOONEST,
            age,
            ..empty()
        };
        assert!(failed(SOONEST.saturating_sub(second)).holds());
        assert!(!failed(SOONEST).holds());
        assert_eq!(
            (HELD, SOONEST),
            (Duration::from_secs(3_600), Duration::from_secs(60))
        );
    }

    #[test]
    fn a_precise_grant_asks_the_access_points_first_and_then_the_address() {
        let seen = points();
        let known = Known {
            seen: &seen,
            ..nothing()
        };
        assert_eq!(
            next(Grant::Precise, Accuracy::Exact, &known),
            Step::Ask(Ask::Wireless)
        );
        let young = HELD.saturating_sub(Duration::from_secs(1));
        let fixed = Known {
            wireless: Some(found(5.0, young)),
            address: Some(found(3.0, Duration::ZERO)),
            ..known
        };
        assert_eq!(
            next(Grant::Precise, Accuracy::Exact, &fixed),
            Step::Give(at(5.0), Source::Wireless, young)
        );
        // A lookup that found nothing is not repeated while it holds: the
        // address is asked, and once held, given with its age.
        let unfound = Known {
            wireless: Some(empty()),
            ..known
        };
        assert_eq!(
            next(Grant::Precise, Accuracy::Exact, &unfound),
            Step::Ask(Ask::Address)
        );
        let age = Duration::from_secs(7);
        let addressed = Known {
            address: Some(found(3.0, age)),
            ..unfound
        };
        assert_eq!(
            next(Grant::Precise, Accuracy::Exact, &addressed),
            Step::Give(at(3.0), Source::Address, age)
        );
        // One at the hour's end is, and one among access points that
        // moved a minute ago.
        let stale = Known {
            wireless: Some(found(5.0, HELD)),
            ..known
        };
        assert_eq!(
            next(Grant::Precise, Accuracy::Exact, &stale),
            Step::Ask(Ask::Wireless)
        );
        let moved = Known {
            wireless: Some(Looked {
                apart: true,
                ..found(5.0, SOONEST)
            }),
            ..known
        };
        assert_eq!(
            next(Grant::Precise, Accuracy::Exact, &moved),
            Step::Ask(Ask::Wireless)
        );
        // With fewer than two access points that may leave, the address
        // alone is asked.
        let alone = Known {
            seen: &seen[..1],
            ..known
        };
        assert_eq!(
            next(Grant::Precise, Accuracy::Neighbourhood, &alone),
            Step::Ask(Ask::Address)
        );
    }

    #[test]
    fn a_precise_grant_without_access_points_takes_the_address() {
        assert_eq!(
            next(Grant::Precise, Accuracy::Exact, &nothing()),
            Step::Ask(Ask::Address)
        );
        let looked = Known {
            address: Some(found(3.0, Duration::ZERO)),
            ..nothing()
        };
        assert_eq!(
            next(Grant::Precise, Accuracy::Exact, &looked),
            Step::Give(at(3.0), Source::Address, Duration::ZERO)
        );
        // An address that found nothing is not asked again while it holds.
        let unfound = Known {
            address: Some(empty()),
            ..nothing()
        };
        assert_eq!(
            next(Grant::Precise, Accuracy::Exact, &unfound),
            Step::Nothing
        );
    }

    #[test]
    fn an_approximate_grant_never_causes_access_points_to_leave_nor_takes_their_fix() {
        let seen = points();
        let known = Known {
            seen: &seen,
            ..nothing()
        };
        for asked in [Accuracy::Exact, Accuracy::City, Accuracy::Country] {
            assert_eq!(
                next(Grant::Approximate, asked, &known),
                Step::Ask(Ask::Address)
            );
        }
        // A fix a precise session caused is not its: what it is given does
        // not change when another application's lookup answers.
        let fixed = Known {
            wireless: Some(found(5.0, Duration::ZERO)),
            address: Some(found(3.0, Duration::ZERO)),
            ..known
        };
        for (grant, asked) in [
            (Grant::Approximate, Accuracy::City),
            (Grant::Approximate, Accuracy::Country),
            (Grant::Precise, Accuracy::City),
        ] {
            assert_eq!(
                next(grant, asked, &fixed),
                Step::Give(at(3.0), Source::Address, Duration::ZERO)
            );
        }
    }

    #[test]
    fn each_source_is_its_word() {
        for (source, word) in [(Source::Wireless, "wireless"), (Source::Address, "address")] {
            assert_eq!(source.word(), word);
            assert_eq!(source.to_string(), word);
        }
    }
}
