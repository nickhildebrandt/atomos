// SPDX-License-Identifier: Apache-2.0

//! What RFC 5452 asks of the questions a resolver sends in the clear, so
//! that nobody off the path between it and the server it asks can forge an
//! answer: each question's ID drawn unpredictably from the whole of its
//! sixteen bits, and its source port from a range as large as possible and
//! practicable (section 9.2) -- judged by what the server the questions
//! were sent to saw of them.
//!
//! A forger who cannot see a question has to guess its ID and its port
//! together; a resolver that draws both well leaves it one chance in their
//! product (section 7). What a server saw of a sample of questions shows
//! how a resolver draws as far as a sample can: [`judged`] holds it to
//! bounds that a resolver drawing uniformly meets -- each missed with a
//! probability far below one in a billion at the sizes a claim asks, so
//! that a red is the resolver's and never the sample's -- and that each
//! way of drawing badly misses: a fixed value, a counter, a step that
//! repeats, a narrow range.
//!
//! - **Distinct** (section 9.2, "unpredictable"): at least
//!   [`DISTINCT_SHARE`] of the questions asked came with an ID of their own,
//!   and as many from a port of their own. Of 200 drawn uniformly from 2^16
//!   values, some pair shares one about one time in four (the birthday
//!   bound, 1 - e^(-200 * 199 / 2^17), 0.26); a resolver that reuses
//!   either fails.
//!   Counted against the questions asked, never against those seen: a
//!   question the resolver answered without asking anybody -- from its
//!   cache, or proven absent by a signed denial it holds (RFC 8198) -- is
//!   one the sample lacks, and a sample that lacks them judges nothing.
//! - **Spread** (section 9.2, "as large as possible"): the source ports
//!   reach over at least half of the range the resolver may use, from the
//!   least seen to the greatest. Two hundred uniform draws leave less than
//!   half uncovered only with a probability of about 2^-190.
//! - **No step** (section 9.2, "unpredictable"): no difference between
//!   consecutive IDs, or consecutive ports, repeats in more than one step
//!   in [`STEPS_PER_REPEAT`]. Between uniform draws every difference is
//!   uniform too, and among 199 of them none is expected even twice; a
//!   counter repeats its step every time, and one with jitter often.
//! - **Within the range** the resolver may use: a port outside it is one
//!   the resolver was never told it may use.

use std::ops::RangeInclusive;

/// One question as the server it was sent to saw it: the port it came
/// from and its ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    /// The source port.
    pub port: u16,
    /// The ID in its header.
    pub id: u16,
}

/// Which of a question's two unpredictable fields a bound is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// The ID in its header.
    Id,
    /// The source port.
    Port,
}

impl std::fmt::Display for Field {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Id => "IDs",
            Self::Port => "source ports",
        })
    }
}

/// The share of the questions asked that are each to have come with an ID
/// of their own, and from a port of their own: 95 in a hundred.
pub const DISTINCT_SHARE: (usize, usize) = (95, 100);

/// How many steps between consecutive values a difference may repeat in
/// at most one of: one in twenty.
pub const STEPS_PER_REPEAT: usize = 20;

/// How a sample of questions fell short of what RFC 5452 asks.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Shortfall {
    /// Fewer distinct values than [`DISTINCT_SHARE`] of the questions
    /// asked.
    #[error("{distinct} distinct {field} among the {asked} questions asked, fewer than {least}")]
    Repeated {
        /// The field.
        field: Field,
        /// How many distinct values were seen.
        distinct: usize,
        /// How many questions were asked.
        asked: usize,
        /// The fewest distinct values that hold.
        least: usize,
    },
    /// The source ports reach over less than half the range.
    #[error(
        "the source ports reach from {least} to {greatest}, over less than half of the {} to {} \
         the resolver may use",
        range.start(),
        range.end()
    )]
    Narrow {
        /// The least port seen.
        least: u16,
        /// The greatest.
        greatest: u16,
        /// The range the resolver may use.
        range: RangeInclusive<u16>,
    },
    /// A difference between consecutive values repeats in more steps than
    /// one in [`STEPS_PER_REPEAT`].
    #[error(
        "{repeats} of the {steps} steps between consecutive {field} are {step}, more than {most}"
    )]
    Stepped {
        /// The field.
        field: Field,
        /// The difference, modulo 2^16.
        step: u16,
        /// In how many steps it was the difference.
        repeats: usize,
        /// How many steps there were.
        steps: usize,
        /// The most it may be.
        most: usize,
    },
    /// A source port outside the range the resolver may use.
    #[error("a question came from port {port}, outside the {} to {} the resolver may use", range.start(), range.end())]
    Outside {
        /// The port.
        port: u16,
        /// The range the resolver may use.
        range: RangeInclusive<u16>,
    },
}

/// What falls short in `seen` -- the questions a server saw, in the order
/// it saw them, of the `asked` a client caused the resolver to send --
/// of what RFC 5452 asks of a resolver whose source ports are drawn from
/// `ports`: nothing where it holds.
#[must_use]
pub fn judged(seen: &[Seen], asked: usize, ports: &RangeInclusive<u16>) -> Vec<Shortfall> {
    let mut out = Vec::new();
    let least = asked
        .saturating_mul(DISTINCT_SHARE.0)
        .div_ceil(DISTINCT_SHARE.1);
    for field in [Field::Id, Field::Port] {
        let values: Vec<u16> = seen.iter().map(|question| of(*question, field)).collect();
        let mut distinct = values.clone();
        distinct.sort_unstable();
        distinct.dedup();
        if distinct.len() < least {
            out.push(Shortfall::Repeated {
                field,
                distinct: distinct.len(),
                asked,
                least,
            });
        }
        out.extend(stepped(&values, field));
    }
    if let Some(port) = seen
        .iter()
        .map(|question| question.port)
        .find(|port| !ports.contains(port))
    {
        out.push(Shortfall::Outside {
            port,
            range: ports.clone(),
        });
    }
    let (least, greatest) = seen
        .iter()
        .fold((u16::MAX, u16::MIN), |(least, greatest), question| {
            (least.min(question.port), greatest.max(question.port))
        });
    let reach = u32::from(greatest.saturating_sub(least));
    let width = u32::from(ports.end().saturating_sub(*ports.start()));
    if seen.is_empty() || reach.saturating_mul(2) < width {
        out.push(Shortfall::Narrow {
            least: if seen.is_empty() { 0 } else { least },
            greatest,
            range: ports.clone(),
        });
    }
    out
}

/// `field` of `question`.
const fn of(question: Seen, field: Field) -> u16 {
    match field {
        Field::Id => question.id,
        Field::Port => question.port,
    }
}

/// The difference between consecutive `values` that repeats most, where
/// it repeats in more steps than one in [`STEPS_PER_REPEAT`] -- and in more
/// than one, so that two steps of three alike judge nothing.
fn stepped(values: &[u16], field: Field) -> Option<Shortfall> {
    let mut steps: Vec<u16> = values
        .windows(2)
        .map(|pair| pair[1].wrapping_sub(pair[0]))
        .collect();
    let count = steps.len();
    steps.sort_unstable();
    let (step, repeats) = steps
        .chunk_by(|a, b| a == b)
        .map(|run| (run[0], run.len()))
        .max_by_key(|(_, repeats)| *repeats)?;
    let most = (count / STEPS_PER_REPEAT).max(1);
    (repeats > most).then_some(Shortfall::Stepped {
        field,
        step,
        repeats,
        steps: count,
        most,
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Field, Seen, Shortfall, judged};

    /// The ports above the privileged ones, as a resolver may use them.
    const PORTS: std::ops::RangeInclusive<u16> = 1025..=65535;

    fn seen(pairs: impl IntoIterator<Item = (u16, u16)>) -> Vec<Seen> {
        pairs
            .into_iter()
            .map(|(port, id)| Seen { port, id })
            .collect()
    }

    /// Two hundred questions from a resolver that draws both fields well
    /// enough, by construction: IDs the squares times an odd number --
    /// distinct, as the squares below 200 are and an odd factor keeps them
    /// modulo 2^16, and each step another, as the odd numbers between
    /// squares are -- and ports 317 apart and a square's remainder by 97
    /// more: rising, from 1025 to past 65000, their steps repeating at most
    /// three times.
    fn well_drawn() -> Vec<Seen> {
        seen((0..200_u16).map(|at| {
            let id = at.wrapping_mul(at).wrapping_mul(40_503);
            let port = 1025 + at * 317 + (at * at) % 97;
            (port, id)
        }))
    }

    /// Verifies: REQ-NET-867. Technique: boundary. Oracle: specification.
    #[test]
    fn questions_drawn_well_hold() {
        // Technique: one example of each bound met. Oracle: RFC 5452
        // section 9.2, as the module's bounds state it.
        let well = well_drawn();
        assert_eq!(judged(&well, 200, &PORTS), Vec::<Shortfall>::new());
    }

    /// Verifies: REQ-NET-867. Technique: partition. Oracle: specification.
    #[test]
    fn a_fixed_port_a_counter_and_a_narrow_range_each_fall_short_and_are_named() {
        // Technique: one sample a way of drawing badly, each held to the
        // shortfall it is. Oracle: RFC 5452 section 9.2 -- a fixed port is
        // neither distinct nor spread, a counter steps alike, a narrow range
        // does not reach half the range.
        let well = well_drawn();
        let fixed: Vec<Seen> = well
            .iter()
            .map(|question| Seen {
                port: 40_000,
                ..*question
            })
            .collect();
        let fell = judged(&fixed, 200, &PORTS);
        assert!(
            fell.contains(&Shortfall::Repeated {
                field: Field::Port,
                distinct: 1,
                asked: 200,
                least: 190
            }),
            "{fell:?}"
        );
        assert!(
            fell.iter().any(|fell| matches!(
                fell,
                Shortfall::Narrow {
                    least: 40_000,
                    greatest: 40_000,
                    ..
                }
            )),
            "{fell:?}"
        );
        assert!(
            fell.iter().any(|fell| matches!(
                fell,
                Shortfall::Stepped {
                    field: Field::Port,
                    step: 0,
                    repeats: 199,
                    steps: 199,
                    most: 9
                }
            )),
            "{fell:?}"
        );
        // A counter of IDs: distinct, and stepped alike every time.
        let counted: Vec<Seen> = well
            .iter()
            .zip(0_u16..)
            .map(|(question, at)| Seen {
                id: 7 + at,
                ..*question
            })
            .collect();
        assert_eq!(
            judged(&counted, 200, &PORTS),
            [Shortfall::Stepped {
                field: Field::Id,
                step: 1,
                repeats: 199,
                steps: 199,
                most: 9
            }]
        );
        // A narrow range: distinct ports, a thousand of them apart.
        let narrow: Vec<Seen> = well
            .iter()
            .map(|question| Seen {
                port: 50_000 + question.port % 1_000,
                ..*question
            })
            .collect();
        assert!(
            judged(&narrow, 200, &PORTS)
                .iter()
                .any(|fell| matches!(fell, Shortfall::Narrow { .. })),
            "a thousand ports of 64,510 is no spread"
        );
        // And a port outside the range.
        let mut outside = well.clone();
        outside[3].port = 53;
        assert!(judged(&outside, 200, &PORTS).contains(&Shortfall::Outside {
            port: 53,
            range: PORTS
        }));
    }

    /// Verifies: REQ-NET-867. Technique: boundary. Oracle: specification.
    #[test]
    fn what_the_resolver_never_asked_is_counted_against_it() {
        // Technique: boundary -- the questions asked against those seen.
        // Oracle: the module's "Distinct", counted against the asked.
        let well = well_drawn();
        let fell = judged(&well[..150], 200, &PORTS);
        assert_eq!(
            fell,
            [
                Shortfall::Repeated {
                    field: Field::Id,
                    distinct: 150,
                    asked: 200,
                    least: 190
                },
                Shortfall::Repeated {
                    field: Field::Port,
                    distinct: 150,
                    asked: 200,
                    least: 190
                }
            ]
        );
        // At the bound: 190 of 200 holds, 189 does not.
        assert_eq!(judged(&well[..190], 200, &PORTS), Vec::<Shortfall>::new());
        assert_eq!(judged(&well[..189], 200, &PORTS).len(), 2);
        // Nothing seen at all: every bound falls short, the spread too.
        let none = judged(&[], 200, &PORTS);
        assert!(none.contains(&Shortfall::Narrow {
            least: 0,
            greatest: 0,
            range: PORTS
        }));
    }

    /// Verifies: REQ-NET-867. Technique: partition. Oracle: specification.
    #[test]
    fn each_shortfall_is_said_with_its_numbers() {
        let said: Vec<String> = [
            Shortfall::Repeated {
                field: Field::Port,
                distinct: 1,
                asked: 200,
                least: 190,
            },
            Shortfall::Narrow {
                least: 40_000,
                greatest: 40_010,
                range: PORTS,
            },
            Shortfall::Stepped {
                field: Field::Id,
                step: 1,
                repeats: 199,
                steps: 199,
                most: 9,
            },
            Shortfall::Outside {
                port: 53,
                range: PORTS,
            },
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "1 distinct source ports among the 200 questions asked, fewer than 190",
                "the source ports reach from 40000 to 40010, over less than half of the 1025 to \
                 65535 the resolver may use",
                "199 of the 199 steps between consecutive IDs are 1, more than 9",
                "a question came from port 53, outside the 1025 to 65535 the resolver may use",
            ]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-NET-867. Technique: property. Oracle: specification.
        /// Requirement: RFC 5452 section 9.2's bounds hold of every
        /// resolver that draws uniformly. Technique: property -- 200 IDs
        /// over all 2^16 values and 200 ports over the range, each drawn
        /// uniformly; a draw that missed a bound would be a red no resolver
        /// caused. Oracle: the module's bounds.
        #[test]
        fn questions_drawn_uniformly_always_hold(
            ids in proptest::collection::vec(any::<u16>(), 200),
            ports in proptest::collection::vec(1025_u16..=65535, 200),
        ) {
            let seen: Vec<Seen> = ports
                .iter()
                .zip(&ids)
                .map(|(port, id)| Seen { port: *port, id: *id })
                .collect();
            prop_assert_eq!(judged(&seen, 200, &PORTS), Vec::<Shortfall>::new());
        }

        /// Verifies: REQ-NET-867. Technique: property. Oracle: specification.
        /// Requirement: a resolver that holds either field still -- one
        /// port, or one ID -- or steps it by a constant, fails whatever the
        /// other does. Technique: property over the other field and the
        /// constants. Oracle: the module's bounds.
        #[test]
        fn a_fixed_value_or_a_constant_step_always_falls_short(
            free in proptest::collection::vec(1025_u16..=65535, 200),
            start in 1025_u16..=65535,
            step in 0_u16..=u16::MAX,
            held in prop::bool::ANY,
        ) {
            let stepped = (0_u16..200).map(|at| start.wrapping_add(step.wrapping_mul(at)));
            let seen: Vec<Seen> = free
                .iter()
                .zip(stepped)
                .map(|(free, stepped)| if held {
                    Seen { port: *free, id: stepped }
                } else {
                    Seen { port: stepped.max(1025), id: *free }
                })
                .collect();
            let field = if held { Field::Id } else { Field::Port };
            let fell = judged(&seen, 200, &PORTS);
            prop_assert!(
                fell.iter().any(|fell| matches!(
                    fell,
                    Shortfall::Stepped { field: stepped, .. } | Shortfall::Repeated { field: stepped, .. }
                        if *stepped == field
                )),
                "{:?}",
                fell
            );
        }

        /// Verifies: REQ-NET-867. Technique: property. Oracle: specification.
        /// Requirement: ports drawn from a range narrower than half the
        /// one the resolver may use fall short, wherever it lies.
        /// Technique: property over where the narrow range lies and how
        /// wide below half it is. Oracle: the module's "Spread".
        #[test]
        fn a_narrow_range_always_falls_short(
            ids in proptest::collection::vec(any::<u16>(), 200),
            offsets in proptest::collection::vec(0_u16..32_000, 200),
            from in 1025_u16..=33_000,
            width in 1_u16..32_000,
        ) {
            let seen: Vec<Seen> = offsets
                .iter()
                .zip(&ids)
                .map(|(offset, id)| Seen { port: from + offset % width, id: *id })
                .collect();
            let fell = judged(&seen, 200, &PORTS);
            let narrow = fell
                .iter()
                .any(|fell| matches!(fell, Shortfall::Narrow { .. }));
            prop_assert!(narrow, "{:?}", fell);
        }
    }
}
