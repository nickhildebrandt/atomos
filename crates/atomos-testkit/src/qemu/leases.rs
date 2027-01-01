// SPDX-License-Identifier: Apache-2.0

//! The leases each network's Kea held, round by round, judged at every
//! machine's end: a pool that grows from round to round fills, and turns
//! new clients away -- the release tier's protection run of 2027-01-01
//! found the voice network's full by its ninth round, its prober's leases
//! never given back.
//!
//! The daemon says them at the end of each round, a line of each network
//! its Kea serves, the leases the clients the prober makes hold there --
//! never a machine's a test joins to the network later:
//! `TESTD leases <network> <held> <kept|forgotten>`
//! (docs/boot/testd.md, "What it says"), no claim and no verdict of its
//! own. The judge reads the rounds of a run in the order they came, start
//! by start of the daemon's (its transcript's records numbered from 1 at
//! each): a start's own round first, which no line begins -- or, where the
//! start's round waited to be asked, `TESTD round 1` -- then each asked on
//! its line, each begun by `TESTD round <n>`. It compares every round after
//! the second with the second, the first that follows what the machine's
//! own clients took as it came up: a network that holds more leases in a
//! later round is red, by its name, the round and both counts. A start
//! whose record is memory (`forgotten`, a machine without storage) begins
//! the count anew, its second round the one compared with; where the
//! record is kept, the run's second round stands. A round that said no
//! leases -- a machine without Kea, a start whose round waited -- is none.

/// What begins each of the daemon's lines of leases.
const MARK: &str = "TESTD leases ";

/// What begins each round.
const ROUND: &str = "TESTD round ";

/// A network that held more leases in a later round than in the round it
/// is compared with: its name, that round and its count, and the later
/// round and its count -- rounds by their place in the run, from 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Grown {
    /// The network.
    pub(crate) network: String,
    /// The round compared with, and what it held.
    pub(crate) from: (usize, u64),
    /// The later round, and what it held.
    pub(crate) to: (usize, u64),
}

impl std::fmt::Display for Grown {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} held {} leases in round {} and {} in round {}",
            self.network, self.from.1, self.from.0, self.to.1, self.to.0
        )
    }
}

/// The leases held in a round, by network, and whether a start of the
/// round's forgets them.
#[derive(Debug, Default)]
struct Round {
    /// The round is a start's first.
    starts: bool,
    /// The leases each network held, in the order said.
    held: Vec<(String, u64)>,
    /// A line said the record is memory.
    forgotten: bool,
}

/// The rounds of `starts`, each start's lines of the daemon's, in order:
/// those that said leases.
fn rounds(starts: &[&str]) -> Vec<Round> {
    let mut out: Vec<Round> = Vec::new();
    for start in starts {
        let mut round = Round {
            starts: true,
            ..Round::default()
        };
        for line in start.lines() {
            if line.starts_with(ROUND) {
                // A start's round that waited to be asked is begun by its
                // line; any other line begins a round of its own.
                if !round.held.is_empty() {
                    out.push(std::mem::take(&mut round));
                }
            } else if let Some(words) = line.strip_prefix(MARK)
                && let [network, held, kept] = words.split(' ').collect::<Vec<_>>()[..]
                && let Ok(held) = held.parse::<u64>()
            {
                round.held.push((network.to_owned(), held));
                round.forgotten |= kept == "forgotten";
            }
        }
        out.push(round);
    }
    out.retain(|round| !round.held.is_empty());
    out
}

/// Every network of `starts` that held more leases in a round than in the
/// round it is compared with ([`Grown`]), in the order of the rounds: none
/// where nothing grew, or a run had fewer than three rounds.
#[must_use]
pub(crate) fn grown(starts: &[&str]) -> Vec<Grown> {
    let mut out = Vec::new();
    // The round compared with, by its place, and how many of the count's
    // rounds came so far.
    let mut compared: Option<usize> = None;
    let mut counted = 0_usize;
    let rounds = rounds(starts);
    for (index, round) in rounds.iter().enumerate() {
        if index > 0 && round.starts && round.forgotten {
            compared = None;
            counted = 0;
        }
        counted += 1;
        match (counted, compared) {
            (2, _) => compared = Some(index),
            (3.., Some(at)) => {
                let before = &rounds[at].held;
                for (network, held) in &round.held {
                    let was = before
                        .iter()
                        .find(|(name, _)| name == network)
                        .map_or(0, |(_, held)| *held);
                    if *held > was {
                        out.push(Grown {
                            network: network.clone(),
                            from: (at + 1, was),
                            to: (index + 1, *held),
                        });
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// `starts`, each start's lines of the daemon's, judged: every network
/// that grew ([`grown`]), said a line each, or nothing where none did.
///
/// # Errors
///
/// [`Filling`], naming each.
pub(crate) fn judged(starts: &[&str]) -> Result<(), Filling> {
    let grown = grown(starts);
    if grown.is_empty() {
        Ok(())
    } else {
        Err(Filling { grown })
    }
}

/// Networks whose Kea held more leases in a later round than the round
/// compared with.
#[derive(Debug, thiserror::Error)]
#[error(
    "a network's DHCP pool filled from round to round, a lease taken and not given back: {}",
    self.grown.iter().map(ToString::to_string).collect::<Vec<_>>().join("; ")
)]
pub(crate) struct Filling {
    /// Each network that grew.
    pub(crate) grown: Vec<Grown>,
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::{Grown, grown, judged};

    /// A start of the daemon's whose rounds held `rounds` -- the leases of
    /// `voice` and of `private` -- each said `kept`: its own round first,
    /// begun by no line, then each asked on its line.
    fn start(rounds: &[(u64, u64)], kept: &str) -> String {
        let mut out = String::from("TESTD early-tasks journal=1\n");
        for (number, (voice, private)) in (1..).zip(rounds) {
            if number > 1 {
                let _ = writeln!(out, "TESTD round {number}");
            }
            let _ = write!(
                out,
                "TESTD ok a:b [x]\nTESTD leases private {private} {kept}\nTESTD leases voice \
                 {voice} {kept}\nTESTD summary 1 answered, 0 failed\n"
            );
        }
        out
    }

    /// Verifies: one lease taken and not given back in round 3 is red in
    /// round 3, by the network's name and both counts; rounds that hold
    /// what the second held, or fewer, pass. Technique: the breaker the
    /// coordinator set (row c41c4f966d) -- one lease more from round 3 on.
    /// Oracle: the release tier's protection run of 2027-01-01, whose
    /// voice pool grew 19, 22, 24 ... to full.
    #[test]
    fn one_lease_not_given_back_in_round_three_is_red_there_by_its_network() {
        let steady = start(&[(3, 1), (5, 2), (5, 2), (4, 2)], "kept");
        assert_eq!(grown(&[&steady]), []);
        assert!(judged(&[&steady]).is_ok());
        let kept_one = start(&[(3, 1), (5, 2), (6, 2), (6, 2)], "kept");
        assert_eq!(
            grown(&[&kept_one]),
            [
                Grown {
                    network: "voice".to_owned(),
                    from: (2, 5),
                    to: (3, 6),
                },
                Grown {
                    network: "voice".to_owned(),
                    from: (2, 5),
                    to: (4, 6),
                },
            ]
        );
        let error = judged(&[&kept_one]).expect_err("red");
        assert_eq!(
            atomos_error::said(&error),
            "a network's DHCP pool filled from round to round, a lease taken and not given \
             back: voice held 5 leases in round 2 and 6 in round 3; voice held 5 leases in round \
             2 and 6 in round 4"
        );
    }

    /// Verifies: a start whose record is memory begins the count anew, its
    /// second round the one compared with; a start whose record is kept
    /// goes on comparing with the run's second round; a start whose round
    /// waited is begun by `TESTD round 1`; a network said only later is
    /// compared with none held; fewer than three rounds, or none of
    /// leases, judge nothing. Technique: state-transition over starts.
    /// Oracle: the coordinator's rule for (b), row c41c4f966d.
    #[test]
    fn a_start_without_storage_counts_anew_and_one_with_storage_does_not() {
        let first = start(&[(3, 1), (5, 2)], "kept");
        let forgetting = start(&[(0, 0), (7, 3), (7, 3)], "forgotten");
        assert_eq!(grown(&[&first, &forgetting]), []);
        let keeping = start(&[(5, 2), (7, 2)], "kept");
        assert_eq!(
            grown(&[&first, &keeping]),
            [Grown {
                network: "voice".to_owned(),
                from: (2, 5),
                to: (4, 7),
            }]
        );
        // A start whose round waited to be asked: its line begins it.
        let waited = format!(
            "TESTD early-tasks journal=1\nTESTD round 1\n{}",
            &first[28..]
        );
        assert_eq!(waited.matches("TESTD leases voice").count(), 2);
        assert_eq!(
            grown(&[&waited, &start(&[(6, 2)], "kept")]),
            [Grown {
                network: "voice".to_owned(),
                from: (2, 5),
                to: (3, 6),
            }]
        );
        let later = format!("{first}TESTD round 3\nTESTD leases guests 1 kept\n");
        assert_eq!(
            grown(&[&later]),
            [Grown {
                network: "guests".to_owned(),
                from: (2, 0),
                to: (3, 1),
            }]
        );
        assert_eq!(grown(&[&start(&[(3, 1), (9, 9)], "kept")]), []);
        assert_eq!(
            grown(&["TESTD round 2\nTESTD round 3\nTESTD leases voice x kept\n"]),
            []
        );
        assert_eq!(grown(&[]), []);
    }
}
