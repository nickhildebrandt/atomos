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
//! own. The judge reads the rounds of a run in the order they came --
//! each begins `TESTD round ` -- and compares every round after the second
//! with the second, the first that follows what the machine's own clients
//! took as it came up: a network that holds more leases in a later round
//! is red, by its name, the round and both counts. A start whose record is
//! memory (`forgotten`, a machine without storage) begins the count anew,
//! its second round the one compared with; where the record is kept, the
//! run's second round stands.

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
    /// The round begins a start of the daemon's: `TESTD round 1`.
    starts: bool,
    /// The leases each network held, in the order said.
    held: Vec<(String, u64)>,
    /// A line said the record is memory.
    forgotten: bool,
}

/// The rounds of `transcript`, the daemon's lines, in order.
fn rounds(transcript: &str) -> Vec<Round> {
    let mut out: Vec<Round> = Vec::new();
    for line in transcript.lines() {
        if let Some(number) = line.strip_prefix(ROUND) {
            out.push(Round {
                starts: number.trim() == "1",
                ..Round::default()
            });
        } else if let (Some(words), Some(round)) = (line.strip_prefix(MARK), out.last_mut())
            && let [network, held, kept] = words.split(' ').collect::<Vec<_>>()[..]
            && let Ok(held) = held.parse::<u64>()
        {
            round.held.push((network.to_owned(), held));
            round.forgotten |= kept == "forgotten";
        }
    }
    out
}

/// Every network of `transcript` that held more leases in a round than in
/// the round it is compared with ([`Grown`]), in the order of the rounds:
/// none where nothing grew, or a run had fewer than three rounds.
#[must_use]
pub(crate) fn grown(transcript: &str) -> Vec<Grown> {
    let mut out = Vec::new();
    // The round compared with, by its place, and how many of the count's
    // rounds came so far.
    let mut compared: Option<usize> = None;
    let mut counted = 0_usize;
    let rounds = rounds(transcript);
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

/// `transcript` judged: every network that grew ([`grown`]), said a line
/// each, or nothing where none did.
///
/// # Errors
///
/// [`Filling`], naming each.
pub(crate) fn judged(transcript: &str) -> Result<(), Filling> {
    let grown = grown(transcript);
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

    /// The daemon's lines of `rounds`, each the leases of `voice` and of
    /// `private` and whether they are kept, each round begun by its
    /// number, a start's at 1.
    fn said(rounds: &[(u32, u64, u64, &str)]) -> String {
        let mut out = String::new();
        for (number, voice, private, kept) in rounds {
            let _ = write!(
                out,
                "TESTD round {number}\nTESTD ok a:b [x]\nTESTD leases private {private} \
                 {kept}\nTESTD leases voice {voice} {kept}\nTESTD summary 1 answered, 0 failed\n"
            );
        }
        out
    }

    /// Verifies: one lease taken and not given back in round 3 is red in
    /// round 3, by the network's name and both counts; rounds that hold
    /// what the second held, or fewer, pass. Technique: the breaker the
    /// coordinator set (row 602c3cf618) -- one lease more from round 3 on.
    /// Oracle: the release tier's protection run of 2027-01-01, whose
    /// voice pool grew 19, 22, 24 ... to full.
    #[test]
    fn one_lease_not_given_back_in_round_three_is_red_there_by_its_network() {
        let steady = said(&[
            (1, 3, 1, "kept"),
            (2, 5, 2, "kept"),
            (3, 5, 2, "kept"),
            (4, 4, 2, "kept"),
        ]);
        assert_eq!(grown(&steady), []);
        assert!(judged(&steady).is_ok());
        let kept_one = said(&[
            (1, 3, 1, "kept"),
            (2, 5, 2, "kept"),
            (3, 6, 2, "kept"),
            (4, 6, 2, "kept"),
        ]);
        assert_eq!(
            grown(&kept_one),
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
        let error = judged(&kept_one).expect_err("red");
        assert_eq!(
            atomos_error::said(&error),
            "a network's DHCP pool filled from round to round, a lease taken and not given \
             back: voice held 5 leases in round 2 and 6 in round 3; voice held 5 leases in round \
             2 and 6 in round 4"
        );
    }

    /// Verifies: a start whose record is memory begins the count anew, its
    /// second round the one compared with; a start whose record is kept
    /// goes on comparing with the run's second round; a network said only
    /// later is compared with none held; fewer than three rounds, or none
    /// of leases, judge nothing. Technique: state-transition over starts.
    /// Oracle: the coordinator's rule for (b), row 602c3cf618.
    #[test]
    fn a_start_without_storage_counts_anew_and_one_with_storage_does_not() {
        let mut forgetting = said(&[(1, 3, 1, "kept"), (2, 5, 2, "kept")]);
        forgetting.push_str(&said(&[
            (1, 0, 0, "forgotten"),
            (2, 7, 3, "forgotten"),
            (3, 7, 3, "forgotten"),
        ]));
        assert_eq!(grown(&forgetting), []);
        let mut keeping = said(&[(1, 3, 1, "kept"), (2, 5, 2, "kept")]);
        keeping.push_str(&said(&[(1, 5, 2, "kept"), (2, 7, 2, "kept")]));
        assert_eq!(
            grown(&keeping),
            [Grown {
                network: "voice".to_owned(),
                from: (2, 5),
                to: (4, 7),
            }]
        );
        let later = format!(
            "{}TESTD round 3\nTESTD leases guests 1 kept\n",
            said(&[(1, 3, 1, "kept"), (2, 5, 2, "kept")])
        );
        assert_eq!(
            grown(&later),
            [Grown {
                network: "guests".to_owned(),
                from: (2, 0),
                to: (3, 1),
            }]
        );
        assert_eq!(grown(&said(&[(1, 3, 1, "kept"), (2, 9, 9, "kept")])), []);
        assert_eq!(
            grown("TESTD round 1\nTESTD round 2\nTESTD round 3\nTESTD leases voice x kept\n"),
            []
        );
        // A line of leases before any round belongs to none.
        assert_eq!(grown("TESTD leases voice 9 kept\n"), []);
    }
}
