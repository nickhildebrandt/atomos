// SPDX-License-Identifier: Apache-2.0

//! The log a device accepts, as a decision table judged whole
//! (`atomos_testkit::decision_table`; drivestudy-report.md §4.3;
//! D-20261227-1930, D-20261230-1133-7): the same log, a longer one, an
//! older one and a forked one; without an opening or with one of each kind
//! -- an administrator's after a restore or a declaration, and the sites'
//! certified take --; its signature vouched for or forged; the log of the
//! device's epoch or the next; the opening of the space or another -- over
//! logs of the one engine with real RFC 9162 consistency proofs, every rule
//! decided by the code and by an oracle written from REQ-DRIVE-12. A
//! breaker holds that the table sees an acceptance that takes an older log
//! without an opening.

use std::convert::Infallible;

use atomos_drive_model::epoch::{
    self, Accepted, Cause, Epoch, Held, Offered, Opener, Opening, Refused, Vouching,
};
use atomos_drive_model::identifier::{Seen, Space};
use atomos_drive_model::sealed::Signature;
use atomos_ledger::hash::{self, Frontier, Hash};
use atomos_ledger::proof::{self, Subtrees};
use atomos_testkit::decision_table::{self, Condition, Error};

/// The space whose log the table is of.
const TABLED: Space = Space(5);

/// A log's leaves in memory, each perfect subtree hashed from them.
struct Leaves(Vec<Hash>);

impl Subtrees for Leaves {
    type Error = Infallible;

    fn subtree(&self, level: u32, index: u64) -> Result<Hash, Infallible> {
        let width = 1_usize << level;
        let start = usize::try_from(index).expect("a small log") * width;
        let mut hashes = self.0[start..start + width].to_vec();
        while hashes.len() > 1 {
            hashes = hashes
                .chunks(2)
                .map(|pair| hash::node(&pair[0], &pair[1]))
                .collect();
        }
        Ok(hashes[0])
    }
}

impl Leaves {
    /// The log of `count` leaves, each named by `tag` and its place.
    fn of(tag: u8, count: u8) -> Leaves {
        Leaves((0..count).map(|place| hash::leaf(&[tag, place])).collect())
    }

    /// Its first `count` leaves and then `rest`'s.
    fn then(&self, count: usize, rest: &Leaves) -> Leaves {
        Leaves(self.0[..count].iter().chain(&rest.0).copied().collect())
    }

    /// Its head after its first `count` leaves.
    fn head(&self, count: usize) -> Seen {
        let mut frontier = Frontier::new();
        for leaf in &self.0[..count] {
            frontier.push(*leaf);
        }
        Seen {
            size: frontier.size(),
            root: frontier.root(),
        }
    }

    /// The consistency proof from its first `first` leaves to all of them.
    fn proof_from(&self, first: usize) -> Vec<Hash> {
        let first = u64::try_from(first).expect("a small log");
        let whole = u64::try_from(self.0.len()).expect("a small log");
        if first == 0 {
            return Vec::new();
        }
        proof::consistency(self, first, whole).expect("a proof of sizes it holds")
    }
}

/// A signer who vouches for openings signed `trusted`.
struct Trusting;

impl Vouching for Trusting {
    fn vouches(&self, _opening: &Opening, signature: &Signature) -> bool {
        signature.0 == b"trusted"
    }
}

/// The logs a device that saw the first six leaves of `seen` may be
/// offered: the same, a longer, an older, a forked one, and a log put back
/// to its fourth leaf with an opening there and two leaves after it.
struct Logs {
    seen: Leaves,
    longer: Leaves,
    older: Leaves,
    forked: Leaves,
    reopened: Leaves,
}

/// The table's logs.
fn logs() -> Logs {
    let seen = Leaves::of(1, 6);
    Logs {
        longer: seen.then(6, &Leaves::of(2, 3)),
        older: seen.then(4, &Leaves(Vec::new())),
        forked: seen.then(3, &Leaves::of(3, 4)),
        reopened: seen.then(4, &Leaves::of(4, 3)),
        seen,
    }
}

/// The table's conditions, each level by its name.
const CONDITIONS: [Condition<'static>; 5] = [
    Condition {
        name: "log",
        levels: &["the same", "longer", "older", "forked"],
    },
    Condition {
        name: "opening",
        levels: &[
            "none",
            "an administrator's after a restore",
            "an administrator's after a declaration",
            "the certified take's",
        ],
    },
    Condition {
        name: "signature",
        levels: &["vouched for", "forged"],
    },
    Condition {
        name: "epoch",
        levels: &["the device's", "the next"],
    },
    Condition {
        name: "space",
        levels: &["its own", "another"],
    },
];

/// A device's acceptance of a log: the model's, or a broken one.
type Acceptance = fn(&Held, &Offered<'_>) -> Result<Accepted, Refused>;

/// The model's acceptance, with the trusting signer.
fn sound(held: &Held, offered: &Offered<'_>) -> Result<Accepted, Refused> {
    epoch::accept(TABLED, held, offered, &Trusting)
}

/// What `acceptance` answers `rule` with: a device that saw six leaves in
/// epoch nought, offered the rule's log; an opening keeps its third leaf
/// and opens epoch one.
fn answered(rule: &[usize], logs: &Logs, acceptance: Acceptance) -> Result<Accepted, Refused> {
    let &[log, opening, signature, epoch, space] = rule else {
        panic!("a rule of five conditions");
    };
    let (leaves, size) = match log {
        0 => (&logs.seen, 6),
        1 => (&logs.longer, 9),
        2 => (&logs.older, 4),
        _ => (&logs.forked, 7),
    };
    let held = Held {
        epoch: Epoch(0),
        seen: logs.seen.head(6),
    };
    let opener = match opening {
        0 => None,
        1 => Some(Opener::Administrator(Cause::Restore)),
        2 => Some(Opener::Administrator(Cause::Declaration)),
        _ => Some(Opener::Take),
    };
    let carried = opener.map(|opener| Opening {
        space: if space == 0 { TABLED } else { Space(6) },
        epoch: Epoch(1),
        after: leaves.head(3),
        opener,
    });
    let signature = Signature(if signature == 0 {
        b"trusted".to_vec()
    } else {
        b"forged".to_vec()
    });
    let proof = match (&carried, size) {
        (Some(_), _) => leaves.proof_from(3),
        (None, 7..) => leaves.proof_from(6),
        (None, _) => Vec::new(),
    };
    acceptance(
        &held,
        &Offered {
            epoch: Epoch(u32::try_from(epoch).expect("a small epoch")),
            head: leaves.head(size),
            proof: &proof,
            opening: carried.as_ref().map(|opening| (opening, &signature)),
        },
    )
}

/// The outcome REQ-DRIVE-12 gives `rule`, in the order `epoch::accept`'s
/// documentation names its refusals: without an opening, the log of the
/// device's epoch taken where it is the same or longer, refused as older
/// or forked otherwise; with one, taken -- every log of the table extends
/// the third leaf it keeps -- where it is the space's, opens the log's
/// epoch and is vouched for.
fn specified(rule: &[usize], logs: &Logs) -> Result<Accepted, Refused> {
    let &[log, opening, signature, epoch, space] = rule else {
        panic!("a rule of five conditions");
    };
    if opening == 0 {
        return match (epoch, log) {
            (1, _) => Err(Refused::Unopened),
            (_, 0) => Ok(Accepted::Same),
            (_, 1) => Ok(Accepted::Longer),
            (_, 2) => Err(Refused::Older {
                held: 6,
                offered: 4,
            }),
            _ => Err(Refused::Forked),
        };
    }
    if space == 1 {
        Err(Refused::Space)
    } else if epoch == 0 {
        Err(Refused::Unopened)
    } else if signature == 1 {
        Err(Refused::Unvouched)
    } else {
        Ok(Accepted::Opened {
            epoch: Epoch(1),
            kept: logs.seen.head(3),
        })
    }
}

/// What a device that saw six leaves in epoch nought takes of `offered`.
fn decided(offered: &Offered<'_>) -> Result<Accepted, Refused> {
    let held = Held {
        epoch: Epoch(0),
        seen: logs().seen.head(6),
    };
    sound(&held, offered)
}

/// Verifies: REQ-DRIVE-12, REQ-DRIVE-13. Technique: decision-table. Oracle: specification.
#[test]
fn a_device_takes_its_log_or_a_longer_and_an_older_or_forked_one_only_with_an_opening() {
    let logs = logs();
    let judged = decision_table::judge(
        &CONDITIONS,
        |rule| answered(rule, &logs, sound),
        |rule| specified(rule, &logs),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(judged.rules(), 4 * 4 * 2 * 2 * 2);
    let pairs = judged
        .pairs()
        .unwrap_or_else(|undecided| panic!("{}", atomos_error::said(&undecided)));
    assert_eq!(pairs.len(), CONDITIONS.len());
}

/// Verifies: REQ-DRIVE-12. Technique: boundary, decision-table. Oracle: specification.
#[test]
fn an_opening_unvouched_replayed_misplaced_or_beyond_its_log_is_refused() {
    let logs = logs();
    let (trusted, forged) = (
        Signature(b"trusted".to_vec()),
        Signature(b"forged".to_vec()),
    );
    let opening = Opening {
        space: TABLED,
        epoch: Epoch(1),
        after: logs.seen.head(4),
        opener: Opener::Administrator(Cause::Restore),
    };
    let proof = logs.reopened.proof_from(4);
    let offered = |opening: &Opening, signature: &Signature, epoch: u32, head: Seen| {
        decided(&Offered {
            epoch: Epoch(epoch),
            head,
            proof: &proof,
            opening: Some((opening, signature)),
        })
    };
    let head = logs.reopened.head(7);
    assert_eq!(
        offered(&opening, &trusted, 1, head),
        Ok(Accepted::Opened {
            epoch: Epoch(1),
            kept: logs.seen.head(4)
        })
    );
    assert_eq!(offered(&opening, &forged, 1, head), Err(Refused::Unvouched));
    let replayed = Opening {
        epoch: Epoch(0),
        ..opening
    };
    assert_eq!(
        offered(&replayed, &trusted, 0, head),
        Err(Refused::Replayed { opens: Epoch(0) })
    );
    let other = Opening {
        space: Space(6),
        ..opening
    };
    assert_eq!(offered(&other, &trusted, 1, head), Err(Refused::Space));
    assert_eq!(offered(&opening, &trusted, 2, head), Err(Refused::Unopened));
    assert_eq!(
        offered(&opening, &trusted, 1, logs.reopened.head(4)),
        Err(Refused::Forked)
    );
    let beyond = Opening {
        after: logs.forked.head(4),
        ..opening
    };
    assert_eq!(offered(&beyond, &trusted, 1, head), Err(Refused::Forked));
    // A longer log with a proof from another size is no extension.
    assert_eq!(
        decided(&Offered {
            epoch: Epoch(0),
            head: logs.longer.head(9),
            proof: &logs.seen.proof_from(5),
            opening: None,
        }),
        Err(Refused::Forked)
    );
    // A device that saw nothing takes any log of its epoch, by no proof,
    // and an empty one only of the empty log's root.
    let fresh = Held {
        epoch: Epoch(0),
        seen: Seen::empty(),
    };
    let plain = |head: Seen, proof: &[Hash]| {
        sound(
            &fresh,
            &Offered {
                epoch: Epoch(0),
                head,
                proof,
                opening: None,
            },
        )
    };
    let longer = logs.longer.head(9);
    assert_eq!(plain(longer, &[]), Ok(Accepted::Longer));
    assert_eq!(plain(longer, &[hash::EMPTY]), Err(Refused::Forked));
    assert_eq!(plain(Seen::empty(), &[]), Ok(Accepted::Same));
    let rooted = Seen {
        size: 0,
        root: logs.seen.head(1).root,
    };
    assert_eq!(plain(rooted, &[]), Err(Refused::Forked));
}

/// An acceptance that compares the epochs alone: the breaker.
fn naive(held: &Held, offered: &Offered<'_>) -> Result<Accepted, Refused> {
    if offered.epoch == held.epoch {
        Ok(Accepted::Longer)
    } else {
        Err(Refused::Unopened)
    }
}

/// Verifies: REQ-DRIVE-12. Technique: fault-injection. Oracle: specification.
#[test]
fn an_acceptance_that_takes_an_older_log_without_an_opening_fails_the_table() {
    let logs = logs();
    let judged = decision_table::judge(
        &CONDITIONS,
        |rule| answered(rule, &logs, naive),
        |rule| specified(rule, &logs),
    );
    let Err(Error::Disagrees { rule, verdict, .. }) = judged else {
        panic!("the table takes the breaker: {judged:?}");
    };
    // Its first wrong rule is the same log taken as longer; the older log
    // without an opening is among the rest it disagrees on.
    assert!(rule.contains("the same"), "{rule}");
    assert!(verdict.starts_with("Ok"), "{verdict}");
    let older = [2, 0, 0, 0, 0];
    assert!(answered(&older, &logs, naive).is_ok());
    assert_ne!(answered(&older, &logs, naive), specified(&older, &logs));
}
