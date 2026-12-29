// SPDX-License-Identifier: Apache-2.0

//! What a test of a run needs of the run's room ([`super::room`]), the other
//! side of the admission: what it is admitted by before it starts, and
//! what it is admitted by where the run had to stop it.
//!
//! - **A test measured** on the machine in the tier is admitted by the most
//!   it held or reserved at once in its last [`WINDOW`] runs there
//!   ([`needs`], [`Need::Measured`]).
//! - **A test never measured there** is admitted by nothing of a figure
//!   ([`Need::Declared`]), and its machines by what the test declares of
//!   them in its own code before the first starts: the memory each is
//!   given and how many run at once, each with what its QEMU and its TPM's
//!   emulator hold of their own beside it (`atomos_testkit::qemu::Machines`,
//!   `atomos_qemu::reservation::needed`, measurement 0436). The declaration
//!   waits for room as a machine's reservation does, and once granted the
//!   test is counted at it whole, never lent ([`super::ledger`]). What its
//!   own programs hold beside its machines -- the test program, its image
//!   builds -- the room has kept back already as the build's working set
//!   (`super::room::WORKING_SET`, measurement 0501). No figure stands in for
//!   a test the run knows nothing of -- a flat ten gibibytes counted a test
//!   of five machines of 16 GiB at an eighth of what they are given, and a
//!   test with no machine at ten gibibytes it never takes -- and nothing is
//!   learnt by a test's running out of room: what its machines need is
//!   stated before any starts, a declaration larger than the room is
//!   refused then, and a machine past its test's declaration as it asks.
//! - **A test the run stopped** -- every running test waited for memory
//!   that only the run's own would free, the room or what its own groups
//!   had left, and the test admitted last that held a reservation or a
//!   declaration was ended by the run (`super::ledger::Ledger::refused`):
//!   an estimate was too low, the machines' or the builds' beside them --
//!   had no verdict. It runs once more, fresh, admitted by what it was
//!   measured at by then ([`measured_after`]); a second stop is its run's
//!   last, without a verdict, and a test that ended by its own failure is
//!   never run again.

use crate::history::Fields;

/// How many of a test's last runs its measured need is drawn from.
pub const WINDOW: usize = 5;

/// What a test is admitted by, in mebibytes of the run's room.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    /// The most it held or reserved at once in its last [`WINDOW`] runs on
    /// the machine in the tier, or in its run the run stopped
    /// ([`measured_after`]).
    Measured(u64),
    /// Never measured on the machine in the tier: what it declares of its
    /// machines, and nothing before.
    Declared,
}

impl Need {
    /// What the test is counted at as it is admitted, in mebibytes: its
    /// measured need, and nothing for one that has declared nothing yet.
    #[must_use]
    pub fn estimate(self) -> u64 {
        match self {
            Self::Measured(mebibytes) => mebibytes,
            Self::Declared => 0,
        }
    }

    /// What the test was admitted by, as a sentence names it.
    #[must_use]
    pub fn said(self) -> String {
        match self {
            Self::Measured(mebibytes) => {
                format!("the {mebibytes} MiB it held or reserved at once, as measured")
            }
            Self::Declared => "what it declares of its machines, never measured here".to_owned(),
        }
    }
}

/// What a test admitted by `admitted` that the run stopped is admitted by
/// as it runs once more: what it was measured at by then -- `held`, the
/// most its groups held or its machines reserved and asked for at once --
/// where that is more than what it was admitted by; its declaration
/// counts beside it again as it declares (`super::ledger`).
#[must_use]
pub fn measured_after(admitted: Need, held: u64) -> Need {
    Need::Measured(admitted.estimate().max(held))
}

/// What a test needs: the most it held or reserved at once in its last
/// [`WINDOW`] measured runs in `tier`, as `history` keeps them -- a
/// time's columns, the mebibytes where the seconds are -- or
/// [`Need::Declared`] where it has none.
#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a whole count of mebibytes at or above nought, as the stage writes it"
)]
pub fn needs(history: &[Fields<'_>], tier: &str, test: &str) -> Need {
    let measured: Vec<u64> = history
        .iter()
        .filter(|row| {
            row.tier == tier.as_bytes()
                && row.name == test.as_bytes()
                && row.seconds >= 0.0
                && row.seconds.fract() == 0.0
        })
        .map(|row| row.seconds as u64)
        .collect();
    measured[measured.len().saturating_sub(WINDOW)..]
        .iter()
        .copied()
        .max()
        .map_or(Need::Declared, Need::Measured)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, VecDeque};

    use proptest::prelude::*;

    use super::{Need, WINDOW, measured_after, needs};
    use crate::admission::ledger::{Beside, Free, Ledger, Refusal};
    use crate::history::fields;

    /// Verifies: REQ-CI-490, REQ-CI-642. Technique: partition (measured in
    /// the tier, more than five runs, a run that held nothing measured,
    /// another tier, never measured). Oracle: specification: the most of
    /// the last five measured runs in the tier; what it declares where none.
    #[test]
    fn a_test_needs_the_most_of_its_last_five_measured_runs_in_its_tier() {
        let history = "1\tfeature\tc\t900\tok\ta\t-\t-\t-\t-\n\
                       2\tfeature\tc\t100\tok\ta\t-\t-\t-\t-\n\
                       3\tfeature\tc\t200\tfailed\ta\t-\t-\t-\t-\n\
                       4\tfeature\tc\t300\tok\ta\t-\t-\t-\t-\n\
                       5\tfeature\tc\t-\tok\ta\t-\t-\t-\t-\n\
                       6\tfeature\tc\t1.5\tok\ta\t-\t-\t-\t-\n\
                       7\tfeature\tc\t250\tok\ta\t-\t-\t-\t-\n\
                       8\tfeature\tc\t260\tok\ta\t-\t-\t-\t-\n\
                       9\trelease\tc\t5000\tok\ta\t-\t-\t-\t-\n\
                       10\tfeature\tc\t700\tok\tb\t-\t-\t-\t-\n";
        let rows = fields(history.as_bytes());
        assert_eq!(WINDOW, 5);
        assert_eq!(
            needs(&rows, "feature", "a"),
            Need::Measured(300),
            "900 is six runs back"
        );
        assert_eq!(needs(&rows, "release", "a"), Need::Measured(5000));
        assert_eq!(needs(&rows, "feature", "b"), Need::Measured(700));
        assert_eq!(needs(&rows, "feature", "c"), Need::Declared);
        assert_eq!(needs(&rows, "release", "b"), Need::Declared);
    }

    /// Verifies: REQ-CI-490, REQ-CI-641. Technique: partition (each kind
    /// of need; a stopped test measured above and below what it was
    /// admitted by). Oracle: specification: a test is counted as it is
    /// admitted at its measured need and at nothing before it declares; a
    /// stopped one runs once more by the larger of what it was admitted by
    /// and what it was measured at.
    #[test]
    fn a_need_is_counted_at_what_is_measured_of_it_and_nothing_before_it_declares() {
        assert_eq!(Need::Measured(300).estimate(), 300);
        assert_eq!(Need::Declared.estimate(), 0);
        assert_eq!(
            Need::Measured(300).said(),
            "the 300 MiB it held or reserved at once, as measured"
        );
        assert_eq!(
            Need::Declared.said(),
            "what it declares of its machines, never measured here"
        );
        assert_eq!(measured_after(Need::Declared, 4096), Need::Measured(4096));
        assert_eq!(
            measured_after(Need::Measured(300), 500),
            Need::Measured(500)
        );
        assert_eq!(
            measured_after(Need::Measured(300), 100),
            Need::Measured(300),
            "never below what it was admitted by"
        );
    }

    /// A test of a model run: what it was measured at before, where it was,
    /// and the machines it starts one by one, each held to its end, with
    /// what it declares beyond them.
    #[derive(Debug, Clone)]
    struct Modelled {
        measured: Option<u64>,
        machines: Vec<u64>,
        beyond: u64,
    }

    impl Modelled {
        /// What it declares: all its machines, which run together to its
        /// end, and what it declares beyond them.
        fn declares(&self) -> u64 {
            self.machines.iter().sum::<u64>() + self.beyond
        }
    }

    fn modelled() -> impl Strategy<Value = Modelled> {
        (
            prop::option::of(0..150_u64),
            prop::collection::vec(1..60_u64, 0..6),
            0..20_u64,
        )
            .prop_map(|(measured, machines, beyond)| Modelled {
                measured,
                machines,
                beyond,
            })
    }

    /// How a model run of [`run_by_need`] ended.
    #[derive(Debug, PartialEq, Eq, Default)]
    struct Ended {
        /// The tests whose machines all ran.
        ran: usize,
        /// The tests refused before any machine started: declared above
        /// the room.
        refused: usize,
    }

    /// `tests` run in a room of `room` mebibytes on a host that has all of
    /// it free, as the runner runs them by the ledger: each admitted by its
    /// need ([`needs`]: measured, or declared), its declaration its first
    /// act and waited for, then its machines asked for one by one and held
    /// until the test ends, a test ended once all are granted. Held at
    /// every step to the room; no machine is ever refused past its test's
    /// declaration; no run is ever stuck -- nothing is learnt by running out
    /// of room; and every test comes to its end, its machines all granted or
    /// its declaration refused as larger than the room before any started.
    fn run_by_need(room: u64, tests: &[Modelled]) -> Result<Ended, TestCaseError> {
        let free = Free {
            mebibytes: u64::MAX,
            own: None,
            resident: BTreeMap::new(),
        };
        let mut ledger = Ledger::new(room);
        let mut pending: VecDeque<usize> = (0..tests.len()).collect();
        // Each running test, by its account: the test, whether it is
        // declared, how many of its machines were granted, and whether a
        // request of it waits.
        let mut running: BTreeMap<usize, (usize, bool, usize, bool)> = BTreeMap::new();
        let mut owner: BTreeMap<u64, usize> = BTreeMap::new();
        let (mut accounts, mut ticket, mut steps) = (0, 0, 0);
        let mut ended = Ended::default();
        while ended.ran + ended.refused < tests.len() {
            steps += 1;
            prop_assert!(
                steps < 10_000,
                "the run never ended: {running:?} {pending:?}"
            );
            while let Some(next) = pending.iter().position(|test| {
                let need = tests[*test].measured.map_or(Need::Declared, Need::Measured);
                ledger.admits(need.estimate())
            }) {
                let Some(test) = pending.remove(next) else {
                    break;
                };
                let need = tests[test].measured.map_or(Need::Declared, Need::Measured);
                ledger.admit(accounts, need.estimate());
                running.insert(accounts, (test, false, 0, false));
                accounts += 1;
            }
            prop_assert!(ledger.counted_all() <= room);
            let mut done = Vec::new();
            for (account, (test, declared, granted, waiting)) in &mut running {
                if *waiting {
                    continue;
                }
                let test = &tests[*test];
                let asked = if *declared {
                    let Some(mebibytes) = test.machines.get(*granted) else {
                        done.push((*account, false));
                        continue;
                    };
                    ledger.ask(*account, ticket, (*mebibytes, Beside::Held))
                } else {
                    ledger.declare(*account, ticket, test.declares())
                };
                match asked {
                    Ok(()) => {
                        owner.insert(ticket, *account);
                        *waiting = true;
                    }
                    Err(Refusal::Larger { room: said }) if !*declared => {
                        prop_assert_eq!(said, room);
                        prop_assert!(test.declares() > room);
                        done.push((*account, true));
                    }
                    Err(refusal) => {
                        return Err(TestCaseError::fail(format!(
                            "{test:?} refused: {refusal:?}"
                        )));
                    }
                }
                ticket += 1;
            }
            for (account, refused) in done {
                running.remove(&account);
                ledger.end(account);
                if refused {
                    ended.refused += 1;
                } else {
                    ended.ran += 1;
                }
            }
            for granted in ledger.granted(&free) {
                let Some(state) = owner
                    .get(&granted)
                    .and_then(|account| running.get_mut(account))
                else {
                    return Err(TestCaseError::fail("a grant of no running test"));
                };
                if state.1 {
                    state.2 += 1;
                }
                state.1 = true;
                state.3 = false;
            }
            prop_assert!(ledger.counted_all() <= room);
            prop_assert!(!ledger.stuck(), "stuck: {:?}", ledger);
        }
        Ok(ended)
    }

    /// One test of the model: measured at `measured` where it was, its
    /// machines `machines`, declared at no more than they are given.
    fn test(measured: Option<u64>, machines: &[u64]) -> Modelled {
        Modelled {
            measured,
            machines: machines.to_vec(),
            beyond: 0,
        }
    }

    /// Verifies: REQ-CI-490, REQ-CI-641. Technique: scenario (the brief's
    /// partition: measured; never measured with one machine; with five;
    /// larger than the machine; two of five beside each other; a measured
    /// estimate above and below what its machines declare). Oracle:
    /// specification: each comes to its end within the room, none stopped
    /// for room, the too large one refused before any machine started.
    #[test]
    fn tests_measured_and_never_measured_come_to_their_end_within_the_room() {
        let ended = |tests: &[Modelled]| run_by_need(100, tests).expect("held to the room");
        let ran = |ran| Ended { ran, refused: 0 };
        assert_eq!(ended(&[test(Some(40), &[40])]), ran(1), "measured");
        assert_eq!(ended(&[test(None, &[40])]), ran(1), "one machine");
        let five = [16, 16, 16, 16, 16];
        assert_eq!(ended(&[test(None, &five)]), ran(1), "five machines");
        assert_eq!(
            ended(&[test(None, &five), test(None, &five)]),
            ran(2),
            "two of five, which cannot both hold all theirs: one waits before it starts any"
        );
        assert_eq!(
            ended(&[test(None, &[60, 50])]),
            Ended { ran: 0, refused: 1 },
            "more than the room at once: refused before any starts"
        );
        assert_eq!(
            ended(&[
                test(Some(10), &five),
                test(Some(90), &[20]),
                test(Some(150), &[30])
            ]),
            ran(3),
            "estimates too low, too high and above the room"
        );
        assert_eq!(ended(&[test(None, &[])]), ran(1), "no machine at all");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-490, REQ-CI-641. Technique: property over runs
        /// of tests measured and never measured, each declaring its
        /// machines, some beyond them, then starting them one by one.
        /// Oracle: invariant: no test is ever admitted or granted past the
        /// room, none is stopped for room, and every test comes to its end
        /// -- its machines all granted, or refused before any started where
        /// it declared more than the room.
        #[test]
        fn tests_are_never_admitted_over_the_room_nor_stopped_for_it(
            tests in prop::collection::vec(modelled(), 1..8)
        ) {
            let ended = run_by_need(100, &tests)?;
            let larger = tests.iter().filter(|test| test.declares() > 100).count();
            prop_assert_eq!(ended.refused, larger);
            prop_assert_eq!(ended.ran, tests.len() - larger);
        }
    }
}
