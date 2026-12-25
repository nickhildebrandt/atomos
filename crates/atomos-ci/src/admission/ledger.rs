// SPDX-License-Identifier: Apache-2.0

//! The ledger of a run's memory: what each running test is counted to hold,
//! the reservations of its machines, and the requests that wait for room.
//!
//! A test is admitted by its estimate -- the most it held or reserved at
//! once in its last runs ([`super::needs`]) -- where that fits beside the
//! others ([`Ledger::admits`]). Each machine it starts asks for its memory
//! first ([`Ledger::ask`]); the test is then counted at the larger of its
//! estimate and its machines' reservations together, so that what a test
//! declares is the least it is counted at, and its history only ever
//! raises that. A request is granted when that count fits beside
//! everything else counted, oldest request first ([`Ledger::granted`]);
//! until then the machine waits, and so does every later request and every
//! test not yet admitted, so that a large machine is never starved by small
//! ones. While a test waits, it is counted at the larger of its machines'
//! reservations and what its estimate keeps beyond the requests it waits
//! with: the room its estimate kept for the machines it asks for is what
//! it waits for, and the rest -- its own programs, its image builds -- it
//! still holds.
//!
//! Three rules make the waiting end:
//!
//! - **A request larger than the room** is granted where nothing else is
//!   counted -- it runs alone, rather than never.
//! - **Where every running test waits**, none will end to free room ahead
//!   of the oldest request: the oldest that fits is granted past it.
//! - **Where every running test waits and no request fits**, nothing will
//!   ever free room: the requests of the test admitted last that holds a
//!   reservation are refused ([`Ledger::refused`]), so that the test fails
//!   saying why and gives its machines' memory back, rather than every
//!   test waiting for ever. That happens only where a test that holds the
//!   memory of a machine asks for another's -- `atomos test` asks for all
//!   of a boot's at once, but a harness's test starts its machines one by
//!   one, and holds up to three at once (atomos-cli's
//!   `qemu::routed::a_router_serves_its_network_to_a_machine_on_it`) --
//!   and the estimates were too low; the most a refused test asked for is
//!   kept for its history, and the next run admits it by that.

use std::collections::{BTreeMap, VecDeque};

/// A test's account: its order of admission in the run.
pub type Account = usize;

/// A request's ticket: its order among the run's requests.
pub type Ticket = u64;

/// What a running test is counted to hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Held {
    /// Its estimate, in mebibytes.
    estimate: u64,
    /// Its machines' reservations granted, in mebibytes.
    reserved: u64,
    /// The most it had reserved at once.
    most: u64,
}

/// A machine's request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Request {
    ticket: Ticket,
    account: Account,
    mebibytes: u64,
}

/// The memory a run of acceptance tests holds, against its room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ledger {
    /// The room, in mebibytes.
    room: u64,
    /// The running tests.
    held: BTreeMap<Account, Held>,
    /// The granted reservations: their account and their mebibytes.
    granted: BTreeMap<Ticket, (Account, u64)>,
    /// The requests waiting, the oldest first.
    waiting: VecDeque<Request>,
}

impl Ledger {
    /// The ledger of `room` mebibytes, nothing held.
    #[must_use]
    pub fn new(room: u64) -> Self {
        Self {
            room,
            held: BTreeMap::new(),
            granted: BTreeMap::new(),
            waiting: VecDeque::new(),
        }
    }

    /// The room, in mebibytes.
    #[must_use]
    pub fn room(&self) -> u64 {
        self.room
    }

    /// What `account`'s requests waiting ask for together, in mebibytes.
    fn asking(&self, account: Account) -> u64 {
        self.waiting
            .iter()
            .filter(|request| request.account == account)
            .map(|request| request.mebibytes)
            .fold(0, u64::saturating_add)
    }

    /// Whether `account` has a request waiting.
    fn waits(&self, account: Account) -> bool {
        self.waiting
            .iter()
            .any(|request| request.account == account)
    }

    /// Whether every running test waits: then none will end to free room.
    fn all_wait(&self) -> bool {
        self.held.keys().all(|account| self.waits(*account))
    }

    /// What a test of `held` is counted at while it asks for `asking`: the
    /// larger of its estimate and its reservations where it asks for
    /// nothing, of its reservations and what its estimate keeps beyond
    /// what it asks for where it waits.
    fn count(held: Held, asking: u64) -> u64 {
        if asking == 0 {
            held.estimate.max(held.reserved)
        } else {
            held.reserved.max(held.estimate.saturating_sub(asking))
        }
    }

    /// What `account` is counted at.
    fn counted(&self, account: Account) -> u64 {
        self.held
            .get(&account)
            .map_or(0, |held| Self::count(*held, self.asking(account)))
    }

    /// What every running test is counted at together.
    fn counted_all(&self) -> u64 {
        self.held
            .keys()
            .map(|account| self.counted(*account))
            .fold(0, u64::saturating_add)
    }

    /// Whether a test of `estimate` is admitted now: where no request
    /// waits, and it fits beside the running tests -- or none runs, so
    /// that one larger than the room runs alone.
    #[must_use]
    pub fn admits(&self, estimate: u64) -> bool {
        self.waiting.is_empty()
            && (self.held.is_empty() || self.counted_all().saturating_add(estimate) <= self.room)
    }

    /// A test admitted under `account` at `estimate`.
    pub fn admit(&mut self, account: Account, estimate: u64) {
        self.held.insert(
            account,
            Held {
                estimate,
                reserved: 0,
                most: 0,
            },
        );
    }

    /// A machine of `account` asks for `mebibytes` under `ticket`: it waits
    /// until [`Ledger::granted`] grants it. False, and nothing asked, where
    /// no test of `account` runs.
    pub fn ask(&mut self, account: Account, ticket: Ticket, mebibytes: u64) -> bool {
        let runs = self.held.contains_key(&account);
        if runs {
            self.waiting.push_back(Request {
                ticket,
                account,
                mebibytes,
            });
        }
        runs
    }

    /// Whether `request` fits: its test, counted as though it were
    /// granted, beside everything else counted -- or nothing else is.
    fn fits(&self, request: Request) -> bool {
        // Every request waiting is of a test that runs ([`Ledger::ask`],
        // [`Ledger::end`]).
        let held = self.held.get(&request.account).copied().unwrap_or_default();
        let others = self
            .counted_all()
            .saturating_sub(self.counted(request.account));
        let granted = Held {
            reserved: held.reserved.saturating_add(request.mebibytes),
            ..held
        };
        let asking = self
            .asking(request.account)
            .saturating_sub(request.mebibytes);
        others == 0 || others.saturating_add(Self::count(granted, asking)) <= self.room
    }

    /// The requests granted now, the oldest first, as many as fit in
    /// order: the first that does not fit holds every later one, but where
    /// every running test waits, when the oldest that fits is granted.
    pub fn granted(&mut self) -> Vec<Ticket> {
        let mut granted = Vec::new();
        loop {
            let next = match self.waiting.front() {
                Some(oldest) if self.fits(*oldest) => Some(0),
                Some(_) if self.all_wait() => {
                    self.waiting.iter().position(|request| self.fits(*request))
                }
                _ => None,
            };
            let Some(request) = next.and_then(|next| self.waiting.remove(next)) else {
                return granted;
            };
            let held = self.held.get(&request.account).copied().unwrap_or_default();
            let reserved = held.reserved.saturating_add(request.mebibytes);
            self.granted
                .insert(request.ticket, (request.account, request.mebibytes));
            self.held.insert(
                request.account,
                Held {
                    reserved,
                    most: held.most.max(reserved),
                    ..held
                },
            );
            granted.push(request.ticket);
        }
    }

    /// Whether the run is stuck: every running test waits, and no request
    /// fits -- nothing will ever free room.
    #[must_use]
    pub fn stuck(&self) -> bool {
        !self.waiting.is_empty()
            && self.all_wait()
            && !self.waiting.iter().any(|request| self.fits(*request))
    }

    /// The requests waiting, the oldest first.
    #[must_use]
    pub fn waiting(&self) -> Vec<Ticket> {
        self.waiting.iter().map(|request| request.ticket).collect()
    }

    /// The requests refused now, where the run is [stuck](Ledger::stuck):
    /// those of the test admitted last that holds a reservation, which its
    /// end gives back. The most it asked for at once is kept as the most it
    /// held. None where the run is not stuck. (Where no test holds a
    /// reservation, a request always fits: the tests were admitted within
    /// the room, and a test that asks for more than its estimate keeps
    /// none of it while it waits.)
    pub fn refused(&mut self) -> Vec<Ticket> {
        let holding = self
            .held
            .iter()
            .rev()
            .find(|(_, held)| held.reserved > 0)
            .map(|(account, _)| *account);
        let Some(last) = holding.filter(|_| self.stuck()) else {
            return Vec::new();
        };
        let asked = self.asking(last);
        self.held
            .entry(last)
            .and_modify(|held| held.most = held.most.max(held.reserved.saturating_add(asked)));
        let (refused, kept): (VecDeque<Request>, VecDeque<Request>) = self
            .waiting
            .iter()
            .partition(|request| request.account == last);
        self.waiting = kept;
        refused.into_iter().map(|request| request.ticket).collect()
    }

    /// The machine of `ticket` ended, or its request was given up before it
    /// was granted: its memory given back, or its request taken away.
    pub fn release(&mut self, ticket: Ticket) {
        if let Some((account, mebibytes)) = self.granted.remove(&ticket)
            && let Some(held) = self.held.get_mut(&account)
        {
            held.reserved = held.reserved.saturating_sub(mebibytes);
        }
        self.waiting.retain(|request| request.ticket != ticket);
    }

    /// The test of `account` ended: what it held given back, its requests
    /// taken away. The most it had reserved at once, in mebibytes.
    pub fn end(&mut self, account: Account) -> u64 {
        self.waiting.retain(|request| request.account != account);
        self.granted.retain(|_, (owner, _)| *owner != account);
        self.held.remove(&account).map_or(0, |held| held.most)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::*;

    use super::{Ledger, Ticket};

    /// A gibibyte, in mebibytes.
    const GIB: u64 = 1024;

    /// No request.
    const NONE: Vec<Ticket> = Vec::new();

    /// What `ledger`'s granted reservations hold together: the machines'
    /// memory.
    fn reserved(ledger: &Ledger) -> u64 {
        ledger
            .granted
            .values()
            .map(|(_, mebibytes)| mebibytes)
            .sum()
    }

    /// How many tests `ledger` counts as running.
    fn running(ledger: &Ledger) -> usize {
        ledger.held.len()
    }

    /// Verifies: REQ-CI-641. Technique: scenario (the fault of
    /// atomos-build17, 2026-12-24, 24 reds). Oracle: specification: what
    /// the machines are given never exceeds the room.
    #[test]
    fn the_fault_of_the_plane_floor_s_run_is_held_to_the_room_where_history_let_it_overflow() {
        // The run's numbers, the scenario's premise: 241.9 GiB of room,
        // every test of a plane machine admitted at ten gibibytes, never
        // measured since the floor grew -- twenty-one at once, as the run
        // started them -- each booting its plane machine in 16 GiB and a
        // prober in one and a half, which `atomos test` reserves in one
        // request: more than the room together.
        let room = 247_706;
        let boot = 16 * GIB + 1536;
        // Admitted by reservation, the same tests' machines are granted
        // only as far as the room holds them.
        let mut ledger = Ledger::new(room);
        for account in 0..21 {
            assert!(
                ledger.admits(10 * GIB),
                "test {account} is admitted as before"
            );
            ledger.admit(account, 10 * GIB);
        }
        for (account, ticket) in (0..21).zip(0..) {
            assert!(ledger.ask(account, ticket, boot));
        }
        let granted = ledger.granted();
        assert!(reserved(&ledger) <= room, "{} of {room}", reserved(&ledger));
        assert_eq!(
            granted.len(),
            13,
            "as many boots as the room holds, and no more: 13 of 17.5 GiB"
        );
        assert!(ledger.counted_all() <= room);
        // Each test that ends lets the next start its machines.
        let mut ended = 0;
        while running(&ledger) > 0 {
            ledger.end(ended);
            ended += 1;
            ledger.granted();
            assert!(reserved(&ledger) <= room);
        }
    }

    /// Verifies: REQ-CI-641, REQ-CI-642. Technique: boundary (an estimate
    /// planted below what the machines are given). Oracle: specification:
    /// a history too low does not overbook, and the most reserved is kept.
    #[test]
    fn a_planted_history_that_is_too_low_does_not_overbook() {
        let mut ledger = Ledger::new(40 * GIB);
        for account in 0..4 {
            assert!(ledger.admits(GIB));
            ledger.admit(account, GIB);
        }
        for (account, ticket) in (0..4).zip(0..) {
            assert!(ledger.ask(account, ticket, 16 * GIB));
        }
        assert_eq!(ledger.granted(), vec![0, 1], "two fit in forty");
        assert_eq!(reserved(&ledger), 32 * GIB);
        assert!(
            !ledger.admits(GIB),
            "no test is admitted past a waiting machine"
        );
        assert_eq!(
            ledger.end(0),
            16 * GIB,
            "the most it reserved, for its history"
        );
        assert_eq!(ledger.granted(), vec![2]);
        assert_eq!(reserved(&ledger), 32 * GIB);
    }

    /// Verifies: REQ-CI-641. Technique: boundary. Oracle: specification: a
    /// test larger than the room runs alone, and nothing beside it.
    #[test]
    fn a_test_larger_than_the_machine_runs_alone() {
        let mut ledger = Ledger::new(8 * GIB);
        ledger.admit(0, 2 * GIB);
        ledger.admit(1, 2 * GIB);
        ledger.ask(1, 10, 16 * GIB);
        assert_eq!(ledger.granted(), NONE, "test 0 still holds its estimate");
        assert_eq!(ledger.end(0), 0);
        assert_eq!(ledger.granted(), vec![10], "alone, it is granted");
        assert!(!ledger.admits(GIB), "nothing is admitted beside it");
        ledger.release(10);
        assert!(!ledger.admits(7 * GIB), "its estimate is still its own");
        assert!(ledger.admits(6 * GIB));
        assert_eq!(ledger.end(1), 16 * GIB);
        assert!(ledger.admits(64 * GIB), "a run of none admits any one");
    }

    /// Verifies: REQ-CI-641. Technique: state transition. Oracle:
    /// specification: waiting ends when room frees.
    #[test]
    fn waiting_ends_when_room_frees() {
        let mut ledger = Ledger::new(100);
        ledger.admit(0, 10);
        ledger.admit(1, 10);
        ledger.ask(0, 1, 60);
        assert_eq!(ledger.granted(), vec![1]);
        ledger.ask(1, 2, 60);
        assert_eq!(
            ledger.granted(),
            NONE,
            "sixty beside sixty is more than the room"
        );
        assert_eq!(
            ledger.refused(),
            NONE,
            "test 0 runs, and will free its room"
        );
        ledger.release(1);
        assert_eq!(
            ledger.granted(),
            vec![2],
            "the machine that ended made room"
        );
        assert_eq!(ledger.counted_all(), 70, "test 0 at its estimate again");
    }

    /// Verifies: REQ-CI-641, REQ-CI-642. Technique: state transition.
    /// Oracle: specification: where every test waits and nothing fits,
    /// the test admitted last that holds a reservation is refused, the
    /// most it asked for kept, and the others go on.
    #[test]
    fn where_every_test_waits_and_nothing_fits_the_last_admitted_is_refused() {
        let mut ledger = Ledger::new(100);
        ledger.admit(0, 10);
        ledger.admit(1, 10);
        ledger.ask(0, 1, 50);
        ledger.ask(1, 2, 40);
        assert_eq!(ledger.granted(), vec![1, 2]);
        ledger.ask(0, 3, 30);
        ledger.ask(1, 4, 30);
        assert_eq!(ledger.granted(), NONE);
        assert!(ledger.stuck());
        assert_eq!(ledger.waiting(), vec![3, 4]);
        assert_eq!(ledger.refused(), vec![4]);
        assert_eq!(ledger.refused(), NONE, "test 1 no longer waits");
        assert_eq!(ledger.end(1), 70, "the most it asked for, for its history");
        assert_eq!(ledger.granted(), vec![3]);
    }

    /// Verifies: REQ-CI-641. Technique: state transition. Oracle:
    /// specification: a test that waits still holds what its estimate
    /// keeps beyond its requests, and where every test waits, the oldest
    /// request that fits is granted past the one that does not.
    #[test]
    fn a_waiting_test_keeps_the_rest_of_its_estimate_and_the_first_that_fits_goes_on() {
        let mut ledger = Ledger::new(100);
        ledger.admit(0, 10);
        ledger.admit(1, 50);
        ledger.ask(0, 1, 40);
        assert_eq!(ledger.granted(), vec![1]);
        ledger.ask(0, 2, 20);
        assert_eq!(
            ledger.granted(),
            NONE,
            "sixty beside fifty is more than the room"
        );
        ledger.ask(1, 3, 20);
        assert_eq!(
            ledger.counted_all(),
            70,
            "forty reserved, and thirty kept beyond twenty"
        );
        assert_eq!(
            ledger.granted(),
            vec![2],
            "every test waits, and test 0's fits"
        );
        assert_eq!(
            ledger.granted(),
            NONE,
            "test 0 runs, and will free its room"
        );
        assert!(!ledger.stuck());
    }

    /// Verifies: REQ-CI-641. Technique: scenario (the plane floor's
    /// tests, each asking for its plane machine and then its prober as it
    /// boots them). Oracle: specification: no test is refused, the room
    /// is never exceeded, and every machine is granted in the end.
    #[test]
    fn machines_asked_one_by_one_as_their_tests_boot_never_strand_the_run() {
        let room = 247_706;
        let mut ledger = Ledger::new(room);
        for account in 0..21 {
            assert!(ledger.admits(10 * GIB));
            ledger.admit(account, 10 * GIB);
        }
        let (mut planes, mut probers) = (BTreeMap::new(), BTreeMap::new());
        let mut fresh = Vec::new();
        for (account, ticket) in (0..21).zip(0..) {
            assert!(ledger.ask(account, ticket, 16 * GIB));
            planes.insert(ticket, account);
            fresh.extend(ledger.granted());
        }
        let (mut next, mut ended) = (100, 0);
        while running(&ledger) > 0 {
            assert!(!ledger.stuck(), "{ledger:?}");
            assert_eq!(ledger.refused(), NONE);
            assert!(reserved(&ledger) <= room, "{} of {room}", reserved(&ledger));
            let ticket = fresh.pop().expect("a machine granted while tests run");
            if let Some(account) = planes.remove(&ticket) {
                assert!(ledger.ask(account, next, GIB));
                probers.insert(next, account);
                next += 1;
            } else {
                ledger.end(probers.remove(&ticket).expect("a prober"));
                ended += 1;
            }
            fresh.extend(ledger.granted());
        }
        assert_eq!(ended, 21);
    }

    /// Verifies: REQ-CI-641. Technique: state transition. Oracle:
    /// specification: a request given up waits no more, and one of a test
    /// that ended is never granted.
    #[test]
    fn a_request_given_up_or_of_a_test_that_ended_is_never_granted() {
        let mut ledger = Ledger::new(100);
        ledger.admit(0, 90);
        ledger.admit(1, 10);
        ledger.ask(1, 1, 50);
        assert_eq!(ledger.granted(), NONE);
        ledger.release(1);
        assert!(ledger.admits(0), "nothing waits");
        assert!(ledger.ask(1, 2, 50));
        ledger.end(1);
        assert_eq!(ledger.granted(), NONE);
        assert!(ledger.admits(10));
        assert!(!ledger.ask(7, 3, 5), "no test of that account runs");
        assert!(ledger.admits(10), "and nothing of it waits");
        assert_eq!(ledger.room(), 100);
    }

    /// One step of a run, as [`a_run_never_counts_more_than_its_room`]
    /// takes them.
    #[derive(Debug, Clone)]
    enum Step {
        Admit(u64),
        Ask(usize, u64),
        Release(u64),
        End(usize),
    }

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            (1..64_u64).prop_map(Step::Admit),
            (0..8_usize, 1..64_u64).prop_map(|(account, mebibytes)| Step::Ask(account, mebibytes)),
            (0..32_u64).prop_map(Step::Release),
            (0..8_usize).prop_map(Step::End),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-641. Technique: property over arbitrary runs.
        /// Oracle: invariant: the machines' memory is within the room, but
        /// where one test holds all of it alone; a test is counted at
        /// least at what it reserved.
        #[test]
        fn a_run_never_counts_more_than_its_room(steps in prop::collection::vec(step(), 1..80)) {
            let room = 100;
            let mut ledger = Ledger::new(room);
            let (mut accounts, mut tickets) = (0, 0);
            for step in steps {
                match step {
                    Step::Admit(estimate) => {
                        if ledger.admits(estimate) {
                            ledger.admit(accounts, estimate);
                            accounts += 1;
                        }
                    }
                    Step::Ask(account, mebibytes) => {
                        prop_assert_eq!(
                            ledger.ask(account, tickets, mebibytes),
                            ledger.held.contains_key(&account)
                        );
                        tickets += 1;
                    }
                    Step::Release(ticket) => ledger.release(ticket),
                    Step::End(account) => {
                        ledger.end(account);
                    }
                }
                ledger.granted();
                ledger.refused();
                let holders = ledger
                    .granted
                    .values()
                    .map(|(account, _)| *account)
                    .collect::<std::collections::BTreeSet<_>>();
                prop_assert!(reserved(&ledger) <= room || holders.len() == 1);
                for (account, held) in &ledger.held {
                    prop_assert!(ledger.counted(*account) >= held.reserved);
                }
            }
        }
    }
}
