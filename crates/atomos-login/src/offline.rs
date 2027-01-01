// SPDX-License-Identifier: Apache-2.0

//! The login daemon's tries at the TPM under its dictionary-attack
//! protection (REQ-VAULT-356; D-20261230-0240-6 and D-20261230-0939 as
//! amended 2026-12-30 and 2026-12-31): every opening of a person's record
//! with a password -- the one PAM took, and a password before, which
//! nothing online vetted --, each weighed three times before the TPM sees
//! it, all under one lock.
//!
//! **The machine's gate** ([`gate`]): a try goes to the TPM only while its
//! own count of failures, `TPM_PT_LOCKOUT_COUNTER`, stands below the gate.
//! Where the TPM's lockout authorization is set (`lockoutAuthSet`, as the
//! device's setup sets it, 05-setupdeviceact2), the gate is the TPM's
//! `maxTries` less a reserve of four ([`RESERVE`]) -- 28 of the 32 atomos
//! sets --, at least one: room for one person's wrong tries alone without
//! holding the others, the four left for what no gate meters (a start after
//! a power cut, which the TPM counts as a failure where its recovery time
//! is not nought). Where the lockout authorization is clear -- a TPM
//! another system holds, on which setup sets nothing (D-20261230-2334) --,
//! the gate stays at four ([`UNSET_GATE`]): whoever starts another system
//! on the machine resets the TPM's count with the empty authorization, so
//! each such start buys the gate's tries anew, and four is what it buys.
//! Either way the gate is never past one less than the TPM's own lockout,
//! so that no try of the daemon's is the one that locks it out: a lockout
//! shuts every object under the protection, another system's among them.
//!
//! **Each person's own wait**: every try is charged to its person's line of
//! the one throttle (decision 0270's figures: five free, then 30 s doubling
//! to an hour; [`atomos_password_policy::throttle`]) before the TPM is
//! asked, and the TPM is not asked while the person's wait runs, however
//! far its count stands below the gate. The line is the daemon's tries'
//! own, in a file of its own beside the sign-ins' ([`OFFLINE`]): a sign-in
//! PAM judged right ends the sign-ins' run, never this one, so the five
//! free tries do not come back at every sign-in (attack-r46, (iii)). A try
//! that opens the record, or that the TPM answered it did not make -- in
//! its lockout, busy, the record another TPM's --, is given back whole --
//! its last second among it --; a wrong one stays, as does every answer
//! that may have followed a count, and only a day without one forgets the
//! run.
//!
//! **One lock** ([`Offline`]): the TPM's figures read and the ledger
//! forgiven by them, the person's wait and share asked, the try charged,
//! made and settled under one lock of the daemon's, so that two tries at
//! once never both go at the last place below the gate, nor read a count
//! the other's try has not yet settled.
//!
//! **Each person's share of the TPM's count** ([`SHARE`]): beside the
//! line, the same file keeps every failure a person put into the TPM's
//! count and has not yet seen it forgive (`Throttle::open_with_ledger`),
//! charged with the try and given back with it; and a person's try is
//! held while five of theirs stand there unforgiven, whatever their wait
//! says. A rise of the count the ledger did not charge -- a start after a
//! power cut, another system's tries -- is entered as nobody's, in its
//! place among the persons' failures. Only the TPM's own healing forgives:
//! at each read of its figures, a fall of its count since the last read
//! forgives so many failures, the oldest first, whoever's they are, a
//! cut's in its turn; no wall clock, start, success or day forgives one.
//!
//! **What it holds, in figures** (decision 0270, its throttle paragraph):
//! one person's wrong tries, at any pace, across any starts of the machine
//! and any time off, bring the TPM's count to five at most above the
//! cuts' failures it has not yet healed -- far below the gate of 28 --:
//! one person's wrong tries hold that person alone, whether the TPM runs
//! through their waits or forgives nothing between them, and the cuts'
//! failures heal in their turn, never behind a person's. Several persons'
//! tries bring it to five each; six persons with five each reach the
//! gate, and there every person waits for the TPM. Across starts this
//! holds where the file outlives them (`atomos_config::state::ATTEMPTS`,
//! kept once the daemon runs as a unit of its own, roadmap M22.16): until
//! then every start begins with no file, as an older copy put back does,
//! and the ledger holds within one start only. An older copy of the file
//! put back -- a backup, a rollback -- gives a person their share back,
//! and nothing past the gate, which reads the TPM's count itself.

use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use atomos_cryptography::tpm::Lockout;
use atomos_password_policy::throttle::{Place, Throttle, Unkept, Unread};

use crate::store_key::{Error, Sealer};

/// The tries the gate keeps below the TPM's `maxTries` where its lockout
/// authorization is set: four, for the starts after a power cut the TPM
/// counts as failures -- one each -- and the wraps of a record left stale
/// by an older copy of a password, which no gate of this daemon meters
/// (D-20261230-0939). Cuts are not bounded by it: 28 cuts in a row bring
/// the count to the gate alone, and the TPM forgives them only as it runs.
pub const RESERVE: u32 = 4;

/// The gate where the TPM's lockout authorization is clear: four, as the
/// coordinator's ruling of 2026-12-31 12:00 on simpler-r55 T3 (b) sets it
/// (D-20261230-0939 as amended).
pub const UNSET_GATE: u32 = 4;

/// Each person's share of the TPM's count: the failures of theirs it may
/// hold unforgiven before their next try is held, five (the coordinator's
/// ruling of 2026-12-31 on personledger: a fixed five, beside the gate, no
/// setting). As many as the free tries of a person's wait, so that the
/// share holds no try the wait lets go free; one person's tries alone
/// bring the TPM's count no more than five above the cuts' failures it has
/// not yet healed, across every start of the machine, and five persons'
/// together stay below the gate of 28 too.
pub const SHARE: u32 = 5;

/// The name of the file of the daemon's tries at the TPM -- each person's
/// line and the ledger of their failures --, beside the sign-ins' in the
/// daemon's place of attempts (`atomos_config::state::ATTEMPTS`).
pub const OFFLINE: &str = "offline";

/// The count of failures at which the TPM, as `lockout` says it stands,
/// takes no more try of the daemon's: its `maxTries` less [`RESERVE`],
/// at least one, where its lockout authorization is set; [`UNSET_GATE`]
/// where it is clear; and never past one less than its `maxTries`, so that
/// no try of the daemon's is the one that locks it out -- a TPM that locks
/// out at one, or counts nothing, takes none.
#[must_use]
pub fn gate(lockout: &Lockout) -> u32 {
    let gate = if lockout.authorization_set {
        lockout.max_tries.saturating_sub(RESERVE).max(1)
    } else {
        UNSET_GATE
    };
    gate.min(lockout.max_tries.saturating_sub(1))
}

/// How long until a try may go to the TPM, at the latest, as its
/// protection stands in `lockout`: none where one may now. "At the
/// latest": the TPM starts its interval again at each failure and at each
/// start, and tells nobody how much of it has run; so one interval for each
/// failure at or past the [`gate`].
#[must_use]
pub fn offline_wait(lockout: &Lockout) -> Option<Duration> {
    let gate = gate(lockout);
    (lockout.counter >= gate).then(|| {
        lockout
            .interval
            .saturating_mul((lockout.counter - gate).saturating_add(1))
    })
}

/// How long until the TPM, as its protection stands in `lockout`, has
/// forgiven one of the failures a person's share holds, the oldest of them
/// the `after`th on the ledger: an interval for each failure forgiven until
/// then -- a cut's, nobody's, among them --, while the TPM runs and no
/// failure begins its interval again.
#[must_use]
pub fn share_wait(lockout: &Lockout, after: u32) -> Duration {
    lockout.interval.saturating_mul(after)
}

/// Whole seconds of `wait`, a part counted as one.
fn whole_seconds(wait: Duration) -> u64 {
    wait.as_secs()
        .saturating_add(u64::from(wait.subsec_nanos() > 0))
}

/// Why a try was not made: the person's own wait, the seconds it runs
/// still; their share of the TPM's count used up, the seconds until the
/// TPM has forgiven one of theirs; or the machine's gate, the TPM's
/// figures as they were read -- or several.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    /// The seconds the person's own wait runs still, where it runs.
    pub person: Option<u64>,
    /// The seconds until the TPM, healing as it runs, has forgiven one of
    /// the person's failures, where [`SHARE`] of them stand unforgiven
    /// ([`share_wait`]).
    pub share: Option<u64>,
    /// The TPM's figures, where its count stands at or past the gate.
    pub machine: Option<Lockout>,
}

impl Held {
    /// The seconds until the next try may go to the TPM, at the latest
    /// while the TPM runs and -- for the share -- no other failure begins
    /// its interval again: the longest of the person's wait, their share's
    /// and the gate's, whole seconds, a part counted as one.
    #[must_use]
    pub fn seconds(&self) -> u64 {
        let machine = self
            .machine
            .as_ref()
            .and_then(offline_wait)
            .map_or(0, whole_seconds);
        self.person
            .unwrap_or(0)
            .max(self.share.unwrap_or(0))
            .max(machine)
    }
}

/// What came of a try: held before the TPM was asked, or the TPM's
/// answer.
#[derive(Debug)]
pub enum Tried<T> {
    /// Not made, and why.
    Held(Held),
    /// Made: what the TPM answered.
    Asked(Result<T, atomos_tpm::Error>),
}

/// The daemon's tries at the TPM: every person's line of them and the
/// ledger of their failures, under the one lock.
#[derive(Debug)]
pub struct Offline {
    /// Each person's line and the ledger, kept in [`OFFLINE`]; its lock the
    /// one lock of the tries.
    lines: Mutex<Throttle>,
    /// The tries given back whose line could not be written, by account,
    /// until the daemon says them ([`Self::unsettled`]).
    unsettled: Mutex<Vec<(String, Unkept)>>,
}

impl Offline {
    /// The tries kept in the file at `path`, as of `now`, each person's
    /// line with the ledger beside them (`Throttle::open_with_ledger`), and
    /// how the file read where it did not, for the journal.
    #[must_use]
    pub fn open(path: &Path, now: u64) -> (Self, Option<Unread>) {
        let (lines, unread) = Throttle::open_with_ledger(path, now);
        let offline = Self {
            lines: Mutex::new(lines),
            unsettled: Mutex::new(Vec::new()),
        };
        (offline, unread)
    }

    /// The tries given back since this was last asked whose line could not
    /// be written, each with its account: given back while the daemon runs
    /// and charged again after a restart, as the file still holds them --
    /// the side that fails closed --, for the daemon to say, as it says a
    /// sign-in's verdict it could not keep.
    #[must_use]
    pub fn unsettled(&self) -> Vec<(String, Unkept)> {
        std::mem::take(
            &mut *self
                .unsettled
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// What would hold a try of `account`'s at `now`, as the TPM `sealer`
    /// says its figures now, read under the one lock: none where it would
    /// go to the TPM. Asked before a person is asked for a password
    /// before, so that they are asked it only where it can be tried.
    ///
    /// # Errors
    ///
    /// [`Error::Tpm`] where the TPM's figures cannot be read.
    pub fn held(
        &self,
        sealer: &dyn Sealer,
        account: &str,
        now: u64,
    ) -> Result<Option<Held>, Error> {
        let mut lines = self.lines.lock().unwrap_or_else(PoisonError::into_inner);
        let lockout = read(&mut lines, sealer)?;
        let held = Held {
            person: lines.waits(account, now),
            share: share_held(&lines, account, &lockout),
            machine: offline_wait(&lockout).is_some().then_some(lockout),
        };
        let any = held.person.is_some() || held.share.is_some() || held.machine.is_some();
        Ok(any.then_some(held))
    }

    /// `opening` -- one opening of a record of `account`'s with a password
    /// -- made at `now`, the TPM `sealer`, where neither the person's wait,
    /// nor their share of the TPM's count, nor the machine's gate holds it:
    /// charged to the person's line and the ledger before it is made, given
    /// back whole where the TPM's answer says it counted nothing -- it
    /// opened the record, or did not do the command: in its lockout, busy,
    /// the object another TPM's, or no TPM reached --, and kept otherwise.
    /// The figures read -- the ledger forgiven by the TPM's healing since
    /// the last read --, the person's wait and share asked, the try charged,
    /// made and settled under the one lock -- the derivation of the
    /// password's authorization among it, so that two persons' tries at
    /// once are made one after the other.
    ///
    /// # Errors
    ///
    /// [`Error::Tpm`] where the TPM's figures cannot be read, and
    /// [`Error::Uncounted`] where the try could not be charged -- it is
    /// not made.
    pub fn tried<T>(
        &self,
        sealer: &dyn Sealer,
        account: &str,
        now: u64,
        opening: impl FnOnce() -> Result<T, atomos_tpm::Error>,
    ) -> Result<Tried<T>, Error> {
        let mut lines = self.lines.lock().unwrap_or_else(PoisonError::into_inner);
        let lockout = read(&mut lines, sealer)?;
        let share = share_held(&lines, account, &lockout);
        if offline_wait(&lockout).is_some() || share.is_some() {
            return Ok(Tried::Held(Held {
                person: lines.waits(account, now),
                share,
                machine: offline_wait(&lockout).is_some().then_some(lockout),
            }));
        }
        let before = lines.run(account);
        // The person's wait, asked as the try is charged: one answer.
        if let Place::Waits(seconds) = lines.begin(account, now).map_err(Error::Uncounted)? {
            return Ok(Tried::Held(Held {
                person: Some(seconds),
                share: None,
                machine: None,
            }));
        }
        let answer = opening();
        if uncounted(&answer)
            && let Err(unkept) = lines.restore(account, before)
        {
            // Given back in memory, still charged on the disk, and so
            // again after a restart: said, by the daemon.
            self.unsettled
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((account.to_owned(), unkept));
        }
        Ok(Tried::Asked(answer))
    }

    /// Whether the one lock is held now: for a test that holds a try at
    /// the TPM.
    #[cfg(test)]
    pub(crate) fn busy(&self) -> bool {
        self.lines.try_lock().is_err()
    }
}

/// The TPM's figures, read through its one read, and the ledger of `lines`
/// forgiven by what its count fell since the last.
fn read(lines: &mut Throttle, sealer: &dyn Sealer) -> Result<Lockout, Error> {
    let lockout = sealer.lockout()?;
    lines.counted(lockout.counter);
    Ok(lockout)
}

/// The seconds until `account`'s next try may go as far as their share of
/// the TPM's count, as `lines` and the TPM's figures `lockout` stand:
/// none where fewer than [`SHARE`] of their failures stand unforgiven.
fn share_held(lines: &Throttle, account: &str, lockout: &Lockout) -> Option<u64> {
    let after = lines
        .forgiven_after(account)
        .filter(|_| lines.owed(account) >= SHARE)?;
    Some(whole_seconds(share_wait(lockout, after)))
}

/// Whether the TPM's answer to a try, `answer`, says it counted nothing:
/// it opened the record, or did not do the command -- in its lockout, busy,
/// the object another TPM's, or no TPM reached. A wrong password, and every
/// other answer -- a refusal in the stack's words, which may have come
/// after the TPM counted one, a failure before or after the TPM's part --,
/// stays charged: the side that fails closed.
fn uncounted<T>(answer: &Result<T, atomos_tpm::Error>) -> bool {
    use atomos_cryptography::tpm::Error as Answered;
    match answer {
        Ok(_) => true,
        Err(atomos_tpm::Error::Tpm(answered)) => matches!(
            answered,
            Answered::LockedOut(_)
                | Answered::Foreign(_)
                | Answered::Busy { .. }
                | Answered::Unreached { .. }
        ),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::time::Duration;

    use atomos_cryptography::tpm::Lockout;
    use atomos_password_policy::throttle::{FIRST_WAIT, LONGEST_WAIT, Throttle};
    use atomos_secret::{Key, SecretString};
    use proptest::prelude::*;

    use super::{
        Held, OFFLINE, Offline, RESERVE, SHARE, Tried, UNSET_GATE, gate, offline_wait, share_wait,
    };
    use crate::store_key::{Error, Sealer};

    /// The second the tests begin at.
    const NOW: u64 = 1_800_000_000;

    /// The figures of a TPM whose protection is `max_tries` tries, one
    /// forgiven each `interval` seconds, its lockout's authorization set or
    /// not, at `counter` failures.
    fn tpm(counter: u32, max_tries: u32, interval: u64, authorization_set: bool) -> Lockout {
        Lockout {
            counter,
            max_tries,
            interval: Duration::from_secs(interval),
            authorization_set,
            orderly: true,
        }
    }

    /// atomos's own figures (05-setupdeviceact2): 32 tries, one forgiven
    /// every 900 s, the lockout's authorization set.
    fn atomos_s(counter: u32) -> Lockout {
        tpm(counter, 32, 900, true)
    }

    /// Verifies: REQ-VAULT-356. Technique: decision table, boundary.
    /// Oracle: the coordinator's rulings (D-20261230-0939 as amended
    /// 2026-12-30 20:10 and 2026-12-31 12:00: 28 of 32 where the lockout
    /// authorization is set, four where it is clear) and storekey's bound,
    /// one below the TPM's own lockout.
    ///
    /// | lockout authorization | maxTries | counter | held | wait          |
    /// |-----------------------|----------|---------|------|---------------|
    /// | set                   | 32       | 0, 27   | no   |               |
    /// | set                   | 32       | 28, 31  | yes  | 1, 4 intervals|
    /// | clear                 | 32       | 3       | no   |               |
    /// | clear                 | 32       | 4       | yes  | 1 interval    |
    /// | set                   | 5, 4     | 0       | no   |               |
    /// | set                   | 5, 4     | 1       | yes  |               |
    /// | clear (as found)      | 3        | 1 / 2   | no / yes |           |
    /// | either                | 1, 0     | 0       | yes  |               |
    #[test]
    fn the_gate_is_the_tpm_s_tries_less_four_where_its_lockout_is_held_and_four_where_not() {
        let quarter = atomos_s(0).interval;
        assert_eq!(gate(&atomos_s(0)), 28);
        assert_eq!(RESERVE, 4);
        for (counter, wait) in [
            (0, None),
            (27, None),
            (28, Some(quarter)),
            (31, Some(quarter * 4)),
        ] {
            assert_eq!(offline_wait(&atomos_s(counter)), wait, "{counter}");
        }
        let clear = |counter| tpm(counter, 32, 900, false);
        assert_eq!(gate(&clear(0)), UNSET_GATE);
        assert_eq!(offline_wait(&clear(3)), None);
        assert_eq!(offline_wait(&clear(4)), Some(quarter));
        for max_tries in [5, 4] {
            let small = |counter| tpm(counter, max_tries, 60, true);
            assert_eq!(gate(&small(0)), 1, "{max_tries}");
            assert_eq!(offline_wait(&small(0)), None);
            assert_eq!(offline_wait(&small(1)), Some(small(1).interval));
        }
        // The reference's figures as swtpm reports them found: three tries,
        // 1000 s, the lockout authorization empty -- held one below its
        // own lockout, which comes before the gate of four.
        let found = |counter| tpm(counter, 3, 1000, false);
        assert_eq!(gate(&found(0)), 2);
        assert_eq!(offline_wait(&found(1)), None);
        assert_eq!(offline_wait(&found(2)), Some(found(2).interval));
        // A TPM that locks out at its first failure, or counts nothing:
        // no try goes to it.
        for authorization_set in [true, false] {
            for max_tries in [1, 0] {
                let lockout = tpm(0, max_tries, 0, authorization_set);
                assert_eq!(gate(&lockout), 0);
                assert_eq!(offline_wait(&lockout), Some(Duration::ZERO));
            }
        }
        // The longest wait a TPM can say is said, never wrapped.
        let longest = tpm(u32::MAX, u32::MAX, u64::from(u32::MAX), true);
        assert!(offline_wait(&longest).is_some_and(|wait| wait >= longest.interval));
    }

    /// Verifies: REQ-VAULT-356. Technique: equivalence. Oracle: the
    /// longest of the three waits, whole seconds rounded up.
    #[test]
    fn a_held_try_waits_for_the_longest_of_the_person_s_wait_their_share_s_and_the_gate_s() {
        let gate = Some(atomos_s(28));
        for (person, share, machine, seconds) in [
            (Some(30), None, None, 30),
            (None, Some(900), None, 900),
            (Some(30), Some(1800), None, 1800),
            (None, None, gate, 900),
            (Some(30), None, gate, 900),
            (Some(3600), None, gate, 3600),
            (None, Some(2700), gate, 2700),
            (None, None, None, 0),
        ] {
            let held = Held {
                person,
                share,
                machine,
            };
            assert_eq!(held.seconds(), seconds, "{held:?}");
        }
        // An interval of no whole second: a quarter of an hour's 600th.
        let mut odd = atomos_s(28);
        odd.interval /= 600;
        let held = Held {
            person: None,
            share: None,
            machine: Some(odd),
        };
        assert_eq!(held.seconds(), 2);
        // The share's wait: an interval for each failure forgiven until
        // one of the person's is, the longest said, never wrapped.
        let quarter = atomos_s(5).interval;
        assert_eq!(share_wait(&atomos_s(5), 3), quarter * 3);
        let longest = tpm(u32::MAX, u32::MAX, u64::MAX, true);
        assert_eq!(share_wait(&longest, u32::MAX), Duration::MAX);
    }

    /// A TPM as the tests stand it in: its figures, every failure counted
    /// and healed as a TPM heals them -- one each interval it runs without
    /// a failure, its interval begun again at each failure and each start
    /// -- and, as the oracle, every try it is asked counted, any it is
    /// asked at or past the daemon's gate, and whose each failure in its
    /// count is, a cut's or a try's, healed the oldest first.
    struct Model {
        state: Mutex<State>,
    }

    /// The model TPM's state.
    #[derive(Debug, Clone)]
    struct State {
        figures: Lockout,
        /// The second its present interval began.
        began: u64,
        /// The second it is now.
        now: u64,
        /// The tries it was asked.
        asked: u32,
        /// The tries it was asked at or past the gate.
        past_gate: u32,
        /// Each failure in its count, the oldest first: `true` for one it
        /// counted for a start after a power cut, `false` for a try's.
        failures: VecDeque<bool>,
        /// The highest its count stood above the cuts' failures in it: the
        /// tries' failures it held at most at once.
        tries_held: u32,
    }

    impl State {
        /// A failure counted, a cut's or a try's.
        fn failed(&mut self, cut: bool) {
            self.figures.counter += 1;
            self.failures.push_back(cut);
            let cuts = self.failures.iter().filter(|cut| **cut).count();
            let cuts = u32::try_from(cuts).expect("a few");
            self.tries_held = self
                .tries_held
                .max(self.figures.counter.saturating_sub(cuts));
        }
    }

    impl Model {
        fn new(figures: Lockout) -> Self {
            Self {
                state: Mutex::new(State {
                    figures,
                    began: NOW,
                    now: NOW,
                    asked: 0,
                    past_gate: 0,
                    failures: VecDeque::new(),
                    tries_held: 0,
                }),
            }
        }

        /// The state as of now, every interval run healed.
        fn healed(&self) -> std::sync::MutexGuard<'_, State> {
            let mut state = self.state.lock().expect("not poisoned");
            let interval = state.figures.interval.as_secs();
            if let Some(heals) = (state.now - state.began).checked_div(interval) {
                let healed = u32::try_from(heals)
                    .unwrap_or(u32::MAX)
                    .min(state.figures.counter);
                state.figures.counter -= healed;
                let forgiven = usize::try_from(healed)
                    .expect("a few")
                    .min(state.failures.len());
                state.failures.drain(..forgiven);
                state.began += heals * interval;
            }
            state
        }

        /// `seconds` run, the TPM running.
        fn ran(&self, seconds: u64) {
            self.state.lock().expect("not poisoned").now += seconds;
        }

        /// The machine off for `seconds`, nothing healed, and started,
        /// orderly or not: its interval begun again, and an unorderly start
        /// counted as a failure (TPM 2.0 Part 1, §19.8.6).
        fn started(&self, seconds: u64, orderly: bool) {
            let mut state = self.healed();
            state.now += seconds;
            state.began = state.now;
            state.figures.orderly = orderly;
            if !orderly && state.figures.counter < state.figures.max_tries {
                state.failed(true);
            }
        }

        /// A try with a password, right or not.
        fn tried(&self, right: bool) -> Result<(), atomos_tpm::Error> {
            let mut state = self.healed();
            state.asked += 1;
            if state.figures.counter >= gate(&state.figures) {
                state.past_gate += 1;
            }
            if state.figures.counter >= state.figures.max_tries {
                return Err(atomos_cryptography::tpm::Error::LockedOut("TPM2_Unseal").into());
            }
            if right {
                return Ok(());
            }
            state.failed(false);
            state.began = state.now;
            Err(atomos_cryptography::tpm::Error::Unauthorised("TPM2_Unseal").into())
        }
    }

    impl Sealer for Model {
        fn seal(&self, _: &Key, _: &SecretString) -> Result<String, atomos_tpm::Error> {
            Err(atomos_tpm::Error::NotAPersonsKey(
                "the model seals nothing".to_owned(),
            ))
        }

        fn open(&self, _: &str, _: &SecretString) -> Result<Key, atomos_tpm::Error> {
            Err(atomos_tpm::Error::NotAPersonsKey(
                "the model opens nothing".to_owned(),
            ))
        }

        fn names(&self, _: &Key) -> Result<String, atomos_tpm::Error> {
            Err(atomos_tpm::Error::NotAPersonsKey(
                "the model names nothing".to_owned(),
            ))
        }

        fn naming(&self, _: &str) -> Result<Key, atomos_tpm::Error> {
            Err(atomos_tpm::Error::NotAPersonsKey(
                "the model names nothing".to_owned(),
            ))
        }

        fn lockout(&self) -> Result<Lockout, atomos_tpm::Error> {
            Ok(self.healed().figures)
        }
    }

    /// A TPM whose figures cannot be read.
    struct Unread;

    impl Sealer for Unread {
        fn seal(&self, _: &Key, _: &SecretString) -> Result<String, atomos_tpm::Error> {
            Err(atomos_tpm::Error::NotAPersonsKey("unread".to_owned()))
        }

        fn open(&self, _: &str, _: &SecretString) -> Result<Key, atomos_tpm::Error> {
            Err(atomos_tpm::Error::NotAPersonsKey("unread".to_owned()))
        }

        fn names(&self, _: &Key) -> Result<String, atomos_tpm::Error> {
            Err(atomos_tpm::Error::NotAPersonsKey("unread".to_owned()))
        }

        fn naming(&self, _: &str) -> Result<Key, atomos_tpm::Error> {
            Err(atomos_tpm::Error::NotAPersonsKey("unread".to_owned()))
        }

        fn lockout(&self) -> Result<Lockout, atomos_tpm::Error> {
            Err(atomos_cryptography::tpm::Error::Busy {
                command: "TPM2_GetCapability",
                answer: "it tests itself".to_owned(),
            }
            .into())
        }
    }

    /// The daemon's tries kept in `directory`, as a start of it opens them.
    fn lines(directory: &std::path::Path, now: u64) -> Offline {
        Offline::open(&directory.join(OFFLINE), now).0
    }

    /// A try of `account`'s at `model` at `now`, right or not: what came of
    /// it, held, opened or refused.
    fn try_at(offline: &Offline, model: &Model, account: &str, right: bool) -> Option<bool> {
        let now = model.state.lock().expect("not poisoned").now;
        match offline.tried(model, account, now, || model.tried(right)) {
            Ok(Tried::Held(_)) => None,
            Ok(Tried::Asked(answer)) => Some(answer.is_ok()),
            Err(error) => panic!("{}", atomos_error::said(&error)),
        }
    }

    /// Verifies: REQ-VAULT-356. Technique: decision table, state-transition.
    /// Oracle: the coordinator's ruling of 2026-12-30 20:10 ("one child's
    /// wrong tries hold that child alone"), attack-r46 D1 (a) as ruled, and
    /// the brief of personledger, items 1 to 3 (the coordinator,
    /// 2026-12-31).
    ///
    /// One account's wrong tries: five go to the TPM, each charged to her
    /// line and the ledger; the sixth is held by her own wait and her
    /// share of the TPM's count, the TPM not asked; another account's try
    /// goes on, at once. After her wait, her share holds her still: the
    /// TPM has forgiven nothing. Once it has healed one -- the oldest on
    /// the ledger, hers --, her next try goes. A right try is given back
    /// whole, her line and the ledger as they were; a try the TPM refused
    /// for another cause too. The machine's gate holds both.
    #[test]
    fn one_account_s_wrong_tries_hold_that_account_alone() {
        let directory = tempfile::tempdir().expect("a directory");
        let model = Model::new(atomos_s(0));
        let offline = lines(directory.path(), NOW);
        for _ in 0..5 {
            assert_eq!(try_at(&offline, &model, "ada", false), Some(false));
        }
        let kept = std::fs::read_to_string(directory.path().join(OFFLINE)).expect("kept");
        assert_eq!(kept, format!("ada 5 {NOW}\n= 5 ada ada ada ada ada\n"));
        assert_eq!(try_at(&offline, &model, "ada", true), None, "her own wait");
        let quarter = atomos_s(0).interval.as_secs();
        assert_eq!(
            offline.held(&model, "ada", NOW).expect("read"),
            Some(Held {
                person: Some(FIRST_WAIT),
                share: Some(quarter),
                machine: None
            })
        );
        assert_eq!(try_at(&offline, &model, "grace", false), Some(false));
        assert_eq!(try_at(&offline, &model, "grace", true), Some(true));
        assert_eq!(offline.held(&model, "grace", NOW).expect("read"), None);
        // Her wait run out, her share holds her: the TPM forgave nothing.
        model.ran(FIRST_WAIT);
        assert_eq!(
            offline.held(&model, "ada", NOW + FIRST_WAIT).expect("read"),
            Some(Held {
                person: None,
                share: Some(quarter),
                machine: None
            })
        );
        assert_eq!(try_at(&offline, &model, "ada", true), None, "her share");
        assert_eq!(model.state.lock().expect("not poisoned").asked, 7);
        // An interval after the last failure, grace's, the TPM forgives one:
        // the oldest, hers.
        model.ran(quarter - FIRST_WAIT);
        assert_eq!(try_at(&offline, &model, "ada", true), Some(true));
        // Given back whole: her line as it was, her wait none.
        let kept = std::fs::read_to_string(directory.path().join(OFFLINE)).expect("kept");
        assert_eq!(
            kept,
            format!("grace 1 {NOW}\nada 5 {NOW}\n= 5 ada ada ada ada grace\n")
        );
        let later = NOW + quarter;
        assert_eq!(offline.held(&model, "ada", later).expect("read"), None);
        // A refusal for another cause -- the TPM locked out -- given back.
        let busy = offline.tried(&model, "grace", later, || {
            Err::<(), _>(atomos_cryptography::tpm::Error::LockedOut("TPM2_Unseal").into())
        });
        assert!(matches!(busy, Ok(Tried::Asked(Err(_)))));
        let kept = std::fs::read_to_string(directory.path().join(OFFLINE)).expect("kept");
        assert_eq!(
            kept,
            format!("ada 5 {NOW}\ngrace 1 {NOW}\n= 5 ada ada ada ada grace\n")
        );
        // The machine's gate holds every account.
        model.state.lock().expect("not poisoned").figures.counter = 28;
        let gate = Held {
            person: None,
            share: None,
            machine: Some(model.lockout().expect("read")),
        };
        assert_eq!(
            offline.held(&model, "grace", later).expect("read"),
            Some(gate)
        );
        assert_eq!(try_at(&offline, &model, "grace", true), None);
        assert_eq!(model.state.lock().expect("not poisoned").past_gate, 0);
    }

    /// Verifies: REQ-VAULT-356. Technique: fault-injection. Oracle:
    /// decision 0270 (a verdict the file could not keep is said, and counts
    /// again after a restart) and the review of 38-personwait (finding 5).
    ///
    /// A try given back whose line cannot be written then is answered as
    /// the TPM answered it, and kept for the daemon to say, once.
    #[test]
    fn a_try_given_back_whose_line_cannot_be_written_is_kept_to_be_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let model = Model::new(atomos_s(0));
        let offline = lines(directory.path(), NOW);
        let file = directory.path().join(OFFLINE);
        let answer = offline.tried(&model, "ada", NOW, || {
            std::fs::remove_file(&file).expect("the line's file");
            std::fs::create_dir(&file).expect("a directory in its way");
            std::fs::write(file.join("in-the-way"), "").expect("written");
            model.tried(true)
        });
        assert!(matches!(answer, Ok(Tried::Asked(Ok(())))), "{answer:?}");
        let unsettled = offline.unsettled();
        let accounts: Vec<&str> = unsettled
            .iter()
            .map(|(account, _)| account.as_str())
            .collect();
        assert_eq!(accounts, ["ada"]);
        assert!(offline.unsettled().is_empty(), "said once");
    }

    /// Verifies: REQ-VAULT-356. Technique: fault-injection. Oracle:
    /// decision 0270 (a file that cannot be read makes every account wait
    /// the longest wait) and REQ-VAULT-356 (no try the daemon cannot count).
    ///
    /// A line's file that cannot be read holds every account an hour; one
    /// that cannot be written makes no try, the TPM not asked; a TPM whose
    /// figures cannot be read is asked nothing either.
    #[test]
    fn a_line_unread_or_unwritten_or_a_tpm_unread_makes_no_try() {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::write(directory.path().join(OFFLINE), "not a line\n").expect("written");
        let model = Model::new(atomos_s(0));
        let offline = lines(directory.path(), NOW);
        for account in ["ada", "grace"] {
            assert_eq!(
                offline.held(&model, account, NOW).expect("read"),
                Some(Held {
                    person: Some(LONGEST_WAIT),
                    share: None,
                    machine: None
                })
            );
            assert_eq!(try_at(&offline, &model, account, true), None);
        }
        let nowhere = lines(&directory.path().join("gone"), NOW);
        let asked = Cell::new(false);
        let unkept = nowhere.tried(&model, "ada", NOW, || {
            asked.set(true);
            model.tried(true)
        });
        assert!(matches!(unkept, Err(Error::Uncounted(_))), "{unkept:?}");
        assert!(!asked.get(), "not tried");
        let unread = nowhere.tried(&Unread, "ada", NOW, || {
            asked.set(true);
            model.tried(true)
        });
        assert!(matches!(unread, Err(Error::Tpm(_))), "{unread:?}");
        assert!(matches!(
            nowhere.held(&Unread, "ada", NOW),
            Err(Error::Tpm(_))
        ));
        assert!(!asked.get(), "not tried");
        assert_eq!(model.state.lock().expect("not poisoned").asked, 0);
    }

    /// What befalls the machine between two of its persons' tries.
    #[derive(Debug, Clone, Copy)]
    enum Event {
        /// A person's try: their password before, wrong, or the password
        /// the sign-in took, right or changed elsewhere.
        Try { person: usize, right: bool },
        /// A person's try charged and never answered by the TPM: the
        /// daemon stopped between the charge and the try, and started again
        /// -- as an answer kept charged that came before the TPM counted.
        Stopped { person: usize },
        /// Time runs, the machine on.
        Runs(u64),
        /// The daemon starts again; the TPM runs on.
        Restart,
        /// The machine stops, is off so long, and starts -- after a
        /// shutdown or a power cut.
        Start { off: u64, orderly: bool },
        /// A copy of the file of tries taken, as a backup takes one.
        Copied,
        /// The copy put back -- a backup restored, a dataset rolled back --
        /// and the daemon started again on it.
        PutBack,
    }

    /// What befalls a machine of `persons`: their tries, time run, the
    /// daemon's restarts, the machine's starts, and -- where `copies` -- an
    /// older copy of the file of tries put back.
    fn event(persons: usize, copies: bool) -> impl Strategy<Value = Event> {
        let tries =
            (0..persons, any::<bool>()).prop_map(|(person, right)| Event::Try { person, right });
        let stopped = (0..persons).prop_map(|person| Event::Stopped { person });
        let runs = (0u64..7200).prop_map(Event::Runs);
        let restarts = Just(Event::Restart);
        let started =
            (0u64..100_000, any::<bool>()).prop_map(|(off, orderly)| Event::Start { off, orderly });
        if copies {
            let backups = prop_oneof![Just(Event::Copied), Just(Event::PutBack)];
            prop_oneof![
                4 => tries,
                1 => stopped,
                3 => runs,
                1 => restarts,
                2 => started,
                1 => backups
            ]
            .boxed()
        } else {
            prop_oneof![4 => tries, 1 => stopped, 3 => runs, 1 => restarts, 2 => started].boxed()
        }
    }

    /// The figures a TPM may say: atomos's own, the same with the lockout
    /// authorization clear, the reference's as found, and any.
    fn figures() -> impl Strategy<Value = Lockout> {
        prop_oneof![
            Just(atomos_s(0)),
            Just(tpm(0, 32, 900, false)),
            Just(tpm(0, 3, 1000, false)),
            (1u32..64, 1u64..7200, any::<bool>())
                .prop_map(|(max, interval, set)| tpm(0, max, interval, set)),
        ]
    }

    /// The machine's persons' `events` lived through on a TPM of
    /// `figures`: the model TPM as they left it, and how many tries reached
    /// it that the person's line, as it was kept, held -- by the oracle, a
    /// witness: every failure the TPM was asked into charged to a line of
    /// the same figures in a file of the test's own, which no start of the
    /// machine or the daemon reopens, and no copy put back.
    fn lived(figures: Lockout, events: &[Event]) -> (State, u32) {
        let directory = tempfile::tempdir().expect("a directory");
        let model = Model::new(figures);
        let accounts = ["ada", "grace", "linus"];
        let file = directory.path().join(OFFLINE);
        let copy = directory.path().join("copy");
        let mut offline = lines(directory.path(), NOW);
        let witnessed = tempfile::tempdir().expect("a directory");
        let mut witness = Throttle::open(&witnessed.path().join(OFFLINE), NOW).0;
        let mut outran = 0;
        for event in events {
            let now = model.state.lock().expect("not poisoned").now;
            match *event {
                Event::Try { person, right } => {
                    let account = accounts[person];
                    let held = witness.waits(account, now).is_some();
                    let answered = try_at(&offline, &model, account, right);
                    if answered.is_some() && held {
                        outran += 1;
                    }
                    if !right && answered == Some(false) {
                        witness.begin(account, now).expect("witnessed");
                    }
                }
                Event::Stopped { person } => {
                    let stopped = offline.tried(&model, accounts[person], now, || {
                        Err::<(), _>(atomos_tpm::Error::NotAPersonsKey(
                            "the daemon stopped before the TPM".to_owned(),
                        ))
                    });
                    assert!(stopped.is_ok(), "{stopped:?}");
                    offline = lines(directory.path(), now);
                }
                Event::Runs(seconds) => model.ran(seconds),
                Event::Restart => offline = lines(directory.path(), now),
                Event::Start { off, orderly } => {
                    model.started(off, orderly);
                    let now = model.state.lock().expect("not poisoned").now;
                    offline = lines(directory.path(), now);
                }
                Event::Copied => {
                    // No file yet: nothing to copy.
                    if let Err(error) = std::fs::copy(&file, &copy) {
                        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
                    }
                }
                Event::PutBack => {
                    // No copy yet: the file as it was before any try.
                    if let Err(error) = std::fs::copy(&copy, &file) {
                        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
                        drop(std::fs::remove_file(&file));
                    }
                    offline = lines(directory.path(), now);
                }
            }
        }
        (model.state.into_inner().expect("not poisoned"), outran)
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-VAULT-356. Technique: property, state-transition.
        /// Oracle: attack-r46 D1 (a) as ruled 2026-12-31 -- no try of the
        /// daemon's reaches the TPM at or past the gate, whatever person
        /// or way makes it -- the gate's rule, and the brief of
        /// personledger, item 5: an older copy buys nothing past the gate.
        ///
        /// Over any sequence of several persons' tries, right and wrong or
        /// stopped before the TPM answered, time run, restarts of the
        /// daemon, starts of the machine after a shutdown or a power cut,
        /// and an older copy of the file of tries put back, on a TPM of any
        /// figures -- atomos's own, its lockout authorization clear, the
        /// reference's as found, any --, the TPM is never asked a try at or
        /// past the gate.
        #[test]
        fn no_try_reaches_the_tpm_at_or_past_the_gate(
            figures in figures(),
            events in proptest::collection::vec(event(3, true), 1..120),
        ) {
            let (state, _) = lived(figures, &events);
            prop_assert_eq!(state.past_gate, 0, "{:?}", state);
        }

        /// Verifies: REQ-VAULT-356. Technique: property, state-transition.
        /// Oracle: the coordinator's ruling of 2026-12-30 20:10 -- "one
        /// child's wrong tries hold that child alone" -- across starts, as
        /// the brief of personledger, item 4, claims it: the failures one
        /// person brings the TPM's count to are at most their share; and
        /// the review of personledger, finding 1 (a), as the coordinator
        /// ruled it 2026-12-31: bounded by the cuts' failures the TPM has
        /// not yet healed, the oldest first as it heals, not by every cut.
        ///
        /// Over any sequence of one person's tries, tries the daemon
        /// stopped before the TPM answered, time run, restarts of the
        /// daemon, and starts of the machine after a shutdown or a power
        /// cut, the machine off for up to a day and more between them, on
        /// a TPM of any figures, the TPM's count never stands higher than
        /// [`SHARE`] above the cuts' failures still in it: whatever the
        /// wall clock or the starts did, only the TPM's own healing gave
        /// the person a try back, and it healed the cuts' failures in
        /// their turn, never behind theirs. So the gate is reached by one
        /// person's tries never, and with cuts only where the cuts' own
        /// failures, not yet healed, stand within five of it.
        #[test]
        fn one_person_s_tries_alone_never_bring_the_count_to_the_gate(
            figures in figures(),
            events in proptest::collection::vec(event(1, false), 1..200),
        ) {
            let (state, _) = lived(figures, &events);
            prop_assert!(state.tries_held <= SHARE, "{:?}", state);
        }

        /// Verifies: REQ-VAULT-356. Technique: property, state-transition.
        /// Oracle: the brief of personledger, item 3 -- each person's
        /// share, five --: several persons' tries together hold no more
        /// of the TPM's count than their shares and the cuts.
        ///
        /// Over any sequence of three persons' tries, tries the daemon
        /// stopped before the TPM answered, time run, restarts and starts,
        /// on a TPM of any figures, the TPM's count never stands higher
        /// than three shares above the cuts' failures still in it -- a try
        /// stopped before the TPM forgives the oldest failure on the
        /// ledger, whoever's, a cut's among them, and the total stays the
        /// TPM's.
        #[test]
        fn several_persons_tries_hold_no_more_of_the_count_than_their_shares(
            figures in figures(),
            events in proptest::collection::vec(event(3, false), 1..200),
        ) {
            let (state, _) = lived(figures, &events);
            prop_assert!(state.tries_held <= 3 * SHARE, "{:?}", state);
        }

        /// Verifies: REQ-VAULT-356. Technique: property, state-transition.
        /// Oracle: the coordinator's ruling 1 of 2026-12-31 16:4x on the
        /// review of 38-personwait, decision 1 (b) -- across starts of the
        /// machine, one person's tries that reach the TPM never exceed what
        /// their kept line allows -- by a witness line no start reopens.
        ///
        /// Over any sequence of one person's tries, time run, restarts of
        /// the daemon, and starts of the machine after a shutdown or a cut,
        /// the machine off for up to a day and more between them, on a TPM
        /// of any figures, every try the TPM is asked is one the person's
        /// line, as it was kept through every start, lets go: a line a
        /// start forgot, or a wait not asked, would let more. The ledger
        /// beside it bounds the TPM's count
        /// (`one_person_s_tries_alone_never_bring_the_count_to_the_gate`).
        #[test]
        fn one_person_s_tries_at_the_tpm_are_those_her_kept_line_lets_go_across_starts(
            figures in figures(),
            events in proptest::collection::vec(event(1, false), 1..200),
        ) {
            let (state, outran) = lived(figures, &events);
            prop_assert_eq!(outran, 0, "{:?}", state);
        }
    }
}
