// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The session locks itself: it carries out its screen lock's acts
//! ([`crate::screen_lock`]) -- the lock on logind's `Lock`, before the machine
//! sleeps, on Super+L and as the session leaves the front of its seat
//! (D-20261230-0127: on logind's `Active` turning false, and before logind is
//! asked to switch where a key asked it), engaged by the compositor at once
//! ([`crate::desktop::Desktop::lock_now`]); the `delay` inhibitor of sleep,
//! held while the session is in front and not shown locked and let go once a
//! frame drawn since the lock engaged was presented on every output; and
//! `LockedHint`, told logind once that frame was. logind's `Unlock` is said and
//! refused (lock-screen.md F2): logind lets every process of the person's ask
//! it. An unlock comes only through [`Session::person_authenticated`], the
//! login daemon's word that the person is who the session is (roadmap M22.109;
//! its caller is the protected dialog's unlock).
//!
//! **Where.** Only a session that grants the lock role
//! ([`crate::shell::grant::grants`]): the lock screen's unit among a
//! desktop's parts, which a kiosk's never has (D6 of lock-screen.md: kiosk
//! mode has no lock) and a greeter's never grants. An image grants it only
//! together with the lock screen and the unlock (roadmap M22.109), so that
//! no session locks without a way back in. Every other session says that it
//! does not lock where it is asked to ([`COMPOSITOR_SCREEN_NOT_LOCKED`]).
//!
//! logind is asked on the session's one thread, each call waiting at most
//! [`crate::logind::ANSWER`], as for every other of its calls; a call it
//! refuses is said, and the policy told, never retried in the same step. A
//! session without a seat has no logind: it locks all the same, and holds
//! no inhibitor.

use std::collections::VecDeque;
use std::os::fd::OwnedFd;

use atomos_journal::Priority;
use atomos_journal::message::compositor::{
    COMPOSITOR_LOCKED_HINT_NOT_TOLD, COMPOSITOR_SCREEN_LOCKED, COMPOSITOR_SCREEN_NOT_LOCKED,
    COMPOSITOR_SCREEN_UNLOCKED, COMPOSITOR_SLEEP_NOT_DELAYED, COMPOSITOR_UNLOCK_REFUSED,
    COMPOSITOR_UNLOCK_WAITS,
};

use super::{Error, Screen, Session};
use crate::lock_record::Start;
use crate::logind;
use crate::screen_lock::{Act, Cause, ScreenLock};
use crate::shell::HandedRole;
use crate::shell::grant::{self, Served};

/// The session's own lock: its policy, and the inhibitor of sleep logind
/// gave it, while held.
#[derive(Debug)]
pub(super) struct Locking {
    policy: ScreenLock,
    /// The inhibitor, open while held: closing it lets logind go on.
    inhibitor: Option<OwnedFd>,
    /// Whether the person was authenticated while a lock client's lock
    /// held the session: the session unlocks once that lock lets go, and
    /// not if another lock or a sleep comes first.
    authenticated: bool,
}

/// What the session knows of its lock beyond its policy.
#[derive(Debug, Default)]
pub(super) struct Standing {
    /// Whether the lock role is granted the session though no unit of its
    /// image has it (`Session::grant_lock_role`, the tests' alone).
    role_granted: bool,
    /// Whether the session, which has no lock, said so: once, the first
    /// time it was asked to lock.
    not_locked_said: bool,
}

impl<S: Screen> Session<S> {
    /// Grants the session the lock role as a unit of an image would have
    /// it, so that [`Session::keep_lock`] makes it lock itself: what a
    /// test's session is given while no image grants a unit the role (the
    /// lock screen's unit, roadmap M22.109, whose block removes this). It
    /// only ever adds the lock -- a kiosk's and a greeter's session still
    /// have none --, and never takes one away. Built only with the crate's
    /// `harness` feature, which only its tests turn on: no program has it
    /// (`testing-only`, C-CRYPTO-3).
    #[cfg(feature = "harness")]
    pub fn grant_lock_role(&mut self) {
        self.lock_standing.role_granted = true;
    }

    /// Whether the session grants the lock role: a desktop's whose image
    /// gives the lock screen's unit the role ([`grant::grants`]), never a
    /// kiosk's or a greeter's.
    fn grants_lock_role(&self) -> bool {
        let granted = grant::grants(self.served, HandedRole::Lock)
            || (self.lock_standing.role_granted && self.served == Served::Desktop);
        granted && !self.desktop.is_kiosk()
    }

    /// Whether the session locks itself: it grants the lock role, and its
    /// lock is kept.
    #[must_use]
    pub const fn locks_itself(&self) -> bool {
        self.locking.is_some()
    }

    /// The session's own lock starts, as its record handed back said
    /// (`start`), where it grants the lock role: in front, sleep is
    /// inhibited until the screen is shown locked; where the desktop starts
    /// locked -- the compositor before this one left it so --, the lock is
    /// the session's own from the start. A compositor started again while
    /// the session is away from the front locks a session its predecessor
    /// left unlocked: it left the front while no compositor read logind
    /// (D-20261230-0127). A session that opens away from the front -- a
    /// person's, behind the login screen -- opens unlocked.
    pub(super) fn start_locking(&mut self, start: Start, now_us: i64) {
        if !self.grants_lock_role() {
            return;
        }
        let (mut policy, mut acts) = ScreenLock::started(self.in_front);
        if self.desktop.is_locked() {
            acts.extend(policy.lock(Cause::Kept));
        } else if start == Start::Unlocked && !self.in_front {
            acts.extend(policy.lock(Cause::Left));
        }
        let mut locking = Locking {
            policy,
            inhibitor: None,
            authenticated: false,
        };
        self.carry_out(&mut locking, acts, now_us);
        self.locking = Some(locking);
    }

    /// The session gives up its own lock: it turned out a kiosk's or a
    /// greeter's (`set_kiosk`, `set_greeter`, which `main` calls after
    /// [`Session::keep_lock`]), which never lock themselves (D6). Its
    /// inhibitor goes with it; a session locked stays locked, held by no
    /// lock ([`crate::desktop::Desktop::let_go_own_hold`]).
    pub(super) fn stop_locking(&mut self) {
        if self.locking.take().is_some() {
            self.desktop.let_go_own_hold();
        }
    }

    /// The person was authenticated for the session: the login daemon said
    /// so, for the unlock under way. The session unlocks once no lock
    /// client's lock holds it any more and logind holds an inhibitor of
    /// sleep for it ([`ScreenLock::unlocked`]); while the machine goes to
    /// sleep, or the session is away from the front, the lock stays. Until
    /// a lock client's lock lets go, the policy and logind are told
    /// nothing: the session is locked, and `LockedHint` stays true (rules
    /// R22.36 as amended 2026-12-29). What logind said before is read
    /// first, so that a sleep or a leaving it announced is known.
    ///
    /// # Errors
    ///
    /// As [`Session::read_logind`].
    pub fn person_authenticated(&mut self, now_us: i64) -> Result<(), Error> {
        self.read_logind(now_us)?;
        let Some(locking) = self.locking.as_mut() else {
            return Ok(());
        };
        // Only a word the lock takes now waits for a lock client's lock:
        // one during a sleep, or while the session is away from the front,
        // is undone by the policy at once.
        if self.desktop.lock_client_holds() && locking.policy.takes_unlock() {
            locking.authenticated = true;
            self.said.push((
                Priority::Notice,
                &COMPOSITOR_UNLOCK_WAITS,
                "the person was authenticated: the screen unlocks once the lock screen's lock \
                 lets go"
                    .to_owned(),
            ));
        } else {
            self.follow_lock(now_us, ScreenLock::unlocked);
        }
        Ok(())
    }

    /// What lock clients did in the dispatch just ended, followed by the
    /// session's own lock: a lock client's lock locks the session's policy
    /// too, and gives up an authentication that waited; a lock client that
    /// unlocked its lock after the person was authenticated lets the
    /// session unlock.
    pub(super) fn follow_lock_clients(&mut self, now_us: i64) {
        let locked = self.desktop.take_client_locked();
        let let_go = self.desktop.take_client_let_go();
        let Some(locking) = self.locking.as_mut() else {
            return;
        };
        // A lock taken after the authentication gives it up, whatever
        // came first in the dispatch.
        locking.authenticated &= !locked;
        let unlocks = let_go && std::mem::take(&mut locking.authenticated);
        if locked {
            self.follow_lock(now_us, |policy| policy.lock(Cause::Client));
        }
        if unlocks {
            self.follow_lock(now_us, ScreenLock::unlocked);
        }
    }

    /// The session is asked to lock, for `cause`: it locks where it locks
    /// itself; where it has no lock it says so, once in the session -- the
    /// first time it is asked --, and why.
    pub(super) fn asked_to_lock(&mut self, cause: Cause, now_us: i64) {
        if self.locking.is_some() {
            self.follow_lock(now_us, |policy| policy.lock(cause));
        } else if !std::mem::replace(&mut self.lock_standing.not_locked_said, true) {
            let why = if self.desktop.is_kiosk() {
                "a kiosk's session is never locked"
            } else if self.served == Served::Greeter {
                "the login screen has no session to lock"
            } else {
                "the screen cannot be locked in this version yet"
            };
            self.said.push((
                Priority::Notice,
                &COMPOSITOR_SCREEN_NOT_LOCKED,
                format!("the screen is not locked {}: {why}", cause.said()),
            ));
        }
    }

    /// logind said the machine is about to sleep (`true`) or woke: before
    /// it sleeps the screen locks.
    pub(super) fn slept(&mut self, sleeping: bool, now_us: i64) {
        if let Some(locking) = self.locking.as_mut() {
            // An authentication that waits for a lock client's lock does
            // not outlast a sleep: the person authenticates again after it.
            locking.authenticated &= !sleeping;
            self.follow_lock(now_us, |policy| policy.sleep(sleeping));
        } else if sleeping {
            self.asked_to_lock(Cause::Sleep, now_us);
        }
    }

    /// logind asked the session to unlock: refused, and said.
    pub(super) fn unlock_refused(&mut self) {
        self.said.push((
            Priority::Warning,
            &COMPOSITOR_UNLOCK_REFUSED,
            "logind asked the session to unlock, which only the person's authentication does: \
             refused"
                .to_owned(),
        ));
    }

    /// The session came to the front of its seat, or left it: leaving
    /// locks, the lock shown at once and logind told so
    /// ([`ScreenLock::front`]).
    pub(super) fn lock_follows_front(&mut self, now_us: i64) {
        let in_front = self.in_front;
        if let Some(locking) = self.locking.as_mut() {
            // An authentication that waits for a lock client's lock does
            // not outlast the leaving: the person authenticates again back
            // in front.
            locking.authenticated &= in_front;
        }
        self.follow_lock(now_us, |policy| policy.front(in_front));
    }

    /// The person asked by a key to switch the virtual terminal: where the
    /// session has a terminal of its own (`own`), it locks before logind is
    /// asked (D-20261230-0127, decision 0269 point 5), so that it is locked
    /// whether or not logind's word of the switch comes; a switch logind
    /// refuses leaves it locked, in front. With none, logind is never asked,
    /// and nothing locks.
    pub(super) fn lock_before_switch(&mut self, own: Option<u32>, now_us: i64) {
        if own.is_none() {
            return;
        }
        if let Some(locking) = self.locking.as_mut() {
            // Nor the switch's lock, whatever logind answers.
            locking.authenticated = false;
        }
        self.follow_lock(now_us, |policy| policy.lock(Cause::Switch));
    }

    /// A frame drawn since the session locked itself was presented on every
    /// output: its policy is told the lock is shown.
    pub(super) fn lock_shown(&mut self, now_us: i64) {
        self.follow_lock(now_us, ScreenLock::shown);
    }

    /// `step` of the session's own policy, where it locks itself, and its
    /// acts carried out: the lock held apart meanwhile, and put back.
    fn follow_lock(&mut self, now_us: i64, step: impl FnOnce(&mut ScreenLock) -> Vec<Act>) {
        let Some(mut locking) = self.locking.take() else {
            return;
        };
        let acts = step(&mut locking.policy);
        self.carry_out(&mut locking, acts, now_us);
        self.locking = Some(locking);
    }

    /// Carries out `acts` of `locking` at `now_us` in their order, and
    /// those each brings.
    fn carry_out(&mut self, locking: &mut Locking, acts: Vec<Act>, now_us: i64) {
        let mut acts = VecDeque::from(acts);
        while let Some(act) = acts.pop_front() {
            acts.extend(self.carry_out_one(locking, act, now_us));
        }
    }

    /// Carries out `act` of `locking` at `now_us`: what the policy says
    /// next, where logind's answer tells it something.
    fn carry_out_one(&mut self, locking: &mut Locking, act: Act, now_us: i64) -> Vec<Act> {
        match act {
            Act::Lock(cause) => {
                self.desktop.lock_now();
                self.said.push((
                    Priority::Notice,
                    &COMPOSITOR_SCREEN_LOCKED,
                    format!("the screen locks {}", cause.said()),
                ));
                // Each output draws the lock from its next frame on: a
                // screen always keeps an output (`kms`: the last monitors
                // are kept where none can be shown), so in front the frame
                // comes. Away, none is drawn until the session is back, and
                // its first frame then is the lock's; the policy took the
                // lock as shown, none of the session's outputs being lit.
                self.want_frames(now_us);
                Vec::new()
            }
            Act::Unlock => {
                self.desktop.unlock_now();
                self.said.push((
                    Priority::Notice,
                    &COMPOSITOR_SCREEN_UNLOCKED,
                    "the screen unlocks: the person was authenticated".to_owned(),
                ));
                self.want_frames(now_us);
                Vec::new()
            }
            Act::InhibitSleep => self.inhibit_sleep(locking),
            Act::AllowSleep => {
                locking.inhibitor = None;
                Vec::new()
            }
            Act::LockedHint(locked) => {
                self.tell_locked_hint(locked);
                Vec::new()
            }
        }
    }

    /// Asks logind for a `delay` inhibitor of sleep for `locking`, and
    /// tells its policy the answer: held; refused as a sleep runs; or
    /// refused otherwise, which is said -- and refused by policy without a
    /// seat, where there is no logind to ask.
    fn inhibit_sleep(&mut self, locking: &mut Locking) -> Vec<Act> {
        let Some(seat) = &self.seat else {
            return locking.policy.inhibitor_refused(false);
        };
        let asked = seat.logind.borrow_mut().inhibit_sleep();
        match asked {
            Ok(inhibitor) => {
                locking.inhibitor = Some(inhibitor);
                locking.policy.inhibitor_held()
            }
            Err(logind::Error::SleepUnderway(_)) => locking.policy.inhibitor_refused(true),
            Err(error) => {
                self.said.push((
                    Priority::Warning,
                    &COMPOSITOR_SLEEP_NOT_DELAYED,
                    format!(
                        "sleep is not delayed until the screen is locked: {}",
                        atomos_error::said(&error)
                    ),
                ));
                locking.policy.inhibitor_refused(false)
            }
        }
    }

    /// Tells logind whether the session is `locked`, where it has a seat; a
    /// refusal is said.
    fn tell_locked_hint(&mut self, locked: bool) {
        let Some(seat) = &self.seat else {
            return;
        };
        let told = seat.logind.borrow_mut().set_locked_hint(locked);
        if let Err(error) = told {
            self.said.push((
                Priority::Warning,
                &COMPOSITOR_LOCKED_HINT_NOT_TOLD,
                format!(
                    "logind was not told the session is {}: {}",
                    if locked { "locked" } else { "unlocked" },
                    atomos_error::said(&error)
                ),
            ));
        }
    }
}
