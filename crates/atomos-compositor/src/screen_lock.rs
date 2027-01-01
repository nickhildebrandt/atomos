// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/screenShield.js`; read in behaviour, the inhibitor let go and
//! logind told only once the lock is on the screen.
//!
//! When the screen locks and unlocks, and what logind is told of it: the
//! session's side of the lock screen, beside the protocol's (the session
//! lock, roadmap M22.5); the session carries out its acts
//! (`session::locking`, roadmap M22.109).
//!
//! gnome-shell's screen shield (`js/ui/screenShield.js`) locks on logind's
//! `Lock`, before the machine sleeps and on Super+L, holds a `delay`
//! inhibitor of sleep and tells logind `LockedHint`. Neither waits for the
//! screen (desktop-quality SE-20, SE-22): it lets the inhibitor go once its
//! curtain's fade has ended in its own scene, not once a frame without the
//! session was on the screen, so a machine may sleep -- and wake -- with
//! the session shown (CVE-2016-1000002's class); and it tells logind the
//! session is locked at once, before any frame of the lock was drawn, so
//! the hint says locked while the session is still to be seen. Its newer
//! releases (`main`) read the inhibitor again when the hint is set, still
//! on the scene's state. Here both wait for the page flip of a frame drawn
//! since the lock engaged: [`ScreenLock::shown`].
//!
//! The rule is one invariant, which every step keeps (and the property
//! tests check): **sleep is inhibited exactly while the session is in front
//! and its screen not shown locked**, and **`LockedHint` is true exactly
//! while the screen is shown locked**. So the inhibitor is taken when the
//! session starts in front, or comes to the front unlocked -- a session
//! opened behind the login screen --, and again before each unlock, and
//! let go once a lock frame flipped; a sleep that begins while the screen
//! is shown locked waits for nothing. A session away from the front --
//! another virtual terminal, the greeter -- has nothing on the screen to
//! hide and holds no inhibitor, as gnome-shell's `_syncInhibitor` reads
//! logind's `Active`.
//!
//! **Leaving the front locks** (D-20261230-0127): a session that leaves
//! the front of its seat, whichever way -- a key, the menu's switch of
//! person, another person's sign-in, a switch nobody announced -- is
//! locked at that moment ([`ScreenLock::front`]), and where the session
//! reads the switch first, a key, before logind is asked to make it
//! ([`Cause::Switch`]). Away, none of its outputs is lit, so a lock there
//! is shown at once and logind told so at the switch, not at the return;
//! back in front, its first frame is the lock's, and only the person's
//! authentication in front unlocks it: a word that the person is
//! authenticated that comes while the session is away is undone
//! ([`Cause::Away`]), as one during a sleep is.
//!
//! **An unlock takes two steps.** The lock screen's word that the person
//! is authenticated ([`ScreenLock::unlocked`]) first asks logind for the
//! inhibitor, and the session is unlocked ([`Act::Unlock`]) only once it is
//! held ([`ScreenLock::inhibitor_held`]): a sleep that begins after the
//! unlock then waits for the lock to be shown again. Without that order an
//! unlock that comes as a sleep begins -- the lid closed, logind's
//! `PrepareForSleep(true)` not yet read -- would draw the session with no
//! inhibitor, and the machine would sleep unlocked and wake showing it.
//! logind refuses the inhibitor while a sleep runs
//! ([`ScreenLock::inhibitor_refused`] with `underway`), and an unlock
//! during a sleep is undone: the lock stays engaged, the screen stays shown
//! locked, logind is told nothing new, and the lock screen is started
//! again ([`Cause::Asleep`]). gnome-shell (`main`) cancels the unlock
//! dialog's conversation on `PrepareForSleep(true)` for the same reason,
//! but takes a verdict already on its way. A refusal of any other kind is
//! logind's policy, which no retry changes: the unlock goes ahead without
//! an inhibitor rather than lock the person out.
//!
//! The lock engages at once, by the compositor, whatever the lock screen's
//! program is doing: the screen shows the solid colour from the next frame
//! on, and the lock screen's surfaces once its program shows them. A sleep
//! therefore waits one frame, never for a program to start (rules R22.48:
//! lock before sleep within 200 ms). Idle is not here: the person's idle
//! policy is the settings daemon's, which locks through logind's `Lock`
//! (roadmap M22.19).
//!
//! logind's `Unlock` is not a step: only the login daemon's word that the
//! person was authenticated unlocks, given to the protected dialog (rules
//! R22.36 as amended 2026-12-29), and logind lets any process of the
//! person ask for an unlock.

/// Why the screen locks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// logind asked: `loginctl lock-session`, a lock of every session, or
    /// the person's idle policy.
    Asked,
    /// The machine is about to sleep.
    Sleep,
    /// The person pressed Super+L.
    Keys,
    /// The lock screen unlocked while the machine was going to sleep.
    Asleep,
    /// The compositor before this one left the session locked, or not
    /// known to be unlocked (`lock_record`): it starts locked.
    Kept,
    /// A lock client locked the session: the session holds the lock as
    /// its own as well, so that the client's unlock ends its own lock
    /// alone (rules R22.36).
    Client,
    /// The person asked by a key to switch the virtual terminal: the
    /// session locks before logind is asked to switch (D-20261230-0127,
    /// decision 0269 point 5).
    Switch,
    /// The session left the front of its seat (D-20261230-0127).
    Left,
    /// The lock screen unlocked while the session was away from the front.
    Away,
}

impl Cause {
    /// Why, as a sentence's end: "the screen locks ...".
    #[must_use]
    pub const fn said(self) -> &'static str {
        match self {
            Self::Asked => "as logind asked",
            Self::Sleep => "before the machine sleeps",
            Self::Keys => "as Super+L asked",
            Self::Asleep => "again: it was unlocked as the machine went to sleep",
            Self::Kept => "as the compositor before this one left it",
            Self::Client => "as a lock client asked",
            Self::Switch => "before the virtual terminal is switched",
            Self::Left => "as the session left the front",
            Self::Away => "again: it was unlocked while the session was away from the front",
        }
    }
}

/// What the session is to do, in the order given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    /// Lock now, before the next frame is drawn: nothing of the session is
    /// drawn or takes input from it on, and the lock screen's program is
    /// started. On a screen still locked -- an unlock undone -- the lock
    /// stays engaged and the program is started again.
    Lock(Cause),
    /// Unlock now: the session is drawn and takes input again from the
    /// next frame on.
    Unlock,
    /// Take a `delay` inhibitor of sleep from logind, and answer with
    /// [`ScreenLock::inhibitor_held`] or [`ScreenLock::inhibitor_refused`]
    /// before the next step.
    InhibitSleep,
    /// Let the inhibitor go: the machine may sleep.
    AllowSleep,
    /// Tell logind whether the session is locked.
    LockedHint(bool),
}

/// How far the lock is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Stage {
    /// Not locked.
    #[default]
    Unlocked,
    /// Locked, and no frame drawn since was on the screen yet.
    Engaged,
    /// Locked, and a frame drawn since was on the screen.
    Shown,
    /// Locked, the person authenticated: unlocked once the inhibitor is
    /// held. `shown` is whether a frame of the lock was on the screen.
    Unlocking {
        /// Whether a frame drawn since the lock engaged was shown.
        shown: bool,
    },
}

/// The inhibitor of sleep, as far as logind gave it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Inhibitor {
    /// None is held.
    #[default]
    Released,
    /// Asked for; the session answers before the next step.
    Asked,
    /// Held.
    Held,
}

/// What logind holds of the session's lock: the session's last word to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Told {
    /// The inhibitor of sleep.
    inhibitor: Inhibitor,
    /// The `LockedHint` last told.
    hinted: bool,
}

/// The screen lock's state, as the session keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScreenLock {
    stage: Stage,
    /// What logind holds of it.
    told: Told,
    /// Whether the session is in front: its screen is the one shown.
    in_front: bool,
    /// Whether the machine is going to sleep: logind said
    /// `PrepareForSleep(true)`, or refused an inhibitor as a sleep runs,
    /// and not yet `PrepareForSleep(false)`.
    sleeping: bool,
}

impl ScreenLock {
    /// The session started unlocked, in front of the seat or away from it:
    /// sleep is inhibited while it is in front, until the screen is shown
    /// locked.
    #[must_use]
    pub fn started(in_front: bool) -> (Self, Vec<Act>) {
        let mut lock = Self {
            in_front,
            ..Self::default()
        };
        let acts = lock.settled(Vec::new());
        (lock, acts)
    }

    /// Whether the screen is locked: an unlock under way is still locked.
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        !matches!(self.stage, Stage::Unlocked)
    }

    /// Whether the screen is locked and a frame drawn since was shown.
    #[must_use]
    pub const fn is_shown(&self) -> bool {
        matches!(self.stage, Stage::Shown | Stage::Unlocking { shown: true })
    }

    /// Whether an unlock waits for the inhibitor.
    #[must_use]
    pub const fn is_unlocking(&self) -> bool {
        matches!(self.stage, Stage::Unlocking { .. })
    }

    /// Whether sleep is inhibited, or the inhibitor asked for.
    #[must_use]
    pub const fn is_inhibiting(&self) -> bool {
        !matches!(self.told.inhibitor, Inhibitor::Released)
    }

    /// Whether the person's word that they are authenticated would be
    /// taken now ([`ScreenLock::unlocked`]): the session is in front and
    /// the machine not going to sleep. A word at any other time is undone.
    #[must_use]
    pub const fn takes_unlock(&self) -> bool {
        self.in_front && !self.sleeping
    }

    /// The screen is to lock, for `cause`. Locking a locked screen does
    /// nothing more; an unlock under way is given up, and the lock screen
    /// started again.
    pub fn lock(&mut self, cause: Cause) -> Vec<Act> {
        let mut acts = Vec::new();
        match self.stage {
            Stage::Unlocked => {
                self.stage = Stage::Engaged;
                acts.push(Act::Lock(cause));
            }
            Stage::Unlocking { shown } => {
                self.stage = Self::locked(shown);
                acts.push(Act::Lock(cause));
            }
            Stage::Engaged | Stage::Shown => {}
        }
        self.settled(acts)
    }

    /// logind said the machine is about to sleep (`true`) or woke
    /// (`false`). Before sleep the screen locks; the inhibitor goes once
    /// the lock is shown, or at once where it is already. On waking the
    /// screen is still locked, and the first frame is the lock screen's.
    pub fn sleep(&mut self, sleeping: bool) -> Vec<Act> {
        self.sleeping = sleeping;
        if sleeping {
            self.lock(Cause::Sleep)
        } else {
            self.settled(Vec::new())
        }
    }

    /// A frame drawn since the lock engaged was flipped onto every lit
    /// output -- or the lock engaged while no output is lit, a blank
    /// screen, a closed lid: the session is locked on the screen, and
    /// logind may be told so and let the machine sleep. The session calls
    /// it once the last lit output flipped such a frame, and at once when
    /// none is lit, for no flip comes then; away from the front, where
    /// none of the session's is lit, the lock takes itself as shown. A
    /// frame of an unlocked screen changes nothing.
    pub fn shown(&mut self) -> Vec<Act> {
        match self.stage {
            Stage::Engaged => self.stage = Stage::Shown,
            Stage::Unlocking { shown: false } => self.stage = Stage::Unlocking { shown: true },
            Stage::Unlocked | Stage::Shown | Stage::Unlocking { shown: true } => {}
        }
        self.settled(Vec::new())
    }

    /// The lock screen said the person is authenticated, and let its lock
    /// go. The session is unlocked once logind holds an inhibitor of sleep
    /// for it -- at once where one is held. While the machine goes to
    /// sleep, or while the session is away from the front, the unlock is
    /// undone: the lock stays, as shown as it was, and the lock screen is
    /// started again. The session reads what logind said before it takes
    /// this step, so that a sleep or a leaving already announced is known.
    pub fn unlocked(&mut self) -> Vec<Act> {
        let shown = self.is_shown();
        match self.stage {
            Stage::Engaged | Stage::Shown if self.sleeping => {
                self.settled(vec![Act::Lock(Cause::Asleep)])
            }
            Stage::Engaged | Stage::Shown if !self.in_front => {
                self.settled(vec![Act::Lock(Cause::Away)])
            }
            Stage::Engaged | Stage::Shown => {
                self.stage = Stage::Unlocking { shown };
                self.settled(Vec::new())
            }
            Stage::Unlocked | Stage::Unlocking { .. } => self.settled(Vec::new()),
        }
    }

    /// The session came to the front of its seat (`true`) or left it,
    /// whichever way it left: leaving locks (D-20261230-0127), an unlock
    /// under way given up, and the lock is shown at once, for none of the
    /// session's outputs is lit away from the front. Back in front, the
    /// lock stays until the person is authenticated there.
    pub fn front(&mut self, in_front: bool) -> Vec<Act> {
        self.in_front = in_front;
        if in_front {
            self.settled(Vec::new())
        } else {
            self.lock(Cause::Left)
        }
    }

    /// logind gave the inhibitor asked for: an unlock waiting for it goes
    /// ahead. Whatever the session holds is held: one no longer wanted is
    /// let go at once.
    pub fn inhibitor_held(&mut self) -> Vec<Act> {
        self.told.inhibitor = Inhibitor::Held;
        self.settled(Vec::new())
    }

    /// logind refused the inhibitor asked for: none is held. `underway`:
    /// it refused as a sleep runs already, which the session learns here
    /// before logind's `PrepareForSleep(true)` is read -- the screen locks
    /// at once, and an unlock waiting for the inhibitor is undone. Any
    /// other refusal is logind's policy: an unlock goes ahead without the
    /// inhibitor. Either way it is asked for again at the next step, not
    /// in this one.
    pub fn inhibitor_refused(&mut self, underway: bool) -> Vec<Act> {
        self.told.inhibitor = Inhibitor::Released;
        let mut acts = Vec::new();
        match self.stage {
            Stage::Unlocking { shown } if underway => {
                self.stage = Self::locked(shown);
                acts.push(Act::Lock(Cause::Asleep));
            }
            Stage::Unlocking { .. } => {
                self.stage = Stage::Unlocked;
                acts.push(Act::Unlock);
            }
            Stage::Unlocked if underway => {
                self.stage = Stage::Engaged;
                acts.push(Act::Lock(Cause::Sleep));
            }
            Stage::Unlocked | Stage::Engaged | Stage::Shown => {}
        }
        self.sleeping |= underway;
        self.told_hint(&mut acts);
        self.released_unwanted(&mut acts);
        acts
    }

    /// The locked stage an unlock under way returns to.
    const fn locked(shown: bool) -> Stage {
        if shown { Stage::Shown } else { Stage::Engaged }
    }

    /// Whether the inhibitor is wanted: the session is in front and its
    /// screen not shown locked -- or an unlock waits for it.
    const fn wants_inhibitor(&self) -> bool {
        self.in_front && !matches!(self.stage, Stage::Shown)
    }

    /// `acts`, followed by what brings the lock, the unlock, the hint and
    /// the inhibitor in line with the invariant: a lock away from the front
    /// shown, none of the session's outputs being lit; an unlock waiting
    /// for the inhibitor done once it is held; the hint true exactly while
    /// shown locked, the inhibitor asked for while wanted and let go while
    /// not. No inhibitor is asked for while a sleep runs: logind refuses it
    /// then. No unlock waits away from the front: leaving gives it up.
    fn settled(&mut self, mut acts: Vec<Act>) -> Vec<Act> {
        if !self.in_front && self.stage == Stage::Engaged {
            self.stage = Stage::Shown;
        }
        if self.is_unlocking() && self.told.inhibitor == Inhibitor::Held {
            self.stage = Stage::Unlocked;
            acts.push(Act::Unlock);
        }
        self.told_hint(&mut acts);
        if self.wants_inhibitor() && self.told.inhibitor == Inhibitor::Released && !self.sleeping {
            self.told.inhibitor = Inhibitor::Asked;
            acts.push(Act::InhibitSleep);
        }
        self.released_unwanted(&mut acts);
        acts
    }

    /// Tells logind the hint, where it changed.
    fn told_hint(&mut self, acts: &mut Vec<Act>) {
        let shown = self.is_shown();
        if shown != self.told.hinted {
            self.told.hinted = shown;
            acts.push(Act::LockedHint(shown));
        }
    }

    /// Lets the inhibitor go, where it is no longer wanted.
    fn released_unwanted(&mut self, acts: &mut Vec<Act>) {
        if !self.wants_inhibitor() && self.told.inhibitor != Inhibitor::Released {
            self.told.inhibitor = Inhibitor::Released;
            acts.push(Act::AllowSleep);
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Act, Cause, ScreenLock};

    /// `acts`, with each inhibitor asked for given at once, as logind
    /// does while no sleep runs.
    fn given(lock: &mut ScreenLock, acts: Vec<Act>) -> Vec<Act> {
        let mut all = Vec::new();
        for act in acts {
            all.push(act);
            if act == Act::InhibitSleep {
                let held = lock.inhibitor_held();
                all.extend(given(lock, held));
            }
        }
        all
    }

    #[test]
    fn the_session_starts_inhibiting_sleep_and_unlocked() {
        let (mut lock, acts) = ScreenLock::started(true);
        assert_eq!(acts, [Act::InhibitSleep]);
        assert_eq!(lock.inhibitor_held(), []);
        assert!(!lock.is_locked());
        assert!(!lock.is_shown());
        assert!(lock.is_inhibiting());
    }

    #[test]
    fn a_session_away_from_the_front_holds_no_inhibitor_and_still_locks() {
        // Started away -- a person's session starting behind the greeter --
        // it is unlocked, and holds nothing.
        let (mut lock, acts) = ScreenLock::started(false);
        assert_eq!(acts, []);
        assert!(!lock.is_locked());
        // A sleep away from the front locks, shown at once: nothing of the
        // session is lit, nothing to wait for.
        assert_eq!(
            lock.sleep(true),
            [Act::Lock(Cause::Sleep), Act::LockedHint(true)]
        );
        let _ = lock.sleep(false);
        // Back in front, shown locked: its first frame is the lock's, and
        // nothing is held up for it.
        assert_eq!(lock.front(true), []);
        assert!(lock.is_shown());
        assert!(!lock.is_inhibiting());
        // Away and back while shown locked: nothing to hold.
        assert_eq!(lock.front(false), []);
        assert_eq!(lock.front(true), []);
    }

    /// Verifies: REQ-LOGIN-180. Technique: state-transition. Oracle: specification.
    ///
    /// Leaving the front locks at that moment, the lock shown at once and
    /// logind told so at the switch -- breaker: the hint told only once a
    /// frame is shown back in front --; back in front nothing is held up,
    /// and only an unlock in front unlocks.
    #[test]
    fn leaving_the_front_locks_and_is_told_at_once() {
        let (mut lock, _) = ScreenLock::started(true);
        let _ = lock.inhibitor_held();
        assert_eq!(
            lock.front(false),
            [
                Act::Lock(Cause::Left),
                Act::LockedHint(true),
                Act::AllowSleep
            ]
        );
        assert!(lock.is_shown());
        assert!(!lock.is_inhibiting());
        assert!(!lock.takes_unlock());
        // Back: still locked, nothing asked of logind.
        assert_eq!(lock.front(true), []);
        assert!(lock.takes_unlock());
        assert!(lock.is_shown());
        assert_eq!(lock.unlocked(), [Act::InhibitSleep]);
        assert_eq!(lock.inhibitor_held(), [Act::Unlock, Act::LockedHint(false)]);
        // A lock already engaged in front -- a key's switch locks before
        // logind is asked -- is shown once the session left.
        assert_eq!(lock.lock(Cause::Switch), [Act::Lock(Cause::Switch)]);
        assert!(!lock.is_shown());
        assert_eq!(lock.front(false), [Act::LockedHint(true), Act::AllowSleep]);
    }

    /// Verifies: REQ-LOGIN-182. Technique: state-transition. Oracle: specification.
    ///
    /// An unlock waiting for its inhibitor as the session leaves is given
    /// up, and the person's word that comes while the session is away is
    /// undone, the lock screen started again -- breaker: the unlock done
    /// away from the front, as it was before leaving locked.
    #[test]
    fn an_unlock_away_from_the_front_is_undone() {
        let (mut lock, _) = ScreenLock::started(true);
        let _ = lock.inhibitor_held();
        let _ = lock.lock(Cause::Keys);
        let _ = lock.shown();
        assert_eq!(lock.unlocked(), [Act::InhibitSleep]);
        assert_eq!(lock.front(false), [Act::Lock(Cause::Left), Act::AllowSleep]);
        assert!(!lock.is_unlocking());
        // The inhibitor given late changes nothing but itself.
        assert_eq!(lock.inhibitor_held(), [Act::AllowSleep]);
        assert!(lock.is_shown());
        assert_eq!(lock.unlocked(), [Act::Lock(Cause::Away)]);
        assert!(lock.is_shown());
        assert!(!lock.is_unlocking());
        // Before the flip, and an unlock waiting then: given up as well.
        let (mut early, _) = ScreenLock::started(true);
        let _ = early.lock(Cause::Keys);
        assert_eq!(early.unlocked(), []);
        assert_eq!(
            early.front(false),
            [
                Act::Lock(Cause::Left),
                Act::LockedHint(true),
                Act::AllowSleep
            ]
        );
        assert!(early.is_shown());
    }

    #[test]
    fn a_lock_is_told_and_lets_sleep_happen_only_once_shown() {
        let (mut lock, _) = ScreenLock::started(true);
        let _ = lock.inhibitor_held();
        assert_eq!(lock.lock(Cause::Keys), [Act::Lock(Cause::Keys)]);
        assert!(lock.is_locked());
        assert!(lock.is_inhibiting());
        // A second lock while locked does nothing.
        assert_eq!(lock.lock(Cause::Asked), []);
        assert_eq!(lock.shown(), [Act::LockedHint(true), Act::AllowSleep]);
        assert!(lock.is_shown());
        // Shown again: nothing new.
        assert_eq!(lock.shown(), []);
        // The unlock asks for the inhibitor first, and is done once held.
        assert_eq!(lock.unlocked(), [Act::InhibitSleep]);
        assert!(lock.is_locked());
        assert!(lock.is_unlocking());
        // A second word while it waits changes nothing.
        assert_eq!(lock.unlocked(), []);
        assert_eq!(lock.inhibitor_held(), [Act::Unlock, Act::LockedHint(false)]);
        assert!(!lock.is_locked());
        // Unlocked again, or shown while unlocked: nothing.
        assert_eq!(lock.unlocked(), []);
        assert_eq!(lock.shown(), []);
    }

    #[test]
    fn sleep_locks_and_waits_for_the_frame_and_a_shown_lock_needs_no_wait() {
        let (mut lock, _) = ScreenLock::started(true);
        let _ = lock.inhibitor_held();
        assert_eq!(lock.sleep(true), [Act::Lock(Cause::Sleep)]);
        assert_eq!(lock.shown(), [Act::LockedHint(true), Act::AllowSleep]);
        // Woken: still locked, nothing to do.
        assert_eq!(lock.sleep(false), []);
        assert!(lock.is_shown());
        // Asleep again while shown locked: nothing held, nothing to wait.
        assert_eq!(lock.sleep(true), []);
        assert!(!lock.is_inhibiting());
    }

    #[test]
    fn an_unlock_before_the_frame_was_shown_never_told_logind_it_was_locked() {
        let (mut lock, _) = ScreenLock::started(true);
        let _ = lock.inhibitor_held();
        let _ = lock.lock(Cause::Asked);
        // The inhibitor is still held: the unlock is done at once.
        assert_eq!(lock.unlocked(), [Act::Unlock]);
        assert!(lock.is_inhibiting());
    }

    #[test]
    fn a_refused_inhibitor_is_asked_for_again_at_the_next_step() {
        let (mut lock, _) = ScreenLock::started(true);
        assert_eq!(lock.inhibitor_refused(false), []);
        assert!(!lock.is_inhibiting());
        assert_eq!(
            lock.lock(Cause::Keys),
            [Act::Lock(Cause::Keys), Act::InhibitSleep]
        );
        assert_eq!(lock.inhibitor_refused(false), []);
        // Nothing to let go once shown.
        assert_eq!(lock.shown(), [Act::LockedHint(true)]);
        // An unlock refused its inhibitor by logind's policy goes ahead.
        assert_eq!(lock.unlocked(), [Act::InhibitSleep]);
        assert_eq!(
            lock.inhibitor_refused(false),
            [Act::Unlock, Act::LockedHint(false)]
        );
        assert!(!lock.is_locked());
    }

    #[test]
    fn an_unlock_while_the_machine_goes_to_sleep_locks_again() {
        let (mut lock, _) = ScreenLock::started(true);
        let _ = lock.inhibitor_held();
        let _ = lock.lock(Cause::Keys);
        let _ = lock.shown();
        assert_eq!(lock.sleep(true), []);
        assert_eq!(lock.unlocked(), [Act::Lock(Cause::Asleep)]);
        assert!(lock.is_shown());
        assert!(!lock.is_inhibiting());
        assert!(!lock.takes_unlock());
        // Woken, the next unlock is one.
        assert_eq!(lock.sleep(false), []);
        let acts = lock.unlocked();
        assert_eq!(
            given(&mut lock, acts),
            [Act::InhibitSleep, Act::Unlock, Act::LockedHint(false)]
        );
        // A sleep before the flip: locked again, still waiting for it.
        let _ = lock.sleep(true);
        assert_eq!(lock.unlocked(), [Act::Lock(Cause::Asleep)]);
        assert!(lock.is_locked());
        assert!(!lock.is_shown());
        assert!(lock.is_inhibiting());
    }

    #[test]
    fn an_unlock_as_a_sleep_begins_unread_is_undone_by_logind_s_refusal() {
        // The lid closed; logind's PrepareForSleep(true) is not read yet
        // when the lock screen's yes comes.
        let (mut lock, _) = ScreenLock::started(true);
        let _ = lock.inhibitor_held();
        let _ = lock.lock(Cause::Keys);
        let _ = lock.shown();
        assert_eq!(lock.unlocked(), [Act::InhibitSleep]);
        // logind refuses: the sleep runs. Nothing of the session was drawn.
        assert_eq!(lock.inhibitor_refused(true), [Act::Lock(Cause::Asleep)]);
        assert!(lock.is_shown());
        assert!(!lock.is_unlocking());
        // The sleep, read late, changes nothing; nor does another yes.
        assert_eq!(lock.sleep(true), []);
        assert_eq!(lock.unlocked(), [Act::Lock(Cause::Asleep)]);
        // Woken, the unlock is one.
        let _ = lock.sleep(false);
        assert_eq!(lock.unlocked(), [Act::InhibitSleep]);
        assert_eq!(lock.inhibitor_held(), [Act::Unlock, Act::LockedHint(false)]);
    }

    #[test]
    fn a_sleep_refused_to_an_unlocked_session_locks_it_at_once() {
        let (mut lock, _) = ScreenLock::started(true);
        assert_eq!(lock.inhibitor_refused(true), [Act::Lock(Cause::Sleep)]);
        assert!(lock.is_locked());
        // No inhibitor is asked for while the sleep runs.
        assert_eq!(lock.shown(), [Act::LockedHint(true)]);
        assert_eq!(lock.sleep(true), []);
        assert_eq!(lock.sleep(false), []);
        // A refusal while locked changes nothing but the inhibitor.
        let _ = lock.front(false);
        assert_eq!(lock.inhibitor_refused(true), []);
    }

    #[test]
    fn a_lock_or_a_sleep_while_an_unlock_waits_gives_it_up() {
        let (mut lock, _) = ScreenLock::started(true);
        let _ = lock.inhibitor_held();
        let _ = lock.lock(Cause::Asked);
        // Not yet shown, the inhibitor refused before: the unlock waits.
        assert_eq!(lock.inhibitor_refused(false), []);
        assert_eq!(lock.unlocked(), [Act::InhibitSleep]);
        assert_eq!(lock.lock(Cause::Keys), [Act::Lock(Cause::Keys)]);
        assert!(!lock.is_unlocking());
        assert!(!lock.is_shown());
        let _ = lock.inhibitor_held();
        let _ = lock.shown();
        // Shown: an unlock waits for the inhibitor; the frame of an unlock
        // under way changes nothing; then a sleep gives it up.
        assert_eq!(lock.unlocked(), [Act::InhibitSleep]);
        assert_eq!(lock.shown(), []);
        assert_eq!(lock.sleep(true), [Act::Lock(Cause::Sleep), Act::AllowSleep]);
        assert!(lock.is_shown());
        // An unlock waiting before the flip takes the flip.
        let (mut early, _) = ScreenLock::started(true);
        let _ = early.lock(Cause::Keys);
        assert_eq!(early.unlocked(), []);
        assert_eq!(early.shown(), [Act::LockedHint(true)]);
        assert!(early.is_unlocking());
        assert_eq!(
            early.inhibitor_held(),
            [Act::Unlock, Act::LockedHint(false)]
        );
    }

    #[test]
    fn an_inhibitor_held_once_no_longer_wanted_is_let_go() {
        let (mut lock, _) = ScreenLock::started(true);
        let _ = lock.inhibitor_held();
        let _ = lock.lock(Cause::Keys);
        let _ = lock.shown();
        assert!(!lock.is_inhibiting());
        assert_eq!(lock.inhibitor_held(), [Act::AllowSleep]);
        assert!(!lock.is_inhibiting());
    }

    #[test]
    fn each_cause_is_said() {
        assert_eq!(Cause::Asked.said(), "as logind asked");
        assert_eq!(Cause::Sleep.said(), "before the machine sleeps");
        assert_eq!(Cause::Keys.said(), "as Super+L asked");
        assert_eq!(
            Cause::Asleep.said(),
            "again: it was unlocked as the machine went to sleep"
        );
        assert_eq!(
            Cause::Kept.said(),
            "as the compositor before this one left it"
        );
        assert_eq!(Cause::Client.said(), "as a lock client asked");
        assert_eq!(
            Cause::Switch.said(),
            "before the virtual terminal is switched"
        );
        assert_eq!(Cause::Left.said(), "as the session left the front");
        assert_eq!(
            Cause::Away.said(),
            "again: it was unlocked while the session was away from the front"
        );
    }

    /// One step the session may take.
    #[derive(Debug, Clone)]
    enum Step {
        Front(bool),
        Lock(Cause),
        Sleep(bool),
        Shown,
        Unlocked,
    }

    /// logind's answer to an inhibitor asked for.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Answer {
        Held,
        Refused,
        Underway,
    }

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            prop_oneof![
                Just(Cause::Asked),
                Just(Cause::Sleep),
                Just(Cause::Keys),
                Just(Cause::Kept),
                Just(Cause::Client),
                Just(Cause::Switch)
            ]
            .prop_map(Step::Lock),
            any::<bool>().prop_map(Step::Sleep),
            any::<bool>().prop_map(Step::Front),
            Just(Step::Shown),
            Just(Step::Unlocked),
        ]
    }

    fn answer() -> impl Strategy<Value = Answer> {
        prop_oneof![
            4 => Just(Answer::Held),
            1 => Just(Answer::Refused),
            1 => Just(Answer::Underway),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever happens, in whatever order, logind answering each
        /// inhibitor asked for as it may: logind is told locked exactly
        /// while the lock is shown; the session is unlocked only in front,
        /// with an inhibitor held or past logind's policy, and never while
        /// a sleep runs; the screen is locked while a sleep runs; once the
        /// session left the front, it is locked and shown so for as long
        /// as it is away, and a lock away is shown at once
        /// (D-20261230-0127); sleep is inhibited exactly while the session
        /// is in front and the lock not shown, or an unlock waits, once
        /// logind gave what was asked; every `Lock` comes from an unlocked
        /// screen, an unlock given up, or one undone during sleep or away
        /// from the front.
        #[test]
        fn the_inhibitor_and_the_hint_follow_the_shown_lock(
            in_front in any::<bool>(),
            steps in proptest::collection::vec(step(), 0..64),
            answers in proptest::collection::vec(answer(), 1..16),
        ) {
            let (mut lock, acts) = ScreenLock::started(in_front);
            let mut front = in_front;
            let mut held = false;
            let mut hinted = false;
            let mut sleeping = false;
            // Whether the session left the front since it was last there.
            let mut left = false;
            let mut answers = answers.iter().copied().cycle();
            let mut pending = acts;
            for step in std::iter::once(None).chain(steps.into_iter().map(Some)) {
                let was_locked = lock.is_locked();
                let was_unlocking = lock.is_unlocking();
                if let Some(step) = &step {
                    pending = match *step {
                        Step::Front(now) => {
                            front = now;
                            left = !now;
                            lock.front(now)
                        }
                        Step::Lock(cause) => lock.lock(cause),
                        Step::Sleep(now) => {
                            sleeping = now;
                            lock.sleep(now)
                        }
                        Step::Shown => lock.shown(),
                        Step::Unlocked => lock.unlocked(),
                    };
                }
                let mut refused = false;
                let mut index = 0;
                while index < pending.len() {
                    let act = pending[index];
                    index += 1;
                    match act {
                        Act::Lock(Cause::Asleep) => {
                            prop_assert!(was_locked && sleeping);
                        }
                        Act::Lock(Cause::Away) => {
                            prop_assert!(was_locked && !front);
                        }
                        Act::Lock(_) => prop_assert!(!was_locked || was_unlocking),
                        Act::Unlock => {
                            prop_assert!(was_locked && !sleeping && front);
                            prop_assert!(held || refused);
                        }
                        Act::InhibitSleep => {
                            prop_assert!(!held && !sleeping);
                            let more = match answers.next() {
                                Some(Answer::Held) => {
                                    held = true;
                                    lock.inhibitor_held()
                                }
                                Some(Answer::Refused) => {
                                    refused = true;
                                    lock.inhibitor_refused(false)
                                }
                                Some(Answer::Underway) | None => {
                                    refused = true;
                                    sleeping = true;
                                    lock.inhibitor_refused(true)
                                }
                            };
                            pending.extend(more);
                        }
                        Act::AllowSleep => {
                            prop_assert!(held);
                            held = false;
                        }
                        Act::LockedHint(told) => {
                            prop_assert_ne!(told, hinted);
                            hinted = told;
                        }
                    }
                }
                prop_assert_eq!(hinted, lock.is_shown());
                prop_assert_eq!(held, lock.is_inhibiting());
                prop_assert!(!sleeping || lock.is_locked());
                prop_assert_eq!(lock.takes_unlock(), front && !sleeping);
                prop_assert!(!left || (lock.is_shown() && !lock.is_unlocking()));
                prop_assert!(front || !lock.is_locked() || lock.is_shown());
                let wanted = front && (!lock.is_shown() || lock.is_unlocking());
                if sleeping || refused {
                    prop_assert!(!held || wanted);
                } else {
                    prop_assert_eq!(held, wanted);
                }
            }
        }
    }
}
