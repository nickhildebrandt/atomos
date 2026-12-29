// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The session lock (`ext_session_lock_v1`), as the compositor keeps it:
//! fail closed (rules R22.36, desktop-quality SE-20, SE-21).
//!
//! - **Locking.** A lock is accepted where no other holds the session --
//!   only the lock client's role sees the global (`atomos_wayland::access`)
//!   -- and from then on nothing but its lock surfaces is drawn or takes
//!   input: no window, no popup; every grab is ended, and every question
//!   of the protected dialog open then is ended; one asked while the
//!   session is locked shows above it (`prompt`).
//!   Where a lock surface is missing, the background's solid colour shows.
//! - **The session's picture gone.** As it locks, the screen is told to
//!   draw from then on into buffers that never held the session's picture
//!   ([`Desktop::take_renewal`], decision 0293, rule 4), so that the frame
//!   `locked` waits for is in one of them, and the buffers that held the
//!   session go as it replaces them.
//! - **`locked` only once shown.** The lock is told `locked` only after a
//!   frame drawn since it was accepted was presented on every output -- a
//!   frame that shows no window; the session counts the outputs -- so that
//!   a lock client which releases a sleep inhibitor on `locked` never lets
//!   the machine sleep with the session on screen (SE-20; cosmic-comp's
//!   defect class, CVE-2016-1000002).
//! - **Unlocking.** Only the lock that holds the session unlocks it, by
//!   `unlock_and_destroy`, which the protocol module allows only after
//!   `locked`. A lock whose client dies, or that is destroyed without
//!   unlocking, leaves the session locked, its surfaces gone and the solid
//!   colour shown (SE-21); a new lock client's lock is then accepted and may
//!   unlock it. Starting that client again is not the compositor's: the
//!   lock client's start is the lock screen's integration (roadmap
//!   M22.109).
//! - **Kept across a restart.** Each change is recorded before the lock
//!   engages and after it is released ([`crate::lock_record`]), and a
//!   compositor that comes back to a session not known to be unlocked --
//!   locked, or its lock changing -- starts locked, held by no lock, before
//!   it accepts input or draws a client ([`Desktop::keep_lock`]): the same
//!   state a lock client's death leaves, which a new lock client's lock may
//!   unlock.

use atomos_journal::Said;
use atomos_wayland::session_lock::{
    LockSurface, SessionLockHandler, SessionLockState, SessionLocker,
};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;

use super::{Changed, Desktop, Placed};
use crate::lock_record::Record;
use crate::questions::Cancel;

/// What the compositor holds of the session lock beyond the protocol's
/// state.
#[derive(Debug, Default)]
pub(super) struct Lock {
    /// Whether the session is locked: from a lock's acceptance until it
    /// unlocks, through a lock client's death.
    engaged: bool,
    /// The lock accepted and not yet told `locked`: told once a frame
    /// drawn since was presented.
    awaiting: Option<SessionLocker>,
    /// Whether the screen is yet to be told to renew its buffers for the
    /// lock: from the lock's engaging until the next frame.
    renewal: bool,
    /// Where whether the session is locked is kept across a restart.
    record: Record,
    /// When it locked or unlocked, in the session's time, and which, until
    /// the session takes it: what was typed before it is not handed on
    /// after it ([`crate::input::gate`]).
    changed: Option<(i64, bool)>,
    /// How many times the session locked: what a capture taken before a
    /// lock is told by ([`Desktop::locks`]).
    engagements: u64,
}

impl Lock {
    /// Whether the session is locked.
    pub(super) const fn is_engaged(&self) -> bool {
        self.engaged
    }

    /// The lines said since the last call, taken.
    pub(super) fn take_said(&mut self) -> Vec<Said> {
        self.record.take_said()
    }
}

impl Desktop {
    /// Keeps the session's lock in `record` from here on, and starts it as
    /// the record handed back says ([`Record::start`]): locked, held by no
    /// lock -- nothing drawn but the solid colour, no input reaching any
    /// client -- where the compositor before this one left the session
    /// locked or changing its lock; else unlocked, and recorded so. Called
    /// before the first client is served and the first frame drawn.
    pub fn keep_lock(&mut self, record: Record) {
        let locked = record.start().is_locked();
        self.lock.record = record;
        if locked {
            self.engage();
        } else {
            self.lock.record.record(false);
        }
    }

    /// When the session locked or unlocked since this was last asked, in
    /// the time of the dispatch that did it, and whether it locked: what
    /// the seat brought from before it is not handed on
    /// ([`crate::input::gate`]).
    pub const fn take_lock_change(&mut self) -> Option<(i64, bool)> {
        self.lock.changed.take()
    }

    /// Whether the session is locked: nothing but the lock screen shows.
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.lock.is_engaged()
    }

    /// How many times the session locked since the compositor started --
    /// a lock it started in counted: a capture or a stream taken while it
    /// was one count delivers nothing of the session once it is another
    /// (`crate::capture`; the security list's L13), whether or not the
    /// session was unlocked meanwhile.
    #[must_use]
    pub const fn locks(&self) -> u64 {
        self.lock.engagements
    }

    /// Whether a lock waits for a frame to be shown before it is told
    /// `locked`: what the frame about to be drawn is for.
    #[must_use]
    pub const fn awaits_lock_frame(&self) -> bool {
        self.lock.awaiting.is_some()
    }

    /// Whether the screen is to renew its buffers before the next frame --
    /// the session locked since the last -- and that it was told so.
    pub fn take_renewal(&mut self) -> bool {
        std::mem::take(&mut self.lock.renewal)
    }

    /// A frame drawn while a lock waited for one was presented on every
    /// output: the lock is told `locked`.
    pub fn lock_frame_presented(&mut self) {
        if let Some(locker) = self.lock.awaiting.take() {
            // A lock no longer holding the session, or gone, is told
            // nothing; the session stays as it is.
            let _told = locker.send_locked();
        }
    }

    /// The lock surfaces shown, each over the whole of its output.
    pub(super) fn placed_lock(&self) -> Vec<Placed> {
        self.session_lock
            .lock_surfaces()
            .into_iter()
            .filter(LockSurface::is_mapped)
            .map(|surface| Placed::Surface {
                root: surface.wl_surface().clone(),
                at: surface.output().state().location,
                clip: None,
                shadow: false,
                into: None,
                opacity: 1.0,
            })
            .collect()
    }

    /// The lock surface that has the keyboard: the first shown.
    pub(super) fn lock_keyboard(&self) -> Option<WlSurface> {
        self.session_lock
            .lock_surfaces()
            .into_iter()
            .find(LockSurface::is_mapped)
            .map(|surface| surface.wl_surface().clone())
    }

    /// A lock surface committed: the screen changes with it.
    pub(super) fn lock_committed(&mut self, surface: &WlSurface) {
        let _ = surface;
        self.changed = Changed::Places;
        self.pointer.stale = true;
        self.focus_keyboard();
    }

    /// The session locks: both selections are unset first, while the
    /// client that has the keyboard still has it, so that it is told there
    /// is none before any step moves the focus -- leaving the overview
    /// does, and so does dismissing the popups (decision 0303, item 1);
    /// then every grab ends -- a popup's, the pointer's implicit one, a
    /// move, a resize, a snap and a drag, its target told it left and its
    /// source that it was cancelled -- the last press grants nothing any
    /// more, the switcher's popup and the overview go, and only the lock
    /// screen shows and takes input from the next frame on. While locked
    /// no selection is set and no drag granted (`transfer`).
    fn engage(&mut self) {
        // Recorded first: a crash from here on comes back locked.
        self.lock.record.record(true);
        self.seat.unset_selections();
        self.show_overview(false);
        self.lock.engaged = true;
        self.lock.changed = Some((self.dispatched_us, true));
        self.lock.engagements = self.lock.engagements.wrapping_add(1);
        self.lock.renewal = true;
        // Every question open as the session locks is ended, the keyboard
        // going from it to the lock screen and no window between: one
        // asked while it is locked shows above the lock screen (roadmap
        // M22.227).
        self.cancel_prompts(Cancel::Locked);
        self.dismiss_popups();
        self.end_pointer_grabs();
        self.pressed = None;
        self.management.switcher = None;
        self.changed = Changed::Places;
        self.focus_keyboard();
    }
}

impl SessionLockHandler for Desktop {
    fn session_lock_state(&mut self) -> &mut SessionLockState {
        &mut self.session_lock
    }

    fn lock_requested(&mut self, locker: SessionLocker) {
        // The module asks in the request that made the lock, while no lock
        // holds the session: accepted. Were it not -- its client gone --
        // the module has told it `finished` itself, and the session locks
        // all the same, held by no lock, as a lock abandoned leaves it:
        // fail closed.
        self.lock.awaiting = locker.accept().then_some(locker);
        self.engage();
    }

    fn unlocked(&mut self) {
        self.lock.engaged = false;
        self.lock.changed = Some((self.dispatched_us, false));
        self.lock.awaiting = None;
        // Recorded once released: a crash before this comes back locked.
        self.lock.record.record(false);
        self.changed = Changed::Places;
        self.pointer.stale = true;
        self.focus_keyboard();
    }

    fn lock_abandoned(&mut self) {
        // Fail closed: the session stays locked, the solid colour where the
        // surfaces were.
        self.lock.awaiting = None;
        self.changed = Changed::Places;
        self.pointer.stale = true;
        self.focus_keyboard();
    }
}
