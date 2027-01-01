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
//! - **The session's own lock.** A session that locks itself -- on
//!   logind's `Lock`, before the machine sleeps and on Super+L, as its
//!   screen lock's policy says (`screen_lock`, `session::locking`) --
//!   engages the same lock at once, with no lock client
//!   ([`Desktop::lock_now`]), and holds it -- a lock client's lock it
//!   takes as its own as well: a lock client's `unlock_and_destroy` ends
//!   that client's lock alone, never the session's, which only the
//!   session's own unlock ends ([`Desktop::unlock_now`]), once the person
//!   was authenticated and no lock client's lock holds the session any
//!   more (R22.36 as amended 2026-12-29). Its policy is told once a frame
//!   drawn since was presented on every output, as a lock client is told
//!   `locked`.
//! - **Kept across a restart.** Each change is recorded before the lock
//!   engages and after it is released ([`crate::lock_record`]), and a
//!   compositor that comes back to a session not known to be unlocked --
//!   locked, or its lock changing -- starts locked, held by no lock, before
//!   it accepts input or draws a client ([`Desktop::keep_lock`]): the same
//!   state a lock client's death leaves, which a new lock client's lock may
//!   unlock -- unless the session locks itself, whose policy takes the lock
//!   as its own at once ([`Desktop::lock_now`]), so that only the person's
//!   authentication ends it.

use atomos_journal::Said;
use atomos_wayland::session_lock::{
    LockSurface, SessionLockHandler, SessionLockState, SessionLocker,
};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;

use super::{Changed, Desktop, Placed};
use crate::lock_record::Record;
use crate::questions::Cancel;

/// Whether the session is locked, and who holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Holding {
    /// Not locked.
    #[default]
    Unlocked,
    /// Locked, held by a lock client's lock or by none -- its client gone,
    /// or the compositor before this one left the session so -- until a
    /// lock unlocks it.
    Locked,
    /// Locked, held by the session itself ([`Desktop::lock_now`]): only its
    /// own unlock lets it go ([`Desktop::unlock_now`]).
    Held,
}

/// What the compositor holds of the session lock beyond the protocol's
/// state.
#[derive(Debug, Default)]
pub(super) struct Lock {
    /// Whether the session is locked, and who holds it: from a lock's
    /// acceptance until it unlocks, through a lock client's death.
    holding: Holding,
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
    /// Whether the session's own lock waits for a frame drawn since it
    /// locked to be presented on every output.
    shown_awaited: bool,
    /// What lock clients did since the session last asked.
    client: ClientWord,
}

/// What lock clients did since the session last asked: what the session's
/// own lock follows (`session::locking`).
#[derive(Debug, Default)]
struct ClientWord {
    /// A lock client's lock was accepted.
    locked: bool,
    /// A lock client unlocked its lock while the session held its own.
    let_go: bool,
}

impl Lock {
    /// Whether the session is locked.
    pub(super) const fn is_engaged(&self) -> bool {
        !matches!(self.holding, Holding::Unlocked)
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
    /// `locked` -- a lock client's, or the session's own: what the frame
    /// about to be drawn is for.
    #[must_use]
    pub const fn awaits_lock_frame(&self) -> bool {
        self.lock.awaiting.is_some() || self.lock.shown_awaited
    }

    /// Whether the screen is to renew its buffers before the next frame --
    /// the session locked since the last -- and that it was told so.
    pub fn take_renewal(&mut self) -> bool {
        std::mem::take(&mut self.lock.renewal)
    }

    /// A frame drawn while a lock waited for one was presented on every
    /// output: a lock client's lock is told `locked`. Returns whether the
    /// session's own lock waited for it ([`Desktop::lock_now`]): its policy
    /// is told the lock is shown.
    pub fn lock_frame_presented(&mut self) -> bool {
        if let Some(locker) = self.lock.awaiting.take() {
            // A lock no longer holding the session, or gone, is told
            // nothing; the session stays as it is.
            let _told = locker.send_locked();
        }
        std::mem::take(&mut self.lock.shown_awaited)
    }

    /// The session locks itself, as its screen lock's policy says: engaged
    /// at once where it is not, from the next frame on nothing of the
    /// session drawn and no input given it, with no lock client; where a
    /// lock engaged it already, every output draws anew. Held by the
    /// session from here on: a lock client's `unlock_and_destroy` no longer
    /// unlocks it, only [`Desktop::unlock_now`]. A frame drawn since is
    /// awaited on every output ([`Desktop::lock_frame_presented`]).
    pub fn lock_now(&mut self) {
        if self.lock.is_engaged() {
            self.redraw();
        } else {
            self.engage();
        }
        self.lock.holding = Holding::Held;
        self.lock.shown_awaited = true;
    }

    /// The session lets its own lock go, as its screen lock's policy says
    /// once the person was authenticated and no lock client's lock holds
    /// the session ([`Desktop::lock_client_holds`]): unlocked. Were a lock
    /// client's lock to hold it still, it would stay locked until that lock
    /// unlocks it (fail closed).
    pub fn unlock_now(&mut self) {
        self.lock.shown_awaited = false;
        self.lock.holding = Holding::Locked;
        if !self.session_lock.is_locked() {
            self.release();
        }
    }

    /// The session gives up its own hold of the lock, its policy gone --
    /// the session turned out a kiosk's or a greeter's, which never lock
    /// themselves: a session locked stays locked, held by no lock until a
    /// lock unlocks it, as a lock client's death leaves it (fail closed).
    pub fn let_go_own_hold(&mut self) {
        self.lock.shown_awaited = false;
        if self.lock.holding == Holding::Held {
            self.lock.holding = Holding::Locked;
        }
    }

    /// Whether a lock client's lock holds the session: one accepted and not
    /// unlocked, its client alive or gone -- a lock abandoned holds the
    /// session until another lock unlocks it.
    #[must_use]
    pub fn lock_client_holds(&self) -> bool {
        self.session_lock.is_locked()
    }

    /// Whether a lock client's lock was accepted since this was last asked.
    pub const fn take_client_locked(&mut self) -> bool {
        let locked = self.lock.client.locked;
        self.lock.client.locked = false;
        locked
    }

    /// Whether a lock client unlocked its lock, while the session held its
    /// own, since this was last asked.
    pub const fn take_client_let_go(&mut self) -> bool {
        let let_go = self.lock.client.let_go;
        self.lock.client.let_go = false;
        let_go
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
        if self.lock.holding == Holding::Unlocked {
            self.lock.holding = Holding::Locked;
        }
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
        self.touch_cancel();
        self.tools_leave();
        self.pressed = None;
        self.management.switcher = None;
        self.changed = Changed::Places;
        self.focus_keyboard();
    }

    /// The session unlocks: nothing holds it any more, and from the next
    /// frame on it is drawn and takes input again.
    fn release(&mut self) {
        self.lock.holding = Holding::Unlocked;
        self.lock.changed = Some((self.dispatched_us, false));
        // Recorded once released: a crash before this comes back locked.
        self.lock.record.record(false);
        self.changed = Changed::Places;
        self.pointer.stale = true;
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
        self.lock.client.locked = true;
        self.engage();
    }

    fn unlocked(&mut self) {
        self.lock.awaiting = None;
        if self.lock.holding == Holding::Held {
            // The session holds the lock itself: only its own unlock lets
            // it go, which follows the person's authentication. The lock's
            // surfaces are gone, the solid colour shown.
            self.lock.client.let_go = true;
            self.lock_abandoned();
        } else {
            self.release();
        }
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
