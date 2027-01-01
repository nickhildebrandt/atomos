// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The reference compositor's answers to the session lock and to security
//! contexts: every lock accepted while none holds the session, `locked`
//! sent at the next frame shown, each lock surface configured again at
//! each configure, and every committed context kept.

use atomos_wayland::security_context::{
    SecurityContext, SecurityContextHandler, SecurityContextState,
};
use atomos_wayland::session_lock::{
    LockSurface, SessionLockHandler, SessionLockState, SessionLocker,
};

use crate::{Conduct, Harness};

impl Harness {
    /// The lock's part of a frame shown: the holder told it is locked.
    pub(crate) fn present_lock(&self) {
        if let Some(holder) = self.session_lock.holder() {
            let _ = holder.send_locked();
        }
    }

    /// The lock's part of a configure: each lock surface told its size
    /// again.
    pub(crate) fn configure_lock(&self) {
        for surface in self.session_lock.lock_surfaces() {
            if let Some(size) = surface.acknowledged() {
                let _serial = surface.send_configure(size);
            }
        }
    }
}

impl SessionLockHandler for Harness {
    fn session_lock_state(&mut self) -> &mut SessionLockState {
        &mut self.session_lock
    }

    /// Accepted where the harness accepts locks -- which holds only while
    /// none holds the session --, and kept.
    fn lock_requested(&mut self, locker: SessionLocker) {
        if self.accept_locks {
            let accepted = locker.accept();
            // A test asks for a lock only while none holds the session; a
            // fuzz input may ask while one does, and that lock is refused.
            assert!(
                accepted || self.conduct == Conduct::Acting,
                "a lock asked for while none holds is accepted"
            );
        }
        self.lockers.push(locker);
    }

    fn lock_surface_created(&mut self, surface: LockSurface) {
        self.lock_surfaces.push(surface);
    }

    fn unlocked(&mut self) {
        self.unlocks += 1;
    }

    fn lock_abandoned(&mut self) {
        self.abandonments += 1;
    }
}

impl SecurityContextHandler for Harness {
    fn security_context_state(&mut self) -> &mut SecurityContextState {
        &mut self.security_context
    }

    fn context_committed(&mut self, context: SecurityContext) {
        self.contexts.push(context);
    }
}

#[cfg(test)]
mod tests {
    use atomos_wayland::access::Access;
    use atomos_wayland_protocols::role::ShellRole;

    use crate::wire::{ACT_BASE, Driver, Ending};

    /// The lock role's objects, in the order the client holds them: the
    /// compositor (0), `wl_shm` (1), the output (2), the manager (3).
    fn locking() -> Driver {
        Driver::new(
            Access::Shell(ShellRole::Lock),
            &[
                "wl_compositor",
                "wl_shm",
                "wl_output",
                "ext_session_lock_manager_v1",
            ],
        )
        .expect("the harness")
    }

    /// A surface (4), a lock (5), the surface made the output's lock
    /// surface (6) and its configure acknowledged.
    const LOCK_SURFACE: [u8; 11] = [0, 0, 3, 1, 5, 1, 4, 2, 6, 1, 1];

    #[test]
    fn a_lock_holds_the_session_past_the_next_frame_and_unlocks() {
        let mut driver = locking();
        // lock; a frame shown; unlock_and_destroy.
        assert_eq!(driver.run(&[3, 1, ACT_BASE + 1]), Ending::Served);
        let holder = driver.harness().session_lock.holder().expect("a holder");
        assert!(holder.is_active());
        assert!(driver.harness().session_lock.is_locked());
        assert_eq!(driver.run(&[4, 2]), Ending::Served);
        assert!(!driver.harness().session_lock.is_locked());
    }

    #[test]
    fn a_lock_surface_is_configured_again_at_each_configure() {
        let mut driver = locking();
        let mut input = LOCK_SURFACE.to_vec();
        // A configure, acknowledged again by the latest serial.
        input.extend([ACT_BASE, 6, 1, 1]);
        assert_eq!(driver.run(&input), Ending::Served);
        assert_eq!(driver.harness().session_lock.lock_surfaces().len(), 1);
    }

    #[test]
    fn a_lock_surface_not_yet_acknowledged_is_not_configured_again() {
        let mut driver = locking();
        // The lock surface made, its first configure unanswered; a
        // configure act; then the first acknowledged.
        let mut input = LOCK_SURFACE[..8].to_vec();
        input.extend([ACT_BASE, 6, 1, 1]);
        assert_eq!(driver.run(&input), Ending::Served);
        let surfaces = driver.harness().session_lock.lock_surfaces();
        assert!(surfaces[0].acknowledged().is_some());
    }

    #[test]
    fn a_lock_surface_committed_without_a_buffer_ends_the_client() {
        let mut driver = locking();
        let mut input = LOCK_SURFACE.to_vec();
        input.extend([4, 6]);
        assert_eq!(
            driver.run(&input),
            Ending::Ended(Some(("ext_session_lock_surface_v1".to_owned(), 1)))
        );
        assert!(driver.is_still_serving());
    }

    #[test]
    fn a_committed_context_is_kept() {
        let mut driver = Driver::new(
            Access::Shell(ShellRole::Launcher),
            &["wp_security_context_manager_v1"],
        )
        .expect("the harness");
        // create_listener on a listening socket and a socket pair's end;
        // commit.
        assert_eq!(driver.run(&[0, 1, 1, 3, 1, 4]), Ending::Served);
        assert_eq!(driver.harness().contexts.len(), 1);
        assert_eq!(driver.harness().security_context.live(), 1);
    }
}
