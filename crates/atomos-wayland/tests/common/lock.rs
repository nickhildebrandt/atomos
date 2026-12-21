// SPDX-License-Identifier: Apache-2.0

//! The tests' compositor's answers to the session lock and to security
//! contexts: a lock accepted at once where the test lets it be, each call
//! kept for the test to read.

use atomos_wayland::security_context::{
    SecurityContext, SecurityContextHandler, SecurityContextState,
};
use atomos_wayland::session_lock::{
    LockSurface, SessionLockHandler, SessionLockState, SessionLocker,
};

use crate::common::server::Server;

impl SessionLockHandler for Server {
    fn session_lock_state(&mut self) -> &mut SessionLockState {
        &mut self.session_lock
    }

    fn lock_requested(&mut self, locker: SessionLocker) {
        if self.accept_locks {
            assert!(
                locker.accept(),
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

impl SecurityContextHandler for Server {
    fn security_context_state(&mut self) -> &mut SecurityContextState {
        &mut self.security_context
    }

    fn context_committed(&mut self, context: SecurityContext) {
        self.contexts.push(context);
    }
}

atomos_wayland::delegate_session_lock!(Server);
atomos_wayland::delegate_security_context!(Server);

mod heard {
    //! The client's side: what a lock and a lock surface are told.

    use atomos_wayland_protocols::ext_session_lock::client::ext_session_lock_manager_v1::ExtSessionLockManagerV1;
    use atomos_wayland_protocols::ext_session_lock::client::ext_session_lock_surface_v1::{
        self, ExtSessionLockSurfaceV1,
    };
    use atomos_wayland_protocols::ext_session_lock::client::ext_session_lock_v1::{
        self, ExtSessionLockV1,
    };
    use atomos_wayland_protocols::security_context::client::wp_security_context_manager_v1::WpSecurityContextManagerV1;
    use atomos_wayland_protocols::security_context::client::wp_security_context_v1::WpSecurityContextV1;
    use wayland_client::{Connection, Dispatch, Proxy, QueueHandle};

    use crate::common::client::{Event, Heard};

    impl Dispatch<ExtSessionLockV1, ()> for Heard {
        fn event(
            state: &mut Self,
            lock: &ExtSessionLockV1,
            event: ext_session_lock_v1::Event,
            _data: &(),
            _connection: &Connection,
            _queue: &QueueHandle<Self>,
        ) {
            state.events.push(Event::Lock(lock.id(), event));
        }
    }

    impl Dispatch<ExtSessionLockSurfaceV1, ()> for Heard {
        fn event(
            state: &mut Self,
            surface: &ExtSessionLockSurfaceV1,
            event: ext_session_lock_surface_v1::Event,
            _data: &(),
            _connection: &Connection,
            _queue: &QueueHandle<Self>,
        ) {
            state.events.push(Event::LockSurface(surface.id(), event));
        }
    }

    wayland_client::delegate_noop!(Heard: ExtSessionLockManagerV1);
    wayland_client::delegate_noop!(Heard: WpSecurityContextManagerV1);
    wayland_client::delegate_noop!(Heard: WpSecurityContextV1);
}

/// The compositor that keeps every default: each lock accepted and told
/// `locked` at once, nothing else heard.
impl SessionLockHandler for crate::common::server::Quiet {
    fn session_lock_state(&mut self) -> &mut SessionLockState {
        &mut self.session_lock
    }

    fn lock_requested(&mut self, locker: SessionLocker) {
        assert!(locker.accept());
        assert!(locker.send_locked());
    }

    fn unlocked(&mut self) {}
}

atomos_wayland::delegate_session_lock!(crate::common::server::Quiet);
