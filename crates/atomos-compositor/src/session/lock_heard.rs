// SPDX-License-Identifier: GPL-3.0-or-later

//! Who hears the lock change (D-20261230-1224-2): the compositor's
//! interfaces signal every change of the lock to the session's bus
//! (`crate::interfaces::lock`), and serve only at the turns their socket
//! or their ping brings. So the session pings them at the end of each turn
//! whose lock differs from the one it last woke them for -- once per
//! change, nothing while the lock stays as it is.

use atomos_event_loop::Ping;

use super::{Screen, Session};

/// The ping that wakes the interfaces, and the lock it last woke them for.
#[derive(Debug, Default)]
pub(super) struct LockHeard {
    heard: Option<(Ping, bool)>,
}

impl<S: Screen> Session<S> {
    /// The interfaces' `ping`, which the session wakes at each change of
    /// the lock from now on; none once the interfaces ended.
    pub fn hear_lock_by(&mut self, ping: Option<Ping>) {
        let locked = self.desktop.is_locked();
        self.lock_heard.heard = ping.map(|ping| (ping, locked));
    }

    /// Wakes the interfaces where the lock changed since they were last
    /// woken for it.
    pub(super) fn tell_lock_heard(&mut self) {
        let locked = self.desktop.is_locked();
        if let Some((ping, told)) = &mut self.lock_heard.heard
            && *told != locked
        {
            *told = locked;
            ping.ping();
        }
    }
}
