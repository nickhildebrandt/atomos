// SPDX-License-Identifier: Apache-2.0

//! systemd's watchdog as a test stands it in (D-20261224-1434-20 item 1):
//! each word a loop tells it sent where the test listens.

use std::sync::mpsc::Sender;
use std::time::Duration;

/// systemd as a test stands it in: each word it is told sent on `told`,
/// watching for a sign of life every `watchdog`.
pub(crate) struct Watching {
    pub(crate) told: Sender<String>,
    pub(crate) watchdog: Option<Duration>,
}

impl atomos_journal::notify::Supervisor for Watching {
    fn tell(&mut self, state: &str) {
        // A test that stopped listening has its words already.
        let _ = self.told.send(state.to_owned());
    }

    fn watchdog(&self) -> Option<Duration> {
        self.watchdog
    }
}
