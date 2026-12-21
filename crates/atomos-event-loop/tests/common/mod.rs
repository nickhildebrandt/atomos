// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share (§5d rule 30).

use std::time::Duration;

use atomos_event_loop::EventLoop;

/// One dispatch that waits for nothing.
pub(crate) fn look<Data>(event_loop: &mut EventLoop<Data>, data: &mut Data) {
    event_loop
        .dispatch(Some(Duration::ZERO), data)
        .expect("dispatched");
}
