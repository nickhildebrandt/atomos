// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share (§5d rule 30).

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

use std::time::Duration;

use atomos_event_loop::EventLoop;

/// One dispatch that waits for nothing.
pub(crate) fn look<Data>(event_loop: &mut EventLoop<Data>, data: &mut Data) {
    event_loop
        .dispatch(Some(Duration::ZERO), data)
        .expect("dispatched");
}

/// How many sources the loop holds, as its handle says.
pub(crate) fn sources<Data>(event_loop: &EventLoop<Data>) -> String {
    format!("{:?}", event_loop.handle())
}

/// A callback's own error, a type of the tests'.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("the callback failed")]
pub(crate) struct Failed;
