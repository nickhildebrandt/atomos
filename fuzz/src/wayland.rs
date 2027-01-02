// SPDX-License-Identifier: Apache-2.0

//! What the reference compositor's display holds for a client whose
//! records may have it stop reading what it is sent, across any number of
//! them, held after every turn to the server's bounds, `OUTGOING_BYTES`
//! and `OUTGOING_DESCRIPTORS`, on `atomos_testkit::backlog`'s account
//! (archreview-r147-9 (b)): past them the display ends the client, which
//! is then sent nothing more. The one bound and the one measure of
//! `drive_compositor` and of the `drive_*` targets of
//! `atomos_wayland::harness::wire`, whose input [`played`] plays.

use atomos_testkit::backlog::{Backlog, Held, Step};
use atomos_wayland::access::ClientAccess;
use atomos_wayland::harness::wire::{Driver, Ending, Turn};
use atomos_wayland_server::bounds::{OUTGOING_BYTES, OUTGOING_DESCRIPTORS};
use atomos_wayland_server::{ClientId, Handle};

/// The server's bounds on what it holds for a client it serves.
pub const BOUND: Held = Held {
    bytes: OUTGOING_BYTES,
    descriptors: OUTGOING_DESCRIPTORS,
};

/// What the display of `handle` holds for the client `id`, written and not
/// yet sent -- none for a client it ended, as `access` says, which is sent
/// nothing more and whose queue goes at the clean-up.
#[must_use]
pub fn unsent(handle: &Handle, id: &ClientId, access: &ClientAccess) -> Held {
    if access.is_disconnected() {
        return Held::default();
    }
    Held {
        bytes: handle.unsent(id),
        descriptors: handle.unsent_descriptors(id),
    }
}

/// Every record of `input` played by `driver`, what the display holds for
/// the client held to [`BOUND`] after every turn; how the run ended.
///
/// # Panics
///
/// Where the display holds more for a client it serves than its bounds:
/// the target's finding.
pub fn played(driver: &mut Driver, input: &[u8]) -> Ending {
    let mut backlog = Backlog::new(BOUND);
    driver.run(input, |driver, turn| {
        let held = unsent(
            &driver.display().handle().backend_handle(),
            &driver.client().id(),
            driver.access(),
        );
        let step = match turn {
            Turn::Dispatched => Step::Input,
            Turn::Read => Step::Drain,
        };
        backlog.after(step, held);
    })
}
