// SPDX-License-Identifier: Apache-2.0
//
// From Smithay (commit c1328901) by Victor Berger, Victoria Brekenfeld and
// the Smithay contributors, under the MIT licence, whose notice is in this
// crate's ATTRIBUTION.md; rewritten for atomos as decision 0112 records.

//! The touch instance a client is handed when it asks the seat for one: the
//! seat never had a touch screen, so the client is ended by
//! `missing_capability` as it is handed it, and no request of it is ever
//! read. Its handler is here alone, as no test can reach it
//! (`ci/coverage-exceptions.tsv`).

use atomos_wayland_protocols::wayland::server::wl_touch::{self, WlTouch};
use atomos_wayland_server::{Client, DataInit, Dispatch, DisplayHandle};

use super::SeatState;

impl<D> Dispatch<WlTouch, (), D> for SeatState
where
    D: Dispatch<WlTouch, ()> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _touch: &WlTouch,
        _request: wl_touch::Request,
        _data: &(),
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        // Release, the one request; the client was ended as it asked.
    }
}
