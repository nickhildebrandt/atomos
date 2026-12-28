// SPDX-License-Identifier: Apache-2.0

//! What the permission model's integration tests share: a unit as the
//! image installs it, which an app and a service are told by -- never a
//! bare name (decision 0274, point 3, as amended 2026-12-27).

use atomos_systemd_client::unit::{ActiveState, LoadState, Unit};

/// The unit `id` as the image installs it: loaded from its file under
/// `/usr/lib/systemd/<directory>`, not transient, changed by no drop-in --
/// how the service tells an app (`user`) or a service (`system`) by its
/// manager's description.
pub(crate) fn the_image_s(id: &str, directory: &str) -> Unit {
    Unit {
        id: id.to_owned(),
        load_state: LoadState::Loaded,
        active_state: ActiveState::Active,
        sub_state: "running".to_owned(),
        transient: false,
        fragment: format!("/usr/lib/systemd/{directory}/{id}"),
        drop_ins: Vec::new(),
    }
}
