// SPDX-License-Identifier: Apache-2.0

//! A parameter as atomos-pipewire's session policy reads it (decision 0332;
//! §7: every parser boundary): a device's profile and route and a node's
//! volumes, which a device plugin -- or a client that exports a device --
//! sends in a `Param` event. Any bytes are read as a POD or refused, and a
//! POD as each parameter or refused, never a panic; a route's volumes and
//! a node's are written as SPA's builder writes them and read back as
//! the same volumes, written as the same bytes.
//!
//! Checksums: none.

use atomos_pipewire::param::{Profile, Props, Route};
use atomos_pipewire::pod;

/// One run: the bytes as one POD, and that as each parameter.
fn exercise(data: &[u8]) {
    let Ok(value) = pod::read(data) else {
        return;
    };
    drop(Profile::of(&value));
    let volumes = Props::of(&value)
        .into_iter()
        .chain(Route::of(&value).ok().and_then(|route| route.props));
    for props in volumes {
        let written = props.value();
        let again = Props::of(&written).expect("volumes written read");
        assert_eq!(
            again.value().encode().expect("written again"),
            written.encode().expect("written"),
            "the same bytes"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
