// SPDX-License-Identifier: Apache-2.0

//! A parameter as atomos-pipewire reads it (decision 0332; §7: every
//! parser boundary): a device's profile and route and a node's volumes,
//! which a device plugin -- or a client that exports a device -- sends in a
//! `Param` event, and the video format and the command the daemon sends a
//! client node a screen cast streams through. Any bytes are read as a POD
//! or refused, and a POD as each parameter or refused, never a panic; a
//! route's volumes and a node's are written as SPA's builder writes them
//! and read back as the same volumes, written as the same bytes, and a
//! video format and a command written read back as themselves.
//!
//! Checksums: none.

use atomos_pipewire::param::{NodeCommand, Profile, Props, Route, VideoFormat};
use atomos_pipewire::pod;

/// One run: the bytes as one POD, and that as each parameter.
fn exercise(data: &[u8]) {
    let Ok(value) = pod::read(data) else {
        return;
    };
    drop(Profile::of(&value));
    if let Some(command) = NodeCommand::of(&value) {
        let written = command.value();
        assert_eq!(NodeCommand::of(&written), Some(command), "the same command");
    }
    if let Ok(format) = VideoFormat::of(&value) {
        let written = format.value();
        assert_eq!(VideoFormat::of(&written), Ok(format), "the same format");
    }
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
