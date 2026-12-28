// SPDX-License-Identifier: GPL-3.0-or-later

//! The upstream the Sound Recorder ports, stated from the app's manifest for the
//! origin its about dialog shows (`src/origin.rs`, the desktop's rulebook,
//! R23.12): `crates/atomos-sound-recorder/Cargo.toml`'s declaration, read by the
//! workspace's one reader of it,
//! `atomos_cargo_workspace::origin::stated`, which says what this crate is
//! built from and that it is built again when the manifest changes.
//! Nothing of the upstream is typed here.

#![forbid(unsafe_code)]

fn main() {
    let manifest = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../atomos-sound-recorder/Cargo.toml"
    );
    let stated = atomos_cargo_workspace::origin::stated(std::path::Path::new(manifest))
        .unwrap_or_else(|unstated| {
            panic!(
                "no build states the app's upstream: {} (R23.12)",
                atomos_error::said(&unstated)
            )
        });
    for line in stated {
        println!("{line}");
    }
}
