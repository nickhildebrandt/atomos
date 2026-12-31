// SPDX-License-Identifier: Apache-2.0

//! What invalidates a kept test image, worked out rather than typed.
//!
//! `atomos test` keeps the image a test boots in the cache, named by the
//! image it is made from and the whole test fitting (Q-184) -- and by the code
//! that fits it for a test, this crate's, so that a change to that code is
//! a test image made again, never one of the old code served (§13). So the
//! epoch is worked out here, as the engine's and the modules' are
//! (decision 0159): from the fitting and its layer, everything of this
//! crate they reach, the crates beneath -- the engine's delivery, which
//! lays the image out, among them -- and the package version.

use std::path::Path;

fn main() {
    let whose = "The test image's epoch";
    let mut epochs = atomos_epoch::Epochs::read(
        atomos_epoch::workspace_directory(),
        (Path::new(""), env!("CARGO_PKG_NAME")),
        env!("CARGO_PKG_VERSION"),
        None,
    )
    .unwrap_or_else(|error| atomos_epoch::stop(&error, whose));
    let derived = epochs
        .of(&["fitting", "layer"])
        .unwrap_or_else(|error| atomos_epoch::stop(&error, whose));
    let generated = format!(
        "{}\
         /// What a kept test image is named by besides the image it is made\n\
         /// from and its test fitting: the code that fits it for a test.\n\
         pub(crate) const TESTED: [u8; 32] = {};\n",
        derived.comments("TESTED"),
        atomos_epoch::literal(&derived.epoch)
    );
    print!("{}", epochs.instructions());
    atomos_epoch::generate(
        std::env::var_os("OUT_DIR").as_deref(),
        "epoch.rs",
        &generated,
    )
    .unwrap_or_else(|error| atomos_epoch::stop(&error, whose));
}
