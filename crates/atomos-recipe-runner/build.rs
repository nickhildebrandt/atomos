// SPDX-License-Identifier: Apache-2.0

//! The epoch of the code that carries a plan out: the `protocol` part of
//! every recipe's key (`atomos_recipe::key`; roadmap M24.4, the
//! coordinator's ruling of 2026-12-25), worked out rather than typed, as
//! every epoch of atomos is (§13, decision 0159).
//!
//! It is this crate's whole: its modules, every crate of the workspace
//! beneath it and each registry crate as the lock pins it, the workspace's
//! manifest, the toolchain and the package version. No recipe of the line
//! is among them -- they are `atomos-base-line`'s, which nothing here
//! links -- so a recipe changed moves only its own key.
//!
//! **No semantics**: a moved comment here builds every recipe once more.

use std::path::Path;

fn main() {
    let mut epochs = atomos_epoch::Epochs::read(
        atomos_epoch::workspace_directory(),
        (Path::new(""), env!("CARGO_PKG_NAME")),
        env!("CARGO_PKG_VERSION"),
        None,
    )
    .unwrap_or_else(|error| atomos_epoch::stop(&error, "The recipe runner's epoch"));
    let derived = epochs
        .of(&[atomos_epoch::source::ROOT])
        .unwrap_or_else(|error| atomos_epoch::stop(&error, "The recipe runner's epoch"));
    let generated = format!(
        "{}/// The epoch of the code that carries a plan out: every recipe key's\n\
         /// `protocol` ([`crate::protocol`]).\n\
         pub(crate) const PROTOCOL: [u8; 32] = {};\n",
        derived.comments("PROTOCOL"),
        atomos_epoch::literal(&derived.with_name("PROTOCOL")),
    );
    print!("{}", epochs.instructions());
    let out = std::env::var_os("OUT_DIR");
    atomos_epoch::generate(out.as_deref(), "epoch.rs", &generated)
        .unwrap_or_else(|error| atomos_epoch::stop(&error, "The recipe runner's epoch"));
}
