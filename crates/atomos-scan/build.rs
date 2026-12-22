// SPDX-License-Identifier: Apache-2.0

//! What invalidates the form NVD's assessments are kept reduced in, worked
//! out rather than typed.
//!
//! A scan keeps what it read of NVD's feed of a year -- the assessments,
//! reduced -- under the feed's digest, so that the next scan reads a few
//! megabytes in place of hundreds. What it keeps is made by the code that
//! reads the feed and writes the reduced form down; a change to it must not
//! be served what the old code kept, and a form number raised by hand is a
//! number somebody forgets (§13). So it is worked out here, as the engine's
//! and the modules' epochs are (decision 0159): from the fetch, everything
//! of this crate it reaches, the crates beneath and the package version.

use std::path::{Path, PathBuf};

fn main() {
    let whose = "The scan's reduced form";
    let mut epochs = atomos_epoch::Epochs::read(
        atomos_epoch::workspace_directory(),
        (Path::new(""), env!("CARGO_PKG_NAME")),
        env!("CARGO_PKG_VERSION"),
        None,
    )
    .unwrap_or_else(|error| atomos_epoch::stop(&error, whose));
    let derived = epochs
        .of(&["fetch"])
        .unwrap_or_else(|error| atomos_epoch::stop(&error, whose));
    let generated = format!(
        "{}\
         /// What NVD's assessments are kept reduced under besides their feed's\n\
         /// digest: the code that reads the feed and writes the reduced form.\n\
         pub(crate) const REDUCED: u64 = {};\n",
        derived.comments("REDUCED"),
        atomos_epoch::literal(derived.epoch)
    );
    print!("{}", epochs.instructions());
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    std::fs::write(out.join("epoch.rs"), generated).expect("a writable output directory");
}
