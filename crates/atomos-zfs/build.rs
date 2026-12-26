// SPDX-License-Identifier: Apache-2.0

//! OpenZFS's libzfs, `libzfs_core` and libnvpair linked from the project's
//! sysroot ([docs/build/sysroot.md](../../docs/build/sysroot.md)), the one
//! OpenZFS release atomos builds, links and ships (decision 0054).
//!
//! The binding (`src/raw/ffi.rs`) names no library: this script is the one
//! way the crate links. `atomos_sysroot::link` holds every file of the
//! sysroot to its pin and says to cargo where the three libraries are and
//! that each is linked dynamically; a sysroot missing, stale or changed ends
//! the build with one sentence that names `cargo xtask setup`. Nothing is
//! printed here but what it gives, and nothing is read but the variables it
//! asks for.

#![forbid(unsafe_code)]

fn main() {
    for line in atomos_sysroot::link(&["zfs", "zfs_core", "nvpair"], std::env::var_os) {
        println!("{line}");
    }
}
