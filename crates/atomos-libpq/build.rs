// SPDX-License-Identifier: Apache-2.0

//! libpq linked from the project's sysroot
//! ([docs/build/sysroot.md](../../docs/build/sysroot.md)): Debian's libpq5
//! of PostgreSQL 17, the very package an image with a database's client
//! carries (decision 0422).
//!
//! The binding (`src/raw/ffi.rs`) names no library: this script is the one
//! way the crate links. `atomos_sysroot::link` holds every file of the
//! sysroot to its pin and says to cargo where the library is and that it is
//! linked dynamically; a sysroot missing, stale or changed ends the build
//! with one sentence that names `cargo xtask setup`. Nothing is printed
//! here but what it gives, and nothing is read but the variables it asks
//! for.

#![forbid(unsafe_code)]

fn main() {
    for line in atomos_sysroot::link(&["pq"], std::env::var_os) {
        println!("{line}");
    }
}
