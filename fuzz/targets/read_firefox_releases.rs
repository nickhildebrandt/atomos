// SPDX-License-Identifier: Apache-2.0

//! The day each major release of Firefox came out, as Mozilla's product
//! details list them for the conditions the upstream watch watches
//! (`atomos_ci::watch::browsers::releases::read`; roadmap M24.85; §7:
//! every parser boundary).
//!
//! The reader answers or refuses, never panics, and stops. The seed is the
//! list as Mozilla served it on 2026-12-29.
//!
//! Checksums: none.

use atomos_ci::watch::browsers::releases::read;

fn exercise(data: &[u8]) {
    let _ = read(data);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
