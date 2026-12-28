// SPDX-License-Identifier: Apache-2.0

//! What a person decided for sites (roadmap M22.702), as atomos-web-model
//! reads its file: permissions, HTTPS-only's exceptions, pop-ups, the ad
//! blocker's switches and each host's zoom.
//! The file is the person's own state, which any program of theirs may
//! write: any bytes are read as it or refused whole, never a panic, and
//! what is read is written and read back as itself.
//!
//! Checksums: none.

use atomos_web_model::sites::Sites;

/// One run: the bytes as the file.
fn exercise(data: &[u8]) {
    let Ok(sites) = Sites::read(data) else {
        return;
    };
    let written = sites.written();
    assert_eq!(Sites::read(&written).ok().as_ref(), Some(&sites));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
