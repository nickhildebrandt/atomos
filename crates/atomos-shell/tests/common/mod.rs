// SPDX-License-Identifier: GPL-3.0-or-later

//! What the shell's test targets share, a topic a file of its own (§5d
//! rule 30).

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

pub(crate) mod component;

use std::path::{Path, PathBuf};

/// A fixture directory of the shell's tests.
pub(crate) fn fixture(topic: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(topic)
}
