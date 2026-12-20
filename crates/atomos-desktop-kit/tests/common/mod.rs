// SPDX-License-Identifier: Apache-2.0

//! What the kit's test targets share: their fixtures' directory.

use std::path::{Path, PathBuf};

/// A fixture directory of the kit's tests (§5d rule 32).
pub(crate) fn fixture(topic: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(topic)
}
