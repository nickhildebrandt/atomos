// SPDX-License-Identifier: Apache-2.0

//! The crate's own test files, by their path below `tests/`: the goldens
//! and the oracle's answers, which the base's test and the oracle's test
//! both read.

use std::path::{Path, PathBuf};

/// A file of the crate's tests, by its path below `tests/`.
pub(crate) fn kept(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join(path)
}
