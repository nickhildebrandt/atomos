// SPDX-License-Identifier: Apache-2.0

//! Where the kit's test targets that compare pictures and trees keep their
//! goldens, a module apart from `common` so that a target that compares
//! none compiles none of it (CONTRIBUTING 5d rule 30).

use std::path::{Path, PathBuf};

/// The golden `file` of the topic `topic`, under `tests/golden/`;
/// `ATOMOS_BLESS=1` writes it anew.
pub(crate) fn golden(topic: &str, file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(topic)
        .join(file)
}
