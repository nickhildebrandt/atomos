// SPDX-License-Identifier: Apache-2.0

//! What the crate's test programs that start themselves share: the
//! program each starts as its probe, which is its own binary.

use std::path::PathBuf;

/// This test binary, which a test starts again as its probe or helper.
pub(crate) fn this_binary() -> PathBuf {
    std::env::current_exe()
        .unwrap_or_else(|error| panic!("this test's binary: {}", atomos_error::said(&error)))
}
