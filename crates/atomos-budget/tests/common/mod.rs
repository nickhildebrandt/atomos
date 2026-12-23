// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share.

use atomos_budget::Limits;

/// Limits of `bytes` bytes and `work` work units.
pub(crate) fn limits(bytes: u64, work: u64) -> Limits {
    Limits { bytes, work }
}
