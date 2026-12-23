// SPDX-License-Identifier: Apache-2.0

//! What the crate's tests share: a log's signer from a fixed seed.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use atomos_ledger::key::Composite;
use atomos_secret::Key;

/// The name and origin of the tests' logs.
pub(crate) const ORIGIN: &str = "example.com/log";

/// The composite key the seed `[seed; 32]` makes, named [`ORIGIN`].
pub(crate) fn signer_of(seed: u8) -> Composite {
    Composite::new(ORIGIN, &Key::new(Box::new([seed; 32]))).expect("a composite key")
}

/// The tests' signer.
pub(crate) fn signer() -> Composite {
    signer_of(7)
}
