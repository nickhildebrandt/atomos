// SPDX-License-Identifier: GPL-3.0-or-later

//! Identifiers as the tests give what they make: of identifiers drawn once
//! from the kernel's randomness, as a program draws its own.

use std::sync::LazyLock;

use atomos_clocks_model::alarm::Identifiers;

/// The tests' identifiers.
static IDENTIFIERS: LazyLock<Identifiers> =
    LazyLock::new(|| Identifiers::drawn().expect("the kernel's randomness"));

/// A new identifier, never given before.
pub(crate) fn new_id() -> String {
    IDENTIFIERS.new_id()
}
