// SPDX-License-Identifier: Apache-2.0

//! What the codec's tests share: a string of octets made of bytes a test
//! knows fit.

use atomos_radius::attribute::Octets;

/// Octets of `bytes`.
pub(crate) fn octets(bytes: &[u8]) -> Octets {
    Octets::new(bytes.to_vec()).expect("one to 253 bytes")
}
