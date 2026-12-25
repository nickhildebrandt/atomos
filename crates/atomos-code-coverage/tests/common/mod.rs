// SPDX-License-Identifier: Apache-2.0

//! What every test of the crate's formats writes a coverage with.

use std::num::NonZeroU32;

/// Line `number` of a source file.
pub(crate) fn line(number: u32) -> NonZeroU32 {
    NonZeroU32::new(number).expect("a line counted from 1")
}
