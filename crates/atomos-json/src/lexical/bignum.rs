// SPDX-License-Identifier: Apache-2.0
//
// From serde_json 1.0.157's `src/lexical/bignum.rs` by Alexander Huszagh, who
// condensed it from his rust-lexical for serde_json, under the MIT or
// Apache-2.0 licence; adopted and changed for atomos as roadmap M3.104
// records.

//! Big integer type definition.

use super::math::{Limb, Math};

/// Storage for a big integer type.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Bigint {
    /// Internal storage for the Bigint, in little-endian order.
    pub(crate) data: Vec<Limb>,
}

impl Default for Bigint {
    fn default() -> Self {
        Bigint {
            data: Vec::with_capacity(20),
        }
    }
}

impl Math for Bigint {
    #[inline]
    fn data(&self) -> &Vec<Limb> {
        &self.data
    }

    #[inline]
    fn data_mut(&mut self) -> &mut Vec<Limb> {
        &mut self.data
    }
}
