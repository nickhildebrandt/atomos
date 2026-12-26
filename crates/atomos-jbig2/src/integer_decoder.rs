// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `integer_decoder.rs` and `symbol_id_decoder.rs` at
// upstream commit abc33a272 by Laurenz Stampfl and the hayro authors, under
// Apache-2.0 OR MIT (ATTRIBUTION.md); the symbol ID contexts reserved from
// the budget and the code base's names are atomos's own.

//! The arithmetic integer decoders of T.88 Annex A: the integers of
//! section A.2 (IADH, IADW, IAEX, IAAI, IADT, IAFS, IADS, IAIT, IARI,
//! IARDW, IARDH, IARDX, IARDY) and the symbol IDs of section A.3 (IAID).

use atomos_budget::{Budget, Exhausted};

use crate::arithmetic_decoder::{ArithmeticDecoder, Context};
use crate::held::Held;

/// The contexts of an integer decoder: PREV holds 9 bits (section A.2).
const INTEGER_CONTEXTS: usize = 512;

/// One of section A.2's integer decoders, its 512 contexts.
#[derive(Debug, Clone)]
pub(crate) struct IntegerDecoder {
    contexts: [Context; INTEGER_CONTEXTS],
}

impl IntegerDecoder {
    /// A decoder whose contexts all start in state 0.
    pub(crate) fn new() -> Self {
        Self {
            contexts: [Context::default(); INTEGER_CONTEXTS],
        }
    }

    /// The next integer (section A.2's procedure); none for OOB.
    pub(crate) fn decode(&mut self, decoder: &mut ArithmeticDecoder<'_>) -> Option<i32> {
        let mut previous: u32 = 1;

        let sign = self.decode_bit(decoder, &mut previous);

        #[expect(
            clippy::same_functions_in_if_condition,
            reason = "each call reads the next bit of the prefix"
        )]
        let value = if self.decode_bit(decoder, &mut previous) == 0 {
            self.decode_bits(decoder, &mut previous, 2)
        } else if self.decode_bit(decoder, &mut previous) == 0 {
            self.decode_bits(decoder, &mut previous, 4) + 4
        } else if self.decode_bit(decoder, &mut previous) == 0 {
            self.decode_bits(decoder, &mut previous, 6) + 20
        } else if self.decode_bit(decoder, &mut previous) == 0 {
            self.decode_bits(decoder, &mut previous, 8) + 84
        } else if self.decode_bit(decoder, &mut previous) == 0 {
            self.decode_bits(decoder, &mut previous, 12) + 340
        } else {
            self.decode_bits(decoder, &mut previous, 32)
                .wrapping_add(4436)
        };

        // Two's complement of the 32 bits, as the procedure's V is read.
        let magnitude = i32::from_ne_bytes(value.to_ne_bytes());
        if sign == 0 {
            Some(magnitude)
        } else if value > 0 {
            Some(magnitude.wrapping_neg())
        } else {
            None
        }
    }

    /// One bit in the context PREV names, PREV updated as Figure A.1's
    /// note says.
    fn decode_bit(&mut self, decoder: &mut ArithmeticDecoder<'_>, previous: &mut u32) -> u32 {
        // PREV holds at most 9 bits, below the 512 contexts.
        let bit = decoder.read_bit(&mut self.contexts[(*previous & 0x1FF) as usize]);

        *previous = if *previous < 256 {
            (*previous << 1) | bit
        } else {
            (((*previous << 1) | bit) & 511) | 256
        };

        bit
    }

    /// `count` bits, most significant first.
    fn decode_bits(
        &mut self,
        decoder: &mut ArithmeticDecoder<'_>,
        previous: &mut u32,
        count: u32,
    ) -> u32 {
        let mut value = 0_u32;
        for _ in 0..count {
            let bit = self.decode_bit(decoder, previous);
            value = (value << 1) | bit;
        }
        value
    }
}

/// Section A.3's decoder of symbol IDs, `2^length` contexts reserved
/// from the budget.
#[derive(Debug)]
pub(crate) struct SymbolIdDecoder {
    contexts: Held<Context>,
    length: u32,
}

impl SymbolIdDecoder {
    /// A decoder of IDs of `length` bits, at most 21.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] when the budget refuses its contexts.
    pub(crate) fn new(length: u32, budget: &Budget) -> Result<Self, Exhausted> {
        Ok(Self {
            contexts: Held::filled(budget, 1_usize << length, Context::default())?,
            length,
        })
    }

    /// The next symbol ID.
    pub(crate) fn decode(&mut self, decoder: &mut ArithmeticDecoder<'_>) -> u32 {
        let mut previous = 1_u32;

        for _ in 0..self.length {
            // PREV stays below 2^length, the contexts' count.
            let bit = decoder.read_bit(&mut self.contexts[previous as usize]);
            previous = (previous << 1) | bit;
        }

        previous - (1 << self.length)
    }
}
