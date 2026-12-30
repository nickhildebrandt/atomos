// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `integer_decoder.rs` and `symbol_id_decoder.rs` at
// upstream commit abc33a272 by Laurenz Stampfl and the hayro authors, under
// Apache-2.0 OR MIT (ATTRIBUTION.md); the symbol ID contexts reserved from
// the budget and the code base's names are atomos's own.

//! The arithmetic integer decoders of T.88 Annex A: the integers of
//! section A.2 (IADH, IADW, IAEX, IAAI, IADT, IAFS, IADS, IAIT, IARI,
//! IARDW, IARDH, IARDX, IARDY) and the symbol IDs of section A.3 (IAID).

use atomos_budget::{Budget, Exhausted, HeldVec};

use crate::arithmetic_decoder::{ArithmeticDecoder, Context};
use crate::error::Error;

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
    ///
    /// # Errors
    ///
    /// [`Error::IntegerTooLarge`] for an integer outside -2^31 to
    /// 2^31 - 1: its last range adds 4,436 to 32 bits, past what the
    /// integers of a segment hold. jbig2dec clamps it to 2^31 - 1 and hayro-jbig2 wraps it to
    /// another value; either draws something else than the stream says.
    pub(crate) fn decode(
        &mut self,
        decoder: &mut ArithmeticDecoder<'_>,
    ) -> Result<Option<i32>, Error> {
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
            self.decode_bits(decoder, &mut previous, 32) + 4436
        };

        integer(sign, value)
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
    ) -> u64 {
        let mut value = 0_u64;
        for _ in 0..count {
            let bit = self.decode_bit(decoder, previous);
            value = (value << 1) | u64::from(bit);
        }
        value
    }
}

/// The integer of `sign` and magnitude `value` (section A.2, step 4); none
/// for a negative 0, which is OOB.
///
/// # Errors
///
/// [`Error::IntegerTooLarge`] for an integer outside -2^31 to 2^31 - 1.
fn integer(sign: u32, value: u64) -> Result<Option<i32>, Error> {
    // At most 2^32 + 4,435, so it and its negation fit `i64`.
    let magnitude = i64::try_from(value).unwrap_or(i64::MAX);
    match (sign, magnitude) {
        (0, _) => i32::try_from(magnitude).map(Some),
        (_, 0) => Ok(None),
        _ => i32::try_from(-magnitude).map(Some),
    }
    .map_err(|_| Error::IntegerTooLarge)
}

/// Section A.3's decoder of symbol IDs, `2^length` contexts reserved
/// from the budget.
#[derive(Debug)]
pub(crate) struct SymbolIdDecoder {
    contexts: HeldVec<Context>,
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
            contexts: HeldVec::filled(budget, 1_usize << length, Context::default())?,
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

#[cfg(test)]
mod tests {
    use super::integer;
    use crate::error::Error;

    /// Verifies: REQ-PDF-25. Technique: boundary value analysis (the
    /// magnitudes 0, 2^31 - 1, 2^31 and 2^31 + 1 of either sign, and the
    /// largest the last range makes, 2^32 - 1 + 4,436). Oracle:
    /// specification (an integer a 32-bit integer holds is given, -2^31
    /// too, a negative 0 is OOB, and one outside is refused by name, never
    /// wrapped as hayro-jbig2 does nor clamped as jbig2dec does).
    #[test]
    fn an_integer_outside_32_bits_is_refused_and_one_within_kept() {
        assert_eq!(integer(0, 0), Ok(Some(0)));
        assert_eq!(integer(1, 0), Ok(None));
        assert_eq!(integer(0, 2_147_483_647), Ok(Some(i32::MAX)));
        assert_eq!(integer(1, 2_147_483_647), Ok(Some(-i32::MAX)));
        assert_eq!(integer(1, 1 << 31), Ok(Some(i32::MIN)));
        assert_eq!(integer(0, 1 << 31), Err(Error::IntegerTooLarge));
        assert_eq!(integer(1, (1 << 31) + 1), Err(Error::IntegerTooLarge));
        for sign in [0, 1] {
            assert_eq!(
                integer(sign, u64::from(u32::MAX) + 4436),
                Err(Error::IntegerTooLarge)
            );
        }
        assert_eq!(
            Error::IntegerTooLarge.to_string(),
            "an arithmetic integer is more than 2,147,483,647 or less than -2,147,483,648"
        );
    }
}
