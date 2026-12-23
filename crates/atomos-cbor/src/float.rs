// SPDX-License-Identifier: Apache-2.0

//! Floating-point values (RFC 8949 section 3.3): IEEE 754's half, single and
//! double precision, each widened to a double exactly, and a double written
//! in the narrowest width that holds it exactly (section 4.1).
//!
//! The conversions are done on the bits, not by the processor: a widening
//! by the processor may set a signalling NaN's quiet bit, and RFC 8949
//! keeps a NaN's payload -- a narrower width is the preferred one for a NaN
//! only where its significand, padded with zeros to the right, gives back
//! the NaN.

use std::cmp::Ordering;

/// A floating-point value, as RFC 8949's data model holds it: a number,
/// whatever width it was written in. Two are equal as RFC 8949 section
/// 5.6.1 says map keys are: as numbers, so that `0.0` equals `-0.0`, and a
/// NaN equals a NaN of the same payload, whatever its sign.
#[derive(Debug, Clone, Copy)]
pub struct Float(f64);

impl Float {
    /// `value`.
    #[must_use]
    pub const fn new(value: f64) -> Self {
        Self(value)
    }

    /// The value.
    #[must_use]
    pub const fn value(self) -> f64 {
        self.0
    }

    /// The narrowest width that holds the value exactly, and the value's
    /// bits in it.
    pub(crate) fn narrowest(self) -> (Width, u64) {
        let bits = self.0.to_bits();
        [Width::Half, Width::Single]
            .into_iter()
            .find_map(|width| width.narrowed(bits).map(|narrowed| (width, narrowed)))
            .unwrap_or((Width::Double, bits))
    }

    /// The bits that tell equal values apart and no others: a zero's sign
    /// and a NaN's sign cleared.
    fn key(self) -> u64 {
        let bits = self.0.to_bits();
        if self.0.is_nan() || bits & !SIGN == 0 {
            bits & !SIGN
        } else {
            bits
        }
    }
}

impl PartialEq for Float {
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}

impl Eq for Float {}

impl PartialOrd for Float {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Float {
    /// IEEE 754's total order of the values with a zero's and a NaN's sign
    /// cleared, so that it agrees with equality.
    fn cmp(&self, other: &Self) -> Ordering {
        f64::from_bits(self.key()).total_cmp(&f64::from_bits(other.key()))
    }
}

impl From<f64> for Float {
    fn from(value: f64) -> Self {
        Self(value)
    }
}

/// A double's sign bit.
const SIGN: u64 = 1 << 63;

/// A double's bits of significand, after its implicit leading bit.
const DOUBLE_FRACTION: u32 = 52;

/// A double's exponent bias.
const DOUBLE_BIAS: u64 = 1023;

/// A width a floating-point value is written in (RFC 8949 section 3.3,
/// additional information 25, 26 and 27).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Width {
    /// IEEE 754's binary16.
    Half,
    /// IEEE 754's binary32.
    Single,
    /// IEEE 754's binary64.
    Double,
}

impl Width {
    /// The additional information a value of this width is written with.
    pub(crate) const fn information(self) -> u8 {
        match self {
            Self::Half => 25,
            Self::Single => 26,
            Self::Double => 27,
        }
    }

    /// How many bytes a value of this width takes.
    pub(crate) const fn bytes(self) -> usize {
        match self {
            Self::Half => 2,
            Self::Single => 4,
            Self::Double => 8,
        }
    }

    /// The width's bits of exponent and of significand after its implicit
    /// leading bit.
    const fn layout(self) -> (u32, u32) {
        match self {
            Self::Half => (5, 10),
            Self::Single => (8, 23),
            Self::Double => (11, DOUBLE_FRACTION),
        }
    }

    /// The double whose value `bits` of this width hold, exactly.
    pub(crate) fn widened(self, bits: u64) -> f64 {
        let (exponent, fraction) = self.layout();
        if fraction == DOUBLE_FRACTION {
            return f64::from_bits(bits);
        }
        // The exponent's bias: what its stored value exceeds its value by.
        let offset = (1 << (exponent - 1)) - 1;
        let sign = (bits >> (exponent + fraction)) & 1;
        let stored = (bits >> fraction) & ((1 << exponent) - 1);
        let significand = bits & ((1 << fraction) - 1);
        let shift = DOUBLE_FRACTION - fraction;
        let magnitude = if stored == (1 << exponent) - 1 {
            // An infinity or a NaN, its payload kept.
            0x7ff << DOUBLE_FRACTION | significand << shift
        } else if stored != 0 {
            (stored + DOUBLE_BIAS - offset) << DOUBLE_FRACTION | significand << shift
        } else if significand == 0 {
            0
        } else {
            // A subnormal number, `significand` times 2^(1 - offset -
            // fraction), is a normal double: its leading bit becomes the
            // implicit one.
            let leading = significand.ilog2();
            let stored = u64::from(leading) + DOUBLE_BIAS + 1 - offset - u64::from(fraction);
            stored << DOUBLE_FRACTION
                | (significand << (DOUBLE_FRACTION - leading)) & ((1 << DOUBLE_FRACTION) - 1)
        };
        f64::from_bits(sign << 63 | magnitude)
    }

    /// The bits of this width that hold the double `bits` exactly, if any
    /// do: no digit of the significand dropped, the exponent in range, a
    /// NaN's payload kept whole.
    pub(crate) fn narrowed(self, bits: u64) -> Option<u64> {
        let (exponent, fraction) = self.layout();
        // The exponent's bias: what its stored value exceeds its value by.
        let offset = (1 << (exponent - 1)) - 1;
        let sign = (bits >> 63) << (exponent + fraction);
        let stored = (bits >> DOUBLE_FRACTION) & 0x7ff;
        let significand = bits & ((1 << DOUBLE_FRACTION) - 1);
        let dropped = DOUBLE_FRACTION - fraction;
        let all_ones = (1 << exponent) - 1;
        if stored == 0x7ff {
            // An infinity or a NaN: whole only where the bits it drops are
            // zero.
            (significand.trailing_zeros() >= dropped)
                .then(|| sign | all_ones << fraction | significand >> dropped)
        } else if stored == 0 {
            // A zero is a zero in every width; a double's subnormal number
            // is below every narrower width's smallest.
            (significand == 0).then_some(sign)
        } else if stored > DOUBLE_BIAS + offset {
            None
        } else if stored + offset > DOUBLE_BIAS {
            // A normal number of this width.
            (significand.trailing_zeros() >= dropped).then(|| {
                sign | (stored + offset - DOUBLE_BIAS) << fraction | significand >> dropped
            })
        } else {
            // A subnormal number of this width, if any: the whole
            // significand, its leading bit made explicit, shifted to this
            // width's least exponent.
            let whole = 1 << DOUBLE_FRACTION | significand;
            let shift = DOUBLE_BIAS + u64::from(DOUBLE_FRACTION) + 1
                - offset
                - u64::from(fraction)
                - stored;
            (shift < 64 && u64::from(whole.trailing_zeros()) >= shift)
                .then(|| sign | whole >> shift)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Float, Width};

    /// Every bit pattern of a half widened and narrowed again gives itself,
    /// and widened gives the value IEEE 754 gives it.
    ///
    /// Verifies: REQ-CBOR-1. Technique: exhaustive. Oracle: specification.
    #[test]
    fn every_half_widens_exactly_and_narrows_back_to_itself() {
        for bits in 0..=u16::MAX {
            let bits = u64::from(bits);
            let widened = Width::Half.widened(bits);
            assert_eq!(
                Width::Half.narrowed(widened.to_bits()),
                Some(bits),
                "{bits:#06x}"
            );
            let sign = if bits & 0x8000 == 0 { 1.0 } else { -1.0 };
            let exponent = (bits >> 10) & 0x1f;
            let fraction = bits & 0x3ff;
            let significand = f64::from(u16::try_from(fraction).unwrap_or(0));
            let expected = match (exponent, fraction) {
                (0, _) => sign * significand * 2f64.powi(-24),
                (0x1f, 0) => sign * f64::INFINITY,
                (0x1f, _) => f64::NAN,
                _ => {
                    let power = i32::try_from(exponent).unwrap_or(0) - 15;
                    sign * (1.0 + significand / 1024.0) * 2f64.powi(power)
                }
            };
            if expected.is_nan() {
                assert!(widened.is_nan(), "{bits:#06x}");
            } else {
                assert_eq!(widened.to_bits(), expected.to_bits(), "{bits:#06x}");
            }
        }
    }

    /// A single widened is the double the processor widens it to, and
    /// narrows back to itself, across every exponent and at each end of the
    /// significand; a NaN keeps its payload, quiet bit and all.
    ///
    /// Verifies: REQ-CBOR-1. Technique: boundary. Oracle: specification.
    #[test]
    fn a_single_widens_exactly_and_narrows_back_to_itself() {
        for exponent in 0..=0xffu32 {
            for fraction in [0, 1, 2, 0x40_0000, 0x7f_fffe, 0x7f_ffff] {
                for sign in [0, 1u32] {
                    let bits = sign << 31 | exponent << 23 | fraction;
                    let single = f32::from_bits(bits);
                    let widened = Width::Single.widened(u64::from(bits));
                    if single.is_nan() {
                        assert!(widened.is_nan(), "{bits:#010x}");
                        let payload = widened.to_bits() & ((1 << 52) - 1);
                        assert_eq!(payload, u64::from(fraction) << 29, "{bits:#010x}");
                    } else {
                        assert_eq!(
                            widened.to_bits(),
                            f64::from(single).to_bits(),
                            "{bits:#010x}"
                        );
                    }
                    assert_eq!(
                        Width::Single.narrowed(widened.to_bits()),
                        Some(u64::from(bits)),
                        "{bits:#010x}"
                    );
                }
            }
        }
    }

    /// A double narrows to the narrowest width that holds it and to none
    /// that drops a digit, an exponent or a NaN's payload: RFC 8949's own
    /// examples, and each boundary of a half's and a single's range and the
    /// value beyond it.
    ///
    /// Verifies: REQ-CBOR-8. Technique: boundary. Oracle: specification.
    #[test]
    fn a_double_is_held_by_the_narrowest_width_that_holds_it_whole() {
        let cases: &[(f64, Width, u64)] = &[
            (0.0, Width::Half, 0x0000),
            (-0.0, Width::Half, 0x8000),
            (1.5, Width::Half, 0x3e00),
            (65504.0, Width::Half, 0x7bff),
            (65520.0, Width::Single, 0x477f_f000),
            (5.960_464_477_539_063e-8, Width::Half, 0x0001),
            (2.980_232_238_769_531_3e-8, Width::Single, 0x3300_0000),
            (0.000_061_035_156_25, Width::Half, 0x0400),
            (100_000.0, Width::Single, 0x47c3_5000),
            (3.402_823_466_385_288_6e38, Width::Single, 0x7f7f_ffff),
            (1.401_298_464_324_817e-45, Width::Single, 0x0000_0001),
            (
                7.006_492_321_624_085e-46,
                Width::Double,
                0x3690_0000_0000_0000,
            ),
            (1.1, Width::Double, 0x3ff1_9999_9999_999a),
            (1.0e300, Width::Double, 0x7e37_e43c_8800_759c),
            (f64::INFINITY, Width::Half, 0x7c00),
            (f64::NEG_INFINITY, Width::Half, 0xfc00),
            (f64::NAN, Width::Half, 0x7e00),
            (
                f64::MIN_POSITIVE / 2.0,
                Width::Double,
                0x0008_0000_0000_0000,
            ),
        ];
        for &(value, width, bits) in cases {
            assert_eq!(Float::new(value).narrowest(), (width, bits), "{value:e}");
        }
        // A NaN whose payload a half cannot hold, a single can; and one
        // only a double can.
        let single_payload = f64::from_bits(0x7ff8_0000_2000_0000);
        assert_eq!(
            Float::new(single_payload).narrowest(),
            (Width::Single, 0x7fc0_0001)
        );
        let double_payload = f64::from_bits(0x7ff8_0000_0000_0001);
        assert_eq!(
            Float::new(double_payload).narrowest(),
            (Width::Double, 0x7ff8_0000_0000_0001)
        );
    }

    /// Values are equal and ordered as numbers, `0.0` with `-0.0` and a
    /// NaN with a NaN of its payload; and the order agrees with equality.
    ///
    /// Verifies: REQ-CBOR-5. Technique: partition. Oracle: specification.
    #[test]
    fn floats_are_equal_as_rfc_8949_says_map_keys_are() {
        let nan = f64::NAN;
        let negative_nan = f64::from_bits(nan.to_bits() | 1 << 63);
        let other_nan = f64::from_bits(nan.to_bits() | 1);
        assert_eq!(Float::new(0.0), Float::new(-0.0));
        assert_eq!(Float::new(nan), Float::new(negative_nan));
        assert_ne!(Float::new(nan), Float::new(other_nan));
        assert_ne!(Float::new(1.0), Float::new(-1.0));
        assert_eq!(
            Float::new(0.0).cmp(&Float::new(-0.0)),
            std::cmp::Ordering::Equal
        );
        assert!(Float::new(-1.0) < Float::new(1.0));
        assert_eq!(
            Float::new(2.0).partial_cmp(&Float::new(1.0)),
            Some(std::cmp::Ordering::Greater)
        );
        assert_eq!(Float::from(2.5).value().to_bits(), 2.5f64.to_bits());
    }
}
