// SPDX-License-Identifier: Apache-2.0
//
// From hayro-interpret's `function::type0` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the entries refused by their rules, the table's length
// checked in bits before it is read, the samples kept as their decoded
// bytes and read by bit offset, the bound on the inputs and the
// interpolation in double precision are atomos's own.

//! Sampled functions (Type 0, ISO 32000-2 section 7.10.2).
//!
//! A Type 0 function is a table of samples in a stream: m inputs, the
//! table `Size0 x Size1 x ... x Size(m-1)` points of n values each, every
//! value `BitsPerSample` bits (1, 2, 4, 8, 12, 16, 24 or 32), the values
//! of a point together and the first input varying fastest, the bits
//! packed most significant first without padding between them. An input x
//! is mapped by `/Encode` (`[0 Size-1]` for each input where absent) onto
//! the table's index of its dimension and clipped to `[0, Size-1]`; the
//! value between the points around it is interpolated multilinearly, and
//! mapped from `[0, 2^BitsPerSample - 1]` by `/Decode` (the `/Range` where
//! absent). `/Order` 3, a cubic spline interpolation that a reader may
//! choose not to do, is interpolated linearly as order 1 is: the clause
//! allows it, and the two differ only between the points.
//!
//! The table's length -- its points, its values and its bits multiplied,
//! with checked arithmetic -- is checked against the stream's decoded
//! bytes when the function is read ([`Error::Samples`]). The bytes are
//! kept as they decoded, holding their bytes of the budget, and each value
//! is read at its bit offset when an evaluation needs it. An evaluation
//! interpolates only along the inputs that fall between two points: at
//! most 2^k corners for k such inputs, k at most
//! [`SAMPLED_INPUTS`](super::SAMPLED_INPUTS), in double precision.

use atomos_budget::Reservation;
use atomos_pdf_syntax::context::Context;
use atomos_pdf_syntax::object::{Dictionary, Number, Object, Stream};

use super::{Error, Interval, OUTPUTS, Rule, SAMPLED_INPUTS, array, intervals, numbers, real};

/// A sampled function.
#[derive(Debug)]
pub(super) struct Sampled {
    /// The dimensions of the table, one for each input.
    inputs: Vec<Dimension>,
    /// The interval each output is decoded to.
    decode: Vec<Interval>,
    /// The bits of each value.
    bits: u8,
    /// The table: the stream's decoded bytes.
    samples: Vec<u8>,
    /// The bytes of the budget the table holds.
    _held: Reservation,
}

/// One dimension of the table.
#[derive(Debug)]
struct Dimension {
    /// The input's interval of the `/Domain`.
    domain: Interval,
    /// The pair of `/Encode` the input maps onto.
    encode: Interval,
    /// The last index of the dimension, its `Size` less one.
    last: usize,
    /// The values between two points next to each other in the
    /// dimension.
    stride: usize,
}

/// `/BitsPerSample`'s rule.
const BITS_PER_SAMPLE: Rule = Rule {
    key: "BitsPerSample",
    section: "7.10.2",
    wording: "1, 2, 4, 8, 12, 16, 24 or 32",
};

/// `/Size`'s rule.
const SIZE: Rule = Rule {
    key: "Size",
    section: "7.10.2",
    wording: "an array of m positive integers, one for each input",
};

/// `/Order`'s rule.
const ORDER: Rule = Rule {
    key: "Order",
    section: "7.10.2",
    wording: "1 or 3",
};

/// `/Encode`'s rule.
const ENCODE: Rule = Rule {
    key: "Encode",
    section: "7.10.2",
    wording: "an array of 2 x m numbers, one pair for each input",
};

/// `/Decode`'s rule.
const DECODE: Rule = Rule {
    key: "Decode",
    section: "7.10.2",
    wording: "an array of 2 x n numbers, one pair for each output",
};

/// Reads the sampled function of `stream`, whose `/Domain` is `domain`
/// and `/Range` is `range`, decoding its table through `context`.
pub(super) fn read(
    stream: &Stream<'_>,
    domain: &[Interval],
    range: &[Interval],
    context: &Context,
) -> Result<Sampled, Error> {
    let dictionary = stream.dictionary();
    if domain.len() > SAMPLED_INPUTS {
        return Err(Error::Inputs {
            count: domain.len(),
            most: SAMPLED_INPUTS,
        });
    }
    let bits = dictionary
        .get::<Number>(BITS_PER_SAMPLE.key)
        .filter(Number::is_integer)
        .and_then(|number| u8::try_from(number.as_i64()).ok())
        .filter(|bits| matches!(bits, 1 | 2 | 4 | 8 | 12 | 16 | 24 | 32))
        .ok_or_else(|| BITS_PER_SAMPLE.broken())?;
    match dictionary.get::<Object<'_>>(ORDER.key) {
        None | Some(Object::Null(_)) => {}
        Some(Object::Number(order)) if order.is_integer() && matches!(order.as_i64(), 1 | 3) => {}
        Some(_) => return Err(ORDER.broken()),
    }
    let sizes = sizes(dictionary, domain.len())?;
    let encode = match array(dictionary, ENCODE)? {
        Some(array) => intervals(&numbers(&array, 2 * domain.len(), ENCODE)?),
        None => sizes
            .iter()
            .map(|size| Interval {
                min: 0.0,
                max: real(position(*size - 1)),
            })
            .collect(),
    };
    if encode.len() != domain.len() {
        return Err(ENCODE.broken());
    }
    let decode = match array(dictionary, DECODE)? {
        Some(array) => intervals(&numbers(&array, 2 * OUTPUTS, DECODE)?),
        None => range.to_vec(),
    };
    if decode.len() != range.len() {
        return Err(DECODE.broken());
    }
    let values = sizes
        .iter()
        .try_fold(range.len(), |values, size| values.checked_mul(*size));
    let needed = values
        .and_then(|values| u64::try_from(values).ok())
        .and_then(|values| values.checked_mul(u64::from(bits)))
        .unwrap_or(u64::MAX);
    let decoded = stream.decode(context, None);
    if !decoded.is_complete() || decoded.pending_image().is_some() {
        return Err(Error::Undecoded);
    }
    let (samples, held) = decoded.into_parts();
    let available = u64::try_from(samples.len())
        .unwrap_or(u64::MAX)
        .saturating_mul(8);
    if needed > available {
        return Err(Error::Samples { needed, available });
    }
    let mut stride = range.len();
    let mut inputs = Vec::with_capacity(domain.len());
    for ((domain, encode), size) in domain.iter().zip(encode).zip(sizes) {
        inputs.push(Dimension {
            domain: *domain,
            encode,
            last: size - 1,
            stride,
        });
        // The table's values, which the bytes held, bound the product.
        stride = stride.saturating_mul(size);
    }
    Ok(Sampled {
        inputs,
        decode,
        bits,
        samples,
        _held: held,
    })
}

/// The table's dimensions: `/Size`, `inputs` positive integers.
fn sizes(dictionary: &Dictionary<'_>, inputs: usize) -> Result<Vec<usize>, Error> {
    let array = array(dictionary, SIZE)?.ok_or_else(|| SIZE.broken())?;
    if array.items().count() != inputs {
        return Err(SIZE.broken());
    }
    let sizes: Vec<usize> = array
        .iter::<Number>()
        .filter(Number::is_integer)
        .filter_map(|size| usize::try_from(size.as_i64()).ok())
        .filter(|size| *size > 0)
        .collect();
    if sizes.len() == inputs {
        Ok(sizes)
    } else {
        Err(SIZE.broken())
    }
}

impl Sampled {
    /// Evaluates the function at `input`, its inputs clipped, into
    /// `output`, n long, adding a unit of work for each value it
    /// interpolates.
    pub(super) fn evaluate(&self, input: &[f32], output: &mut [f32], work: &mut u64) {
        // The first value of the point at or below the input in each
        // dimension, and the dimensions the input falls between two
        // points in, with its fraction of the way.
        let mut base = 0_usize;
        let mut between = [(0_usize, 0.0_f64); SAMPLED_INPUTS];
        let mut count = 0;
        for (x, dimension) in input.iter().zip(&self.inputs) {
            let along = dimension
                .domain
                .map(*x, dimension.encode)
                .max(0.0)
                .min(position(dimension.last));
            let floor = along.floor();
            let index = whole(floor).min(dimension.last);
            base = base.saturating_add(index.saturating_mul(dimension.stride));
            let fraction = along - floor;
            if index < dimension.last
                && fraction > 0.0
                && let Some(slot) = between.get_mut(count)
            {
                *slot = (dimension.stride, fraction);
                count += 1;
            }
        }
        let between = between.get(..count).unwrap_or_default();
        let mut sums = [0.0_f64; OUTPUTS];
        let corners = 1_usize << count;
        for corner in 0..corners {
            let mut weight = 1.0;
            let mut first = base;
            for (bit, (stride, fraction)) in between.iter().enumerate() {
                if (corner >> bit) & 1 == 1 {
                    weight *= fraction;
                    first = first.saturating_add(*stride);
                } else {
                    weight *= 1.0 - fraction;
                }
            }
            for (offset, sum) in sums.iter_mut().take(output.len()).enumerate() {
                *sum += weight * f64::from(self.sample(first.saturating_add(offset)));
            }
        }
        let greatest = f64::from(u32::MAX >> (32 - u32::from(self.bits)));
        for ((value, sum), decode) in output.iter_mut().zip(sums).zip(&self.decode) {
            let span = f64::from(decode.max) - f64::from(decode.min);
            *value = real(f64::from(decode.min) + sum * span / greatest);
        }
        let read = corners.saturating_mul(output.len());
        *work = work.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
    }

    /// The value at `index` of the table, counted in values: its bits at
    /// the bit offset `index` x `BitsPerSample`, most significant first.
    fn sample(&self, index: usize) -> u32 {
        let bits = u64::from(self.bits);
        let offset = u64::try_from(index)
            .unwrap_or(u64::MAX)
            .saturating_mul(bits);
        let first = usize::try_from(offset / 8).unwrap_or(usize::MAX);
        // Five bytes hold any 32 bits that start within the first.
        let window = (0..5).fold(0_u64, |window, byte| {
            let next = self
                .samples
                .get(first.saturating_add(byte))
                .copied()
                .unwrap_or_default();
            (window << 8) | u64::from(next)
        });
        let value = (window >> (40 - offset % 8 - bits)) & (u64::MAX >> (64 - bits));
        u32::try_from(value).unwrap_or(u32::MAX)
    }
}

/// An index of a dimension as a position along it.
#[expect(
    clippy::cast_precision_loss,
    reason = "a position is a real in double precision: an index past 2^53 is rounded, and the index taken back from it is held to the last"
)]
fn position(index: usize) -> f64 {
    index as f64
}

/// The index of a position `floor`, a whole number from zero up.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the position is clipped to zero and the last index first, so its floor is a whole number in usize's range"
)]
fn whole(floor: f64) -> usize {
    floor as usize
}
