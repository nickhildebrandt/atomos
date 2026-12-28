// SPDX-License-Identifier: Apache-2.0
//
// From hayro-interpret's `function::type3` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the entries refused by their rules, the bounds held
// in order within the domain, the subfunctions' bytes held of the budget
// and their refusals by their place are atomos's own.

//! Stitching functions (Type 3, ISO 32000-2 section 7.10.4).
//!
//! A Type 3 function has one input and stitches k subfunctions of one
//! input each, all with the same n outputs (`/Functions`), over k
//! intervals of its domain: `/Bounds`, k - 1 numbers in order within the
//! `/Domain`, divide it as
//!
//! ```text
//! Domain0 .. Bounds0 .. Bounds1 .. ... .. Bounds(k-2) .. Domain1
//! ```
//!
//! each interval closed below and open above, the last closed at both
//! ends. An input falling in interval i is mapped linearly onto the pair i
//! of `/Encode`, and subfunction i is evaluated there. Where `Domain0`
//! equals `Bounds0` the first interval is the point `Domain0`, which
//! belongs to the first subfunction alone. The clause asks the bounds to
//! be in increasing order; two equal bounds, which producers write for a
//! hard edge between two colours, are read as an empty interval whose
//! subfunction is never chosen, and only a bound below the one before it,
//! or outside the domain, is refused. A missing `/Bounds` is read as an
//! empty one, which a function of one subfunction has.
//!
//! The subfunctions are read with the function, each one level deeper
//! than it, at most [`NESTING`](super::NESTING) levels; a subfunction
//! that cannot be read refuses the function, with its place
//! ([`Error::Subfunction`]).

use atomos_budget::Reservation;
use atomos_pdf_syntax::context::Context;
use atomos_pdf_syntax::object::{Dictionary, Object};

use super::{
    Error, Failure, Function, Interval, Rule, array, bytes_of, intervals, numbers, read_nested,
    real,
};

/// A stitching function.
#[derive(Debug)]
pub(super) struct Stitching {
    /// The subfunctions with their intervals, at least one.
    pieces: Vec<Piece>,
}

/// A subfunction and the interval of the domain it is evaluated on.
#[derive(Debug)]
struct Piece {
    /// The interval: `Domain0` or a bound, and the next bound or
    /// `Domain1`.
    interval: Interval,
    /// The pair of `/Encode` the interval maps onto.
    encode: Interval,
    /// The subfunction.
    function: Function,
}

/// `/Domain`'s rule for this type.
const ONE_INPUT: Rule = Rule {
    key: "Domain",
    section: "7.10.4",
    wording: "a stitching function has one input",
};

/// `/Functions`' rule.
const FUNCTIONS: Rule = Rule {
    key: "Functions",
    section: "7.10.4",
    wording: "an array of k functions, k at least one, each of one input, all with as many outputs",
};

/// `/Bounds`' rule.
const BOUNDS: Rule = Rule {
    key: "Bounds",
    section: "7.10.4",
    wording: "an array of k - 1 numbers in increasing order, each within the domain",
};

/// `/Encode`'s rule.
const ENCODE: Rule = Rule {
    key: "Encode",
    section: "7.10.4",
    wording: "an array of 2 x k numbers, one pair for each subfunction",
};

/// Reads the stitching function of `dictionary`, whose `/Domain` is
/// `domain`, itself `level` deep; its subfunctions and intervals hold
/// their bytes in `held`. The function and its outputs.
pub(super) fn read(
    dictionary: &Dictionary<'_>,
    domain: &[Interval],
    context: &Context,
    level: usize,
    held: &mut Reservation,
) -> Result<(Stitching, usize), Error> {
    let [domain] = domain else {
        return Err(ONE_INPUT.broken());
    };
    let listed = array(dictionary, FUNCTIONS)?.ok_or_else(|| FUNCTIONS.broken())?;
    let count = listed.items().count();
    if count == 0 {
        return Err(FUNCTIONS.broken());
    }
    held.grow(bytes_of::<Piece>(count).saturating_add(bytes_of::<f32>(3 * count)))?;
    let bounds = match array(dictionary, BOUNDS)? {
        Some(array) => numbers(&array, count.saturating_sub(1), BOUNDS)?,
        None => Vec::new(),
    };
    let encode = intervals(&numbers(
        &array(dictionary, ENCODE)?.ok_or_else(|| ENCODE.broken())?,
        2 * count,
        ENCODE,
    )?);
    if bounds.len() + 1 != count {
        return Err(BOUNDS.broken());
    }
    if encode.len() != count {
        return Err(ENCODE.broken());
    }
    let mut edges = Vec::with_capacity(count + 1);
    edges.push(domain.min);
    edges.extend(bounds);
    edges.push(domain.max);
    if edges.windows(2).any(|pair| pair.first() > pair.last()) {
        return Err(BOUNDS.broken());
    }
    let mut pieces = Vec::with_capacity(count);
    let mut outputs = None;
    for ((index, object), (encode, edge)) in listed
        .iter::<Object<'_>>()
        .enumerate()
        .zip(encode.into_iter().zip(edges.windows(2)))
    {
        let function = read_nested(&object, context, level + 1).map_err(|cause| match cause {
            Error::Stopped(stop) => Error::Stopped(stop),
            cause => Error::Subfunction {
                index,
                cause: Box::new(cause),
            },
        })?;
        if function.inputs() != 1
            || *outputs.get_or_insert(function.outputs()) != function.outputs()
        {
            return Err(FUNCTIONS.broken());
        }
        let interval = Interval {
            min: edge.first().copied().unwrap_or(domain.min),
            max: edge.last().copied().unwrap_or(domain.max),
        };
        pieces.push(Piece {
            interval,
            encode,
            function,
        });
    }
    // A subfunction that resolves to no object ends the list early.
    match outputs {
        Some(outputs) if pieces.len() == count => Ok((Stitching { pieces }, outputs)),
        _ => Err(FUNCTIONS.broken()),
    }
}

impl Stitching {
    /// Evaluates the function at `input`, its one input clipped, into
    /// `output` by the subfunction of the interval it falls in, adding the
    /// subfunction's work.
    pub(super) fn evaluate(
        &self,
        input: &[f32],
        output: &mut [f32],
        work: &mut u64,
    ) -> Result<(), Failure> {
        let x = input.first().copied().unwrap_or_default();
        let inner = self.pieces.len().saturating_sub(1);
        let mut index = self
            .pieces
            .get(..inner)
            .unwrap_or_default()
            .partition_point(|piece| piece.interval.max <= x);
        // Where Domain0 equals Bounds0, Domain0 is the first interval's
        // alone.
        if self.pieces.first().is_some_and(|first| {
            first.interval.max <= first.interval.min && x <= first.interval.min
        }) {
            index = 0;
        }
        self.pieces.get(index).map_or(Ok(()), |piece| {
            let encoded = real(piece.interval.map(x, piece.encode));
            piece.function.run(&[encoded], output, work)
        })
    }
}
