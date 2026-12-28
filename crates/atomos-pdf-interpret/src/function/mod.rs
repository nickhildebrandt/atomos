// SPDX-License-Identifier: Apache-2.0
//
// From hayro-interpret's `function` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the refusals by the rule a function breaks, the
// bounds on its inputs, outputs and nesting, the bytes it holds of the
// document's budget and the work each evaluation spends of it are
// atomos's own.

//! The functions of ISO 32000-2 section 7.10, which colour spaces,
//! shadings, spot functions and transfer functions are made of.
//!
//! A function maps m inputs to n outputs. Its dictionary's `/Domain`
//! gives an interval for each input and its `/Range` one for each output
//! (section 7.10.1): an input outside its interval is clipped to it before
//! the function is evaluated, and an output to its interval after, where
//! the function has a `/Range`. There are four types:
//!
//! - *Sampled* (Type 0, section 7.10.2): a table of samples in a stream,
//!   interpolated between. The samples are kept as the bytes the stream
//!   decodes to and read by their bit offset when they are needed, never
//!   expanded; each evaluation interpolates between the 2^k corners of the
//!   cell its input falls in, k the inputs that fall between two samples.
//! - *Exponential interpolation* (Type 2, section 7.10.3): one input x,
//!   each output `C0 + x^N (C1 - C0)`.
//! - *Stitching* (Type 3, section 7.10.4): one input, whose `/Bounds`
//!   divide the domain into intervals, each mapped by `/Encode` onto the
//!   domain of a subfunction of its own.
//! - *PostScript calculator* (Type 4, section 7.10.5): a program in the
//!   subset of PostScript of Table 42. It is read once into instructions
//!   and interpreted, never compiled to code (`pdf.js`'s compiler of these
//!   programs was CVE-2018-5158), with an operand stack of [`STACK`]
//!   entries and at most [`FUEL`] instructions an evaluation.
//!
//! A function is [`read`] whole, once: every entry checked against its
//! rule, a stitching function's subfunctions read with it, a sampled
//! function's stream decoded and a calculator function's program read;
//! what cannot be read is refused with the rule it breaks ([`Error`]).
//! What it keeps -- the samples, the instructions, the subfunctions --
//! holds its bytes of the document's budget for as long as the function
//! lives, and every function read spends a unit of the budget's work, so
//! that a stitching function whose subfunctions name one function many
//! times over is stopped by the work it would take. A [`Function`] is
//! cheap to clone and is shared between threads.
//!
//! [`Function::evaluate`] evaluates it at one input, into one output, and
//! spends of a budget the work it did, once, at its end: a unit for the
//! evaluation, and one for each sample a sampled function interpolates,
//! each output of an exponential one, and each instruction a calculator
//! function runs -- a stitching function's the work of its subfunction --
//! so that a shading evaluating a function at each of its points is
//! bounded by the document's work. An evaluation fails ([`Failure`]) only
//! where its value is undefined, its program meets a PostScript error or
//! runs out of fuel, or the budget stops it.
//!
//! # Bounds
//!
//! - [`INPUTS`] and [`OUTPUTS`]: a function's inputs and outputs, as many
//!   as a colour space has components.
//! - [`SAMPLED_INPUTS`]: a sampled function's inputs, which bound the
//!   corners one evaluation interpolates.
//! - [`NESTING`]: the depth of stitching functions in each other.
//! - [`STACK`] and [`FUEL`]: a calculator function's operand stack, and
//!   the instructions one evaluation runs.
//!
//! # Examples
//!
//! An exponential interpolation function from red to green, read from
//! bytes on their own, evaluated a quarter of the way:
//!
//! ```
//! use atomos_budget::{Budget, Limits};
//! use atomos_pdf_interpret::function;
//! use atomos_pdf_syntax::context::{self, Context};
//! use atomos_pdf_syntax::object;
//!
//! let object = object::read(b"<< /FunctionType 2 /Domain [0 1] /C0 [1 0] /C1 [0 1] /N 1 >>")?;
//! let budget = Budget::new(Limits { bytes: 1 << 20, work: 1 << 20 });
//! let context = Context::new(budget.clone(), context::Limits::DEFAULT);
//! let red_to_green = function::read(&object, &context)?;
//! let mut colour = [0.0; 2];
//! red_to_green.evaluate(&[0.25], &mut colour, &budget)?;
//! assert_eq!(colour, [0.75, 0.25]);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod calculator;
mod error;
mod exponential;
mod sampled;
mod stitching;

use std::sync::Arc;

use atomos_budget::{Budget, Reservation};
use atomos_pdf_syntax::context::Context;
use atomos_pdf_syntax::object::{Array, Dictionary, Number, Object};

pub use error::{Error, Failure};

/// The most inputs a function takes: 32, the colourants a `DeviceN`
/// colour space has at most (ISO 32000-1 Annex C), whose tint transform
/// is the function with the most inputs a document holds; upstream's
/// bound too.
pub const INPUTS: usize = 32;

/// The most outputs a function gives: 32, the most components a colour
/// space has, as [`INPUTS`] reckons them.
pub const OUTPUTS: usize = 32;

/// The most inputs a sampled function (Type 0) takes: 16. An evaluation
/// interpolates between up to 2^m corners of the table, so 16 inputs are
/// at most 65,536 corners an evaluation -- far beyond the four of a CMYK
/// table, and as many as a table of two samples an input has samples --
/// while 32 would be four billion.
pub const SAMPLED_INPUTS: usize = 16;

/// The deepest that stitching functions (Type 3) nest, the outermost
/// function the first: 32, upstream's bound. Reading and evaluating a
/// stitching function recurse once for each level, so the bound is that
/// recursion's; a document's stitching functions nest two or three deep.
pub const NESTING: usize = 32;

/// The entries of a PostScript calculator function's operand stack: 100,
/// the bound ISO 32000-2 sets on it (section 7.10.5.1, and Annex C among
/// the limits of an implementation).
pub const STACK: usize = 100;

/// The most instructions one evaluation of a PostScript calculator
/// function runs: 65,536. A program has no loops -- `if` and `ifelse` only
/// skip forward -- so an evaluation runs each of its instructions at most
/// once, and a program of up to 65,536 numbers and operators, a few
/// hundred kilobytes of text, runs whole; the colour conversions and spot
/// functions producers write run tens to hundreds. The bound keeps one
/// evaluation of a program read from a stream of any size to about a
/// millisecond, and the budget's work bounds them all together.
pub const FUEL: u64 = 65_536;

/// A function of ISO 32000-2 section 7.10, read whole.
#[derive(Debug, Clone)]
pub struct Function(Arc<Shared>);

/// What a function's clones share.
#[derive(Debug)]
struct Shared {
    /// The interval of each input.
    domain: Vec<Interval>,
    /// The interval of each output, where the function has a `/Range`.
    range: Option<Vec<Interval>>,
    /// The outputs.
    outputs: usize,
    /// The function of its type.
    kind: Kind,
    /// The bytes of the budget its instructions and subfunctions hold.
    _held: Reservation,
}

/// A function of each type.
#[derive(Debug)]
enum Kind {
    /// Type 0.
    Sampled(sampled::Sampled),
    /// Type 2.
    Exponential(exponential::Exponential),
    /// Type 3.
    Stitching(stitching::Stitching),
    /// Type 4.
    Calculator(calculator::Calculator),
}

/// Reads the function that `object` is: a dictionary (Types 2 and 3) or a
/// stream (all four types), its references resolved through the document
/// it came from, its stream decoded and its bytes held of `context`'s
/// budget.
///
/// # Errors
///
/// An [`Error`] naming the rule of section 7.10 the function breaks, or
/// the bound of this reader it passes; [`Error::Stopped`] where the budget
/// refused its bytes or its work, or its request is stale.
pub fn read(object: &Object<'_>, context: &Context) -> Result<Function, Error> {
    read_nested(object, context, 1)
}

/// Reads the function that `object` is, `level` deep in stitching
/// functions, the outermost the first.
fn read_nested(object: &Object<'_>, context: &Context, level: usize) -> Result<Function, Error> {
    if level > NESTING {
        return Err(Error::Nesting { most: NESTING });
    }
    context.budget().spend(1)?;
    let (dictionary, stream) = match object {
        Object::Dictionary(dictionary) => (dictionary, None),
        Object::Stream(stream) => (stream.dictionary(), Some(stream)),
        _ => return Err(Error::NoFunction),
    };
    let Some(function_type @ (0 | 2 | 3 | 4)) = dictionary
        .get::<Number>(FUNCTION_TYPE)
        .filter(Number::is_integer)
        .map(|number| number.as_i64())
    else {
        return Err(Error::FunctionType);
    };
    let domain = domain(dictionary)?;
    let range = range(dictionary)?;
    let mut held = context.budget().nothing();
    let (kind, outputs) = match (function_type, stream) {
        (0, Some(stream)) => {
            let range = range.as_deref().ok_or_else(|| RANGE_REQUIRED.broken())?;
            let sampled = sampled::read(stream, &domain, range, context)?;
            (Kind::Sampled(sampled), range.len())
        }
        (2, _) => {
            let exponential = exponential::read(dictionary, &domain)?;
            let outputs = exponential.outputs();
            (Kind::Exponential(exponential), outputs)
        }
        (3, _) => {
            let (stitching, outputs) =
                stitching::read(dictionary, &domain, context, level, &mut held)?;
            (Kind::Stitching(stitching), outputs)
        }
        (4, Some(stream)) => {
            let range = range.as_deref().ok_or_else(|| RANGE_REQUIRED.broken())?;
            let calculator = calculator::read(stream, context, &mut held)?;
            (Kind::Calculator(calculator), range.len())
        }
        // Types 0 and 4 given as a dictionary.
        (function_type, _) => {
            return Err(Error::NoStream {
                function_type: u8::try_from(function_type).unwrap_or_default(),
            });
        }
    };
    if range.as_ref().is_some_and(|range| range.len() != outputs) {
        return Err(RANGE_OUTPUTS.broken());
    }
    Ok(Function(Arc::new(Shared {
        domain,
        range,
        outputs,
        kind,
        _held: held,
    })))
}

impl Function {
    /// The function's inputs, m: the intervals of its `/Domain`.
    #[must_use]
    pub fn inputs(&self) -> usize {
        self.0.domain.len()
    }

    /// The function's outputs, n.
    #[must_use]
    pub fn outputs(&self) -> usize {
        self.0.outputs
    }

    /// Evaluates the function at `input` into `output`, each input
    /// clipped to its interval of the `/Domain` first and each output to
    /// its interval of the `/Range` after, where the function has one
    /// (section 7.10.1); then spends of `budget` the work it did.
    ///
    /// # Errors
    ///
    /// [`Failure::Inputs`] or [`Failure::Outputs`] where `input` or
    /// `output` is not as long as the function has inputs or outputs, and
    /// nothing is evaluated; another [`Failure`] where the evaluation has
    /// no result, its work spent as well; [`Failure::Stopped`] where the
    /// budget refuses the work, or its request is stale, whatever the
    /// evaluation's own result -- the output then holds what the
    /// evaluation wrote.
    pub fn evaluate(
        &self,
        input: &[f32],
        output: &mut [f32],
        budget: &Budget,
    ) -> Result<(), Failure> {
        if input.len() != self.inputs() {
            return Err(Failure::Inputs {
                expected: self.inputs(),
                given: input.len(),
            });
        }
        if output.len() != self.outputs() {
            return Err(Failure::Outputs {
                expected: self.outputs(),
                given: output.len(),
            });
        }
        let mut work = 0;
        let evaluated = self.run(input, output, &mut work);
        budget.spend(work)?;
        evaluated
    }

    /// Evaluates the function at `input`, whose length is its inputs, into
    /// `output`, whose length is its outputs, adding the work it does to
    /// `work`.
    fn run(&self, input: &[f32], output: &mut [f32], work: &mut u64) -> Result<(), Failure> {
        let shared = &*self.0;
        let mut clipped = [0.0; INPUTS];
        for ((clipped, value), interval) in clipped.iter_mut().zip(input).zip(&shared.domain) {
            *clipped = interval.clip(*value);
        }
        let clipped = clipped.get(..shared.domain.len()).unwrap_or_default();
        *work = work.saturating_add(1);
        match &shared.kind {
            Kind::Sampled(sampled) => sampled.evaluate(clipped, output, work),
            Kind::Exponential(exponential) => exponential.evaluate(clipped, output, work)?,
            Kind::Stitching(stitching) => stitching.evaluate(clipped, output, work)?,
            Kind::Calculator(calculator) => calculator.evaluate(clipped, output, work)?,
        }
        for (value, interval) in output.iter_mut().zip(shared.range.iter().flatten()) {
            *value = interval.clip(*value);
        }
        Ok(())
    }
}

/// A closed interval of reals: an input's domain, an output's range, an
/// interval of `/Encode` or `/Decode`, whose minimum may there be the
/// greater.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Interval {
    /// The first number of the pair.
    min: f32,
    /// The second number of the pair.
    max: f32,
}

impl Interval {
    /// `value` clipped to the interval; a value that is no number is its
    /// minimum.
    fn clip(self, value: f32) -> f32 {
        value.max(self.min).min(self.max)
    }

    /// `value` mapped linearly from this interval onto `to`, in double
    /// precision: the `Interpolate` of sections 7.10.2 and 7.10.4. An
    /// interval of one point maps every value to `to`'s first number.
    fn map(self, value: f32, to: Self) -> f64 {
        let span = f64::from(self.max) - f64::from(self.min);
        if span == 0.0 {
            return f64::from(to.min);
        }
        f64::from(to.min)
            + (f64::from(value) - f64::from(self.min)) * (f64::from(to.max) - f64::from(to.min))
                / span
    }
}

/// A rule of section 7.10 that an entry's value keeps.
#[derive(Debug, Clone, Copy)]
struct Rule {
    /// The entry's key.
    key: &'static str,
    /// The clause of ISO 32000-2 that sets the rule.
    section: &'static str,
    /// The rule, in words.
    wording: &'static str,
}

impl Rule {
    /// The refusal of an entry that breaks the rule.
    fn broken(self) -> Error {
        Error::Entry {
            key: self.key,
            section: self.section,
            rule: self.wording,
        }
    }
}

/// The key of a function's type.
const FUNCTION_TYPE: &str = "FunctionType";

/// `/Domain`'s rule.
const DOMAIN: Rule = Rule {
    key: "Domain",
    section: "7.10.1",
    wording: "an array of 2 x m numbers, m at least one, each minimum no greater than its maximum",
};

/// `/Range`'s rule.
const RANGE: Rule = Rule {
    key: "Range",
    section: "7.10.1",
    wording: "an array of 2 x n numbers, n at least one, each minimum no greater than its maximum",
};

/// `/Range`'s rule for the types that require it.
const RANGE_REQUIRED: Rule = Rule {
    key: "Range",
    section: "7.10.1",
    wording: "a sampled or PostScript calculator function has a range",
};

/// `/Range`'s rule for its length.
const RANGE_OUTPUTS: Rule = Rule {
    key: "Range",
    section: "7.10.1",
    wording: "an interval for each output of the function",
};

/// The function's domain: one interval for each input, at most
/// [`INPUTS`].
fn domain(dictionary: &Dictionary<'_>) -> Result<Vec<Interval>, Error> {
    let array = array(dictionary, DOMAIN)?.ok_or_else(|| DOMAIN.broken())?;
    let count = array.items().count().div_ceil(2);
    if count > INPUTS {
        return Err(Error::Inputs {
            count,
            most: INPUTS,
        });
    }
    ordered(&numbers(&array, 2 * INPUTS, DOMAIN)?, DOMAIN)
}

/// The function's range, where it has one: one interval for each output,
/// at most [`OUTPUTS`].
fn range(dictionary: &Dictionary<'_>) -> Result<Option<Vec<Interval>>, Error> {
    let Some(array) = array(dictionary, RANGE)? else {
        return Ok(None);
    };
    let count = array.items().count().div_ceil(2);
    if count > OUTPUTS {
        return Err(Error::Outputs {
            count,
            most: OUTPUTS,
        });
    }
    ordered(&numbers(&array, 2 * OUTPUTS, RANGE)?, RANGE).map(Some)
}

/// The intervals of `numbers`, at least one, each whose minimum is no
/// greater than its maximum; refused by `rule` otherwise.
fn ordered(numbers: &[f32], rule: Rule) -> Result<Vec<Interval>, Error> {
    let intervals = intervals(numbers);
    if numbers.is_empty()
        || numbers.len() % 2 != 0
        || intervals.iter().any(|interval| interval.min > interval.max)
    {
        return Err(rule.broken());
    }
    Ok(intervals)
}

/// The pairs of `numbers` as intervals, a last odd number left out.
fn intervals(numbers: &[f32]) -> Vec<Interval> {
    numbers
        .iter()
        .step_by(2)
        .zip(numbers.iter().skip(1).step_by(2))
        .map(|(&min, &max)| Interval { min, max })
        .collect()
}

/// The array that is the value of `rule`'s key, none where the function
/// has no entry for it; refused by `rule` where the value is no array.
fn array<'a>(dictionary: &Dictionary<'a>, rule: Rule) -> Result<Option<Array<'a>>, Error> {
    match dictionary.get::<Object<'a>>(rule.key) {
        None | Some(Object::Null(_)) => Ok(None),
        Some(Object::Array(array)) => Ok(Some(array)),
        Some(_) => Err(rule.broken()),
    }
}

/// The items of `array`, each a number finite as a real, at most `most`
/// of them; refused by `rule` otherwise.
fn numbers(array: &Array<'_>, most: usize, rule: Rule) -> Result<Vec<f32>, Error> {
    let count = array.items().count();
    if count > most {
        return Err(rule.broken());
    }
    let mut numbers = Vec::with_capacity(count);
    for item in array.iter::<Object<'_>>() {
        match item {
            Object::Number(number) if number.as_f32().is_finite() => numbers.push(number.as_f32()),
            _ => return Err(rule.broken()),
        }
    }
    // An item that resolves to no object -- a reference to an object the
    // document lacks -- ends the iteration early: the null it stands for
    // is no number.
    (numbers.len() == count)
        .then_some(numbers)
        .ok_or_else(|| rule.broken())
}

/// The bytes `count` values of `T` take, for a reservation.
fn bytes_of<T>(count: usize) -> u64 {
    u64::try_from(count.saturating_mul(size_of::<T>())).unwrap_or(u64::MAX)
}

/// `value` rounded to the nearest real, infinite past the range of one.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a function's values are reals: one computed in double precision is rounded to the nearest"
)]
fn real(value: f64) -> f32 {
    value as f32
}
