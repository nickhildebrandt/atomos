// SPDX-License-Identifier: Apache-2.0
//
// From hayro-interpret's `function::type2` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the entries refused by their rules, the power in
// double precision and the failure of a power with no finite real value
// are atomos's own.

//! Exponential interpolation functions (Type 2, ISO 32000-2 section
//! 7.10.3).
//!
//! A Type 2 function has one input x and n outputs, each
//! `C0 + x^N (C1 - C0)`: `/C0` and `/C1` are arrays of n numbers, `[0.0]`
//! and `[1.0]` where absent, and `/N` is the exponent, so that `N` 1 is a
//! linear interpolation from `C0` at 0 to `C1` at 1. The clause asks the
//! `/Domain` to keep x non-negative where `N` is no integer and away from
//! zero where `N` is negative, since `x^N` has no real value there; a
//! function whose `/Domain` does not is read all the same, and an
//! evaluation at such an x fails ([`Failure::Exponential`]) rather than
//! give a value the clause does not define. The power is taken, and each
//! output computed, in double precision, then rounded to a real.

use atomos_pdf_syntax::object::{Dictionary, Number};

use super::{Error, Failure, Interval, OUTPUTS, Rule, array, numbers, real};

/// An exponential interpolation function.
#[derive(Debug)]
pub(super) struct Exponential {
    /// The outputs at 0.
    c0: Vec<f32>,
    /// The outputs at 1.
    c1: Vec<f32>,
    /// The exponent, `N`.
    exponent: f64,
}

/// `/Domain`'s rule for this type.
const ONE_INPUT: Rule = Rule {
    key: "Domain",
    section: "7.10.3",
    wording: "an exponential interpolation function has one input",
};

/// `/C0`'s rule.
const C0: Rule = Rule {
    key: "C0",
    section: "7.10.3",
    wording: "an array of n numbers, n from 1 to 32",
};

/// `/C1`'s rule.
const C1: Rule = Rule {
    key: "C1",
    section: "7.10.3",
    wording: "an array of as many numbers as /C0, n from 1 to 32",
};

/// `/N`'s rule.
const N: Rule = Rule {
    key: "N",
    section: "7.10.3",
    wording: "the exponent, a number, is required",
};

/// Reads the exponential interpolation function of `dictionary`, whose
/// `/Domain` is `domain`.
pub(super) fn read(dictionary: &Dictionary<'_>, domain: &[Interval]) -> Result<Exponential, Error> {
    if domain.len() != 1 {
        return Err(ONE_INPUT.broken());
    }
    let c0 = match array(dictionary, C0)? {
        Some(array) => numbers(&array, OUTPUTS, C0)?,
        None => vec![0.0],
    };
    let c1 = match array(dictionary, C1)? {
        Some(array) => numbers(&array, OUTPUTS, C1)?,
        None => vec![1.0],
    };
    if c0.is_empty() {
        return Err(C0.broken());
    }
    if c1.len() != c0.len() {
        return Err(C1.broken());
    }
    let exponent = dictionary
        .get::<Number>(N.key)
        .map(|number| number.as_f64())
        .filter(|exponent| exponent.is_finite())
        .ok_or_else(|| N.broken())?;
    Ok(Exponential { c0, c1, exponent })
}

impl Exponential {
    /// The outputs, n.
    pub(super) fn outputs(&self) -> usize {
        self.c0.len()
    }

    /// Evaluates the function at `input`, its one input clipped, into
    /// `output`, n long, adding a unit of work for each output.
    pub(super) fn evaluate(
        &self,
        input: &[f32],
        output: &mut [f32],
        work: &mut u64,
    ) -> Result<(), Failure> {
        let x = f64::from(input.first().copied().unwrap_or_default());
        let power = x.powf(self.exponent);
        if !power.is_finite() {
            return Err(Failure::Exponential);
        }
        for ((value, c0), c1) in output.iter_mut().zip(&self.c0).zip(&self.c1) {
            let computed = real(f64::from(*c0) + power * (f64::from(*c1) - f64::from(*c0)));
            if !computed.is_finite() {
                return Err(Failure::Exponential);
            }
            *value = computed;
        }
        *work = work.saturating_add(u64::try_from(self.c0.len()).unwrap_or(u64::MAX));
        Ok(())
    }
}
