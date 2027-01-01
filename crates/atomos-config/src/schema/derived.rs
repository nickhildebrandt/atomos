// SPDX-License-Identifier: Apache-2.0

//! The keys a file never writes because they follow from what it writes:
//! a consequence of other keys, said where it is taken and refused where a
//! file writes it, naming what it follows from and which key to write
//! instead (D8).
//!
//! Such a key stays a field of its block, of a type whose value is never
//! read: [`Derived`]. Absent, it is derived; written, with any value, the
//! block's check refuses it at the key with its [`Derivation::FOLLOWS`],
//! which is also what the field table and the JSON Schema say of its
//! absence -- one sentence, written once. The registry describes it as a
//! consequence whose shape is refused (`registry::Shape::Refused`), the
//! one shape it shares with a removed key ([`super::removed`]).

use std::marker::PhantomData;

use serde::de::{Deserialize, Deserializer, IgnoredAny};

/// What a key follows from.
pub trait Derivation {
    /// What it follows from and which key to write instead: the one
    /// sentence a refusal of the key says after `take it out: `, and the
    /// registry's word for its absence.
    const FOLLOWS: &'static str;
}

/// A key that follows from others: read as any value at all, so that the
/// block's check refuses it at its line whatever it holds, with `D`'s
/// reason. No value of it is ever read.
#[derive(Debug, Clone, Copy)]
pub struct Derived<D>(PhantomData<D>);

impl<'de, D> Deserialize<'de> for Derived<D> {
    fn deserialize<De: Deserializer<'de>>(deserializer: De) -> Result<Self, De::Error> {
        IgnoredAny::deserialize(deserializer)?;
        Ok(Self(PhantomData))
    }
}

/// A workload's `availability`, the protection need of its availability:
/// the category of the workload's `tolerable_downtime` by the bounds atomos
/// fixes after BSI 200-2's example (D-20261229-2222).
#[derive(Debug, Clone, Copy)]
pub enum Availability {}

impl Derivation for Availability {
    const FOLLOWS: &'static str = "atomos fixes the availability category's bounds after the \
         example BSI 200-2 gives of its categories -- a tolerable downtime of more than 24 hours \
         normal, one to 24 hours high, less than one hour very high -- so it is derived from \
         `tolerable_downtime` and printed, never said twice (decision 0084)";
}
