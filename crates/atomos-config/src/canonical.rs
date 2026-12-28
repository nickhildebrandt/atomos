// SPDX-License-Identifier: Apache-2.0

//! The one written form of an assembled machine's configuration
//! ([`crate::schema::Config::canonical_form`]): every value of the schema
//! as serde's derive gives it -- a structure as a map of its fields by
//! their names, a sequence as an array, an absent value as `null` --
//! written in CBOR's deterministic encoding (RFC 8949 section 4.2.1), as
//! atomos writes its own evidence ([`atomos_cbor`], decision 0322): every
//! argument in the fewest bytes, definite lengths alone, and a map's keys
//! in the bytewise order of their encodings, so that the bytes are a
//! function of the values alone, whatever order anything was declared or
//! read in. Nothing of where a value was written is in it
//! ([`crate::error::Location`] and [`atomos_yaml::Spanned`] write their
//! value alone), nor anything the build binds from the project's keys,
//! which are an input of their own.
//!
//! What the lock list holds an image's configuration by (roadmap M9.78):
//! two machines whose assembled configurations are equal write equal
//! bytes, and a line a machine does not read moves nothing of its form.
//!
//! The values of other crates the schema holds, which write no form of
//! their own, are written here as the text they say themselves.

use atomos_brake::class::Class;
use atomos_brake::kept::Kept;
use atomos_brake::limits::Limits;
use atomos_cbor::{Form, Map, Value};
use atomos_vault::administrator::Administrator;
use serde::Serializer;

/// Why a value has no canonical form.
#[derive(Debug, thiserror::Error)]
pub enum Unwritten {
    /// serde's data model, as a tree of values, has no place for a value
    /// of it: a map whose keys are not text, or a number past 64 bits. Its
    /// cause is said here alone, for serde's message may quote the value,
    /// and a secret passes through the configuration.
    #[error(
        "a value of the configuration is none of serde's data model: a map whose keys are not \
         text, or a number past 64 bits"
    )]
    Value,
    /// CBOR's deterministic encoding refused it.
    #[error("CBOR's deterministic encoding refused the configuration")]
    Encoded(#[from] atomos_cbor::Error),
}

/// `value` in its one written form: serde's data model of it, in CBOR's
/// deterministic encoding.
///
/// # Errors
///
/// [`Unwritten`], where serde or the encoding refuses a value of it.
pub(crate) fn deterministic<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, Unwritten> {
    let value = cbor(atomos_json::to_value(value).map_err(|_| Unwritten::Value)?);
    Ok(atomos_cbor::write(&value, Form::Deterministic)?)
}

/// `value`, a value of serde's data model, as CBOR's: `null`, a boolean,
/// an integer -- unsigned, or negative -- or a float where it is neither,
/// a text string, an array, and a map keyed by text.
fn cbor(value: atomos_json::Value) -> Value {
    match value {
        atomos_json::Value::Null => Value::Null,
        atomos_json::Value::Bool(truth) => Value::Bool(truth),
        atomos_json::Value::Number(number) => number
            .as_u64()
            .map(Value::from)
            .or_else(|| number.as_i64().map(Value::from))
            .or_else(|| number.as_f64().map(Value::from))
            .unwrap_or(Value::Null),
        atomos_json::Value::String(text) => Value::Text(text),
        atomos_json::Value::Array(values) => Value::Array(values.into_iter().map(cbor).collect()),
        atomos_json::Value::Object(fields) => {
            let mut map = Map::default();
            for (name, value) in fields {
                map.insert(Value::Text(name), cbor(value));
            }
            Value::Map(map)
        }
    }
}

/// `value` as the text it says.
pub(crate) fn said<T: std::fmt::Display, S: Serializer>(
    value: &T,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_str(value)
}

/// `value`, where there is one, as the text it says.
#[expect(
    clippy::ref_option,
    reason = "serde's serialize_with hands the field as it is declared"
)]
pub(crate) fn said_if<T: std::fmt::Display, S: Serializer>(
    value: &Option<T>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match value {
        Some(value) => serializer.serialize_some(&value.to_string()),
        None => serializer.serialize_none(),
    }
}

/// Each of `values`, in its order, as the text it says.
pub(crate) fn each_said<T: std::fmt::Display, S: Serializer>(
    values: &[T],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(values.iter().map(ToString::to_string))
}

/// The administrators, in their order, each as the line a declaration
/// writes them in (`atomos_brake::declaration::Declaration::lines`): name,
/// the day the key was made, the day it expires and the key.
pub(crate) fn administrators<S: Serializer>(
    values: &[Administrator],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(values.iter().map(|administrator| {
        format!(
            "{} {} {} {}",
            administrator.name, administrator.created, administrator.expires, administrator.key
        )
    }))
}

/// The brake's limits, a line for every class as its image's file writes
/// it ([`Limits::line`]).
pub(crate) fn limits<S: Serializer>(value: &Limits, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(Class::ALL.iter().map(|class| value.line(*class)))
}

/// The entries the version keeps its workloads' data in, in their one
/// order, each as a declaration writes it after `entry `.
pub(crate) fn kept<S: Serializer>(value: &Kept, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(value.entries().map(ToString::to_string))
}

/// The generations of each entry a cluster's workloads are given, as the
/// record of a member's build keeps them
/// ([`crate::workload::projection::VaultEntry::each`]).
pub(crate) fn generations<S: Serializer>(
    value: &crate::workload::projection::Generations,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(crate::workload::projection::VaultEntry::each(value))
}

/// A single virtual machine's derived settings, where there are any, as
/// the file the build writes beside its image says them
/// ([`atomos_settings::Settings::written`]).
#[expect(
    clippy::ref_option,
    reason = "serde's serialize_with hands the field as it is declared"
)]
pub(crate) fn settings<S: Serializer>(
    value: &Option<atomos_settings::Settings>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match value {
        Some(value) => serializer.serialize_some(&value.written()),
        None => serializer.serialize_none(),
    }
}

#[cfg(test)]
mod tests {
    /// Verifies: REQ-UPDATE-194. Technique: equivalence partitioning over
    /// serde's data model -- `null`, each boolean, an unsigned, a negative
    /// and a fractional number, text, an array and a map -- and the order
    /// of a map's fields. Oracle: RFC 8949 section 4.2.1 and appendix A's
    /// encodings, written out byte for byte.
    #[test]
    fn every_value_is_written_in_cbor_s_deterministic_encoding() {
        let value = atomos_json::json!({
            "b": [null, true, false, 0, 24, -1, 1.5, "x"],
            "a": {},
        });
        let written = super::deterministic(&value).expect("written");
        // A map of two: "a", an empty map; "b", an array of eight -- null,
        // true, false, 0, 24, -1, 1.5 in half precision and "x".
        assert_eq!(
            atomos_hexadecimal::encode(&written),
            "a26161a0616288f6f5f4001818\
             20f93e006178"
        );
        // The fields' order is the encoding's, never the writer's.
        let reordered = atomos_json::json!({
            "a": {},
            "b": [null, true, false, 0, 24, -1, 1.5, "x"],
        });
        assert_eq!(super::deterministic(&reordered).expect("written"), written);
    }

    /// Verifies: REQ-UPDATE-194. Technique: error guessing -- a map whose
    /// keys are not text, which serde's data model as JSON holds it has no
    /// place for. Oracle: specification -- refused, never written otherwise.
    #[test]
    fn a_value_outside_serde_s_text_keyed_model_is_refused() {
        let keyed = std::collections::BTreeMap::from([((1, 2), "pair")]);
        let refused = super::deterministic(&keyed).expect_err("no text key");
        assert_eq!(
            refused.to_string(),
            "a value of the configuration is none of serde's data model: a map whose keys are not \
             text, or a number past 64 bits"
        );
    }
}
