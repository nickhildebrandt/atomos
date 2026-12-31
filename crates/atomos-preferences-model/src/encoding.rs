// SPDX-License-Identifier: Apache-2.0

//! A setting's value as CBOR holds it in both files: a boolean, an
//! integer, a float, a text -- a choice's word and a picture's object name
//! among them, `null` for no picture -- an array of texts, and a record as
//! a map of its fields' names (RFC 8949 section 3).

use atomos_cbor::{Float, Integer, Map};

use crate::definition::{Field, Kind};
use crate::value::{ObjectName, Refusal, Value, refusal};

/// `value` as CBOR holds it.
pub(crate) fn written(value: &Value, kind: &Kind) -> atomos_cbor::Value {
    match (value, kind) {
        (Value::Boolean(value), _) => atomos_cbor::Value::Bool(*value),
        (Value::Integer(value), _) => integer(i128::from(*value)),
        (Value::Unsigned(value), _) => integer(i128::from(*value)),
        // Adding positive zero makes negative zero positive (IEEE 754
        // section 6.3) and leaves every other value as it is, so that the
        // equal values 0.0 and -0.0 are written as equal bytes.
        (Value::Float(value), _) => atomos_cbor::Value::Float(Float::new(*value + 0.0)),
        (Value::Text(text) | Value::Choice(text), _) => atomos_cbor::Value::Text(text.clone()),
        (Value::TextList(texts), _) => atomos_cbor::Value::Array(
            texts
                .iter()
                .map(|text| atomos_cbor::Value::Text(text.clone()))
                .collect(),
        ),
        (Value::Record(values), _) => {
            let fields: &[Field] = if let Kind::Record { fields } = kind {
                fields
            } else {
                &[]
            };
            let mut map = Map::new();
            for (field, value) in fields.iter().zip(values) {
                map.insert(
                    atomos_cbor::Value::Text(field.name.to_owned()),
                    written(value, field.kind),
                );
            }
            atomos_cbor::Value::Map(map)
        }
        (Value::Picture(Some(name)), _) => atomos_cbor::Value::Text(name.as_str().to_owned()),
        (Value::Picture(None), _) => atomos_cbor::Value::Null,
    }
}

/// An integer CBOR holds: every `i64` and `u64` is one.
fn integer(value: i128) -> atomos_cbor::Value {
    atomos_cbor::Value::Integer(Integer::new(value).unwrap_or(Integer::MAX))
}

/// The value of `kind` CBOR's `value` holds.
///
/// # Errors
///
/// The [`Refusal`] where it holds none: another type, or a value outside
/// the kind's bounds.
pub(crate) fn read(kind: &Kind, value: &atomos_cbor::Value) -> Result<Value, Refusal> {
    let read = match (kind, value) {
        (Kind::Boolean, atomos_cbor::Value::Bool(value)) => Value::Boolean(*value),
        (Kind::Integer { .. }, atomos_cbor::Value::Integer(value)) => {
            Value::Integer(i64::try_from(value.value()).map_err(|_| Refusal::Range)?)
        }
        (Kind::Unsigned { .. }, atomos_cbor::Value::Integer(value)) => {
            Value::Unsigned(u64::try_from(value.value()).map_err(|_| Refusal::Range)?)
        }
        (Kind::Float { .. }, atomos_cbor::Value::Float(value)) => Value::Float(value.value()),
        (Kind::Text { .. }, atomos_cbor::Value::Text(text)) => Value::Text(text.clone()),
        (Kind::Choice { .. }, atomos_cbor::Value::Text(text)) => Value::Choice(text.clone()),
        (Kind::TextList { .. }, atomos_cbor::Value::Array(items)) => Value::TextList(
            items
                .iter()
                .map(|item| item.as_text().map(str::to_owned).ok_or(Refusal::Type))
                .collect::<Result<_, _>>()?,
        ),
        (Kind::Record { fields }, atomos_cbor::Value::Map(map)) => {
            if map.len() != fields.len() {
                return Err(Refusal::Fields);
            }
            Value::Record(
                fields
                    .iter()
                    .map(|field| {
                        let value = map
                            .get(&atomos_cbor::Value::Text(field.name.to_owned()))
                            .ok_or(Refusal::Fields)?;
                        read(field.kind, value)
                    })
                    .collect::<Result<_, _>>()?,
            )
        }
        (Kind::Picture, atomos_cbor::Value::Null) => Value::Picture(None),
        (Kind::Picture, atomos_cbor::Value::Text(text)) => {
            Value::Picture(Some(ObjectName::new(text).ok_or(Refusal::Type)?))
        }
        _ => return Err(Refusal::Type),
    };
    refusal(kind, &read).map_or(Ok(read), Err)
}

#[cfg(test)]
mod tests {
    use atomos_cbor::Form;

    use super::written;
    use crate::definition::Kind;
    use crate::value::Value;

    /// The float `value` as the person's file writes it.
    fn bytes(value: f64) -> Vec<u8> {
        let kind = Kind::Float {
            minimum: -1.0,
            maximum: 1.0,
        };
        atomos_cbor::write(&written(&Value::Float(value), &kind), Form::Deterministic)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// Negative zero, equal to zero, is written as zero's bytes; every
    /// other float as itself.
    ///
    /// Verifies: REQ-PREFERENCES-4. Technique: boundary. Oracle: RFC 8949 section 4.2.1.
    #[test]
    fn negative_zero_is_written_as_zero() {
        assert_eq!(bytes(-0.0), bytes(0.0));
        assert_eq!(bytes(0.0), [0xf9, 0x00, 0x00]);
        assert_eq!(bytes(-0.5), [0xf9, 0xb8, 0x00]);
    }

    /// A record is written by its kind's fields: by a kind that names none,
    /// as an empty map.
    ///
    /// Verifies: REQ-PREFERENCES-4. Technique: partition. Oracle: specification.
    #[test]
    fn a_record_is_written_by_its_kind_s_fields() {
        let record = Value::Record(vec![Value::Boolean(true)]);
        assert_eq!(
            written(&record, &Kind::Boolean),
            atomos_cbor::Value::Map(atomos_cbor::Map::new())
        );
    }
}
