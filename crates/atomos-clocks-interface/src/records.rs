// SPDX-License-Identifier: GPL-3.0-or-later

//! The model's records as D-Bus values and back: an `a{sv}` a record, an
//! `aa{sv}` a list of them -- the form they take on the bus (decision
//! 0138), written and read by `atomos-dbus`'s one marshalling. A value's
//! D-Bus type becomes the model's [`Value`]: a string, a 64-bit integer
//! (`x`), an array of them (`ax`); a type the records never hold is handed
//! on by its signature, for the model's reader to refuse. What the records
//! mean is the model's ([`atomos_clocks_model::record`]); their form in the
//! files the Clocks keep is [`crate::files`]'.

use atomos_clocks_model::record::{Record, Value};
use atomos_dbus::signature::Type;
use atomos_dbus::value::{self as dbus, Array};

/// The type of a record, `a{sv}`'s element.
fn entry() -> Type {
    Type::DictEntry(Box::new(Type::String), Box::new(Type::Variant))
}

/// The type of a record, `a{sv}`.
#[must_use]
pub fn record_type() -> Type {
    Type::Array(Box::new(entry()))
}

/// The type of a list of records, `aa{sv}`.
#[must_use]
pub fn list_type() -> Type {
    Type::Array(Box::new(record_type()))
}

/// The records of an `aa{sv}`, in order; none where the value is of
/// another type.
#[must_use]
pub fn read(value: &dbus::Value) -> Vec<Record> {
    match value {
        dbus::Value::Array(list) if *list.element() == record_type() => {
            list.items().iter().filter_map(record_of).collect()
        }
        _ => Vec::new(),
    }
}

/// The record of an `a{sv}`, its entries in order; none where the value is
/// of another type.
#[must_use]
pub fn record_of(value: &dbus::Value) -> Option<Record> {
    let dbus::Value::Array(entries) = value else {
        return None;
    };
    if *entries.element() != entry() {
        return None;
    }
    Some(
        entries
            .entries()
            .filter_map(|(key, boxed)| Some((key.string()?.to_owned(), of_value(boxed.variant()?))))
            .collect(),
    )
}

/// The model's value of a D-Bus value: text, an integer or a list of
/// them, or the type's signature for any other.
fn of_value(value: &dbus::Value) -> Value {
    match value {
        dbus::Value::String(text) => Value::Text(text.clone()),
        dbus::Value::Int64(integer) => Value::Integer(*integer),
        dbus::Value::Array(integers) if *integers.element() == Type::Int64 => Value::Integers(
            integers
                .items()
                .iter()
                .filter_map(dbus::Value::int64)
                .collect(),
        ),
        other => Value::Other(other.type_of().to_string()),
    }
}

/// The `aa{sv}` of `records`, each record's entries in its order.
#[must_use]
pub fn written(records: &[Record]) -> dbus::Value {
    dbus::Value::Array(Array::of_variant_dictionaries(records.iter().map(entries)))
}

/// The `a{sv}` of a record, its entries in order; a value of a type the
/// model never writes is left out.
#[must_use]
pub fn dictionary(record: &Record) -> dbus::Value {
    dbus::Value::Array(Array::variant_dictionary(entries(record)))
}

/// The entries of a record's `a{sv}`, each value of a type the model
/// writes.
fn entries(record: &Record) -> Vec<(String, dbus::Value)> {
    record
        .iter()
        .filter_map(|(key, value)| to_value(value).map(|value| (key.clone(), value)))
        .collect()
}

/// The D-Bus value of one of the model's values; none for a value of
/// another type, which the model never writes.
fn to_value(value: &Value) -> Option<dbus::Value> {
    match value {
        Value::Text(text) => Some(text.as_str().into()),
        Value::Integer(integer) => Some((*integer).into()),
        Value::Integers(integers) => Some(dbus::Value::Array(Array::of_int64s(
            integers.iter().copied(),
        ))),
        Value::Other(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use atomos_clocks_model::record::{Record, Value};
    use atomos_dbus::value::{self as dbus, Array};

    use super::{dictionary, read, record_of, written};

    #[test]
    fn records_are_written_and_read_back_whole() {
        let records = vec![
            vec![
                ("name".to_owned(), Value::Text("Wake".to_owned())),
                ("hour".to_owned(), Value::Integer(7)),
                ("ends".to_owned(), Value::Integer(i64::MAX)),
                ("days".to_owned(), Value::Integers(vec![1, 5])),
            ],
            vec![("duration".to_owned(), Value::Integer(300))],
            Vec::new(),
        ];
        let value = written(&records);
        assert_eq!(value.type_of().to_string(), "aa{sv}");
        assert_eq!(read(&value), records);
    }

    #[test]
    fn a_value_of_another_type_is_named_by_its_type_and_not_written() {
        let value = dbus::Value::Array(Array::of_variant_dictionaries([vec![
            ("hour".to_owned(), dbus::Value::Int32(7)),
            ("active".to_owned(), dbus::Value::Boolean(true)),
            (
                "names".to_owned(),
                dbus::Value::Array(Array::of_strings(vec!["a".to_owned()])),
            ),
        ]]));
        let records = read(&value);
        assert_eq!(
            records,
            [vec![
                ("hour".to_owned(), Value::Other("i".to_owned())),
                ("active".to_owned(), Value::Other("b".to_owned())),
                ("names".to_owned(), Value::Other("as".to_owned())),
            ]]
        );
        let rewritten = written(&records);
        assert_eq!(read(&rewritten), [Vec::new()]);
    }

    #[test]
    fn a_value_that_holds_no_records_reads_as_none() {
        assert_eq!(read(&"alarms".into()), Vec::<Record>::new());
        assert_eq!(
            read(&dbus::Value::Array(Array::of_strings(Vec::new()))),
            Vec::<Record>::new()
        );
        assert_eq!(record_of(&7_i64.into()), None);
        assert_eq!(
            record_of(&dbus::Value::Array(Array::string_dictionary([(
                "name".to_owned(),
                "Tea".to_owned()
            )]))),
            None,
            "an a{{ss}} is no record"
        );
        assert_eq!(record_of(&dbus::Value::Array(Array::of_int64s([]))), None);
    }

    /// Any value of a record, as the model writes it.
    fn value() -> impl proptest::strategy::Strategy<Value = Value> {
        use proptest::prelude::*;
        prop_oneof![
            any::<String>().prop_map(Value::Text),
            any::<i64>().prop_map(Value::Integer),
            proptest::collection::vec(any::<i64>(), 0..9).prop_map(Value::Integers),
        ]
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_record_written_reads_back_the_same(
            records in proptest::collection::vec(
                proptest::collection::vec(("[a-z-]{1,16}", value()), 0..12),
                0..6,
            ),
        ) {
            proptest::prop_assert_eq!(read(&written(&records)), records.clone());
            for record in &records {
                proptest::prop_assert_eq!(record_of(&dictionary(record)), Some(record.clone()));
            }
        }
    }
}
