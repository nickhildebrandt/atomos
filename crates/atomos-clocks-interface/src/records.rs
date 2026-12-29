// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/alarm-face.vala`, `src/timer-face.vala`; ported to Rust, the
//! records' form now that of the alarm service's interface and file.
//!
//! The model's records as `GVariant`s and back: an `a{sv}` a record, an
//! `aa{sv}` a list of them -- on the bus and in the files the Clocks keep
//! (decision 0138). A value's GLib type becomes the model's [`Value`]: a
//! string, a 64-bit integer (`x`), an array of them (`ax`); a type the
//! records never hold is handed on by its name, for the model's reader to
//! refuse. What the records mean is the model's ([`atomos_clocks_model::record`]).

use atomos_clocks_model::record::{Record, Value};
use glib::prelude::*;

/// The records of an `aa{sv}`, in order; none where the value is of
/// another type.
#[must_use]
pub fn read(value: &glib::Variant) -> Vec<Record> {
    if value.type_().as_str() != "aa{sv}" {
        return Vec::new();
    }
    value
        .iter()
        .filter_map(|record| record_of(&record))
        .collect()
}

/// The record of an `a{sv}`, its entries in order; none where the value is
/// of another type.
#[must_use]
pub fn record_of(value: &glib::Variant) -> Option<Record> {
    if value.type_() != glib::VariantTy::VARDICT {
        return None;
    }
    Some(
        value
            .iter()
            .filter_map(|entry| {
                let key = entry.try_child_value(0)?.str()?.to_owned();
                let boxed = entry.try_child_value(1)?.as_variant()?;
                Some((key, of_variant(&boxed)))
            })
            .collect(),
    )
}

/// The model's value of a variant: text, an integer or a list of them, or
/// the type's name for any other.
fn of_variant(value: &glib::Variant) -> Value {
    if let Some(text) = value.str() {
        return Value::Text(text.to_owned());
    }
    if let Some(integer) = value.get::<i64>() {
        return Value::Integer(integer);
    }
    if let Some(integers) = value.get::<Vec<i64>>() {
        return Value::Integers(integers);
    }
    Value::Other(value.type_().to_string())
}

/// The `aa{sv}` of `records`, each record's entries in its order.
#[must_use]
pub fn written(records: &[Record]) -> glib::Variant {
    glib::Variant::array_from_iter_with_type(
        glib::VariantTy::VARDICT,
        records.iter().map(dictionary),
    )
}

/// The `a{sv}` of a record, its entries in order; a value of a type the
/// model never writes is left out.
#[must_use]
pub fn dictionary(record: &Record) -> glib::Variant {
    let entries = record.iter().filter_map(|(key, value)| {
        to_variant(value).map(|variant| {
            glib::Variant::from_dict_entry(
                &key.to_variant(),
                &glib::Variant::from_variant(&variant),
            )
        })
    });
    // `{sv}`, the entry of an `a{sv}`.
    glib::Variant::array_from_iter_with_type(glib::VariantTy::VARDICT.element(), entries)
}

/// The variant of one of the model's values; none for a value of another
/// type, which the model never writes.
fn to_variant(value: &Value) -> Option<glib::Variant> {
    match value {
        Value::Text(text) => Some(text.to_variant()),
        Value::Integer(integer) => Some(integer.to_variant()),
        Value::Integers(integers) => Some(integers.to_variant()),
        Value::Other(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use atomos_clocks_model::record::{Record, Value};
    use glib::prelude::*;

    use super::{read, record_of, written};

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
        assert_eq!(value.type_().as_str(), "aa{sv}");
        assert_eq!(read(&value), records);
    }

    #[test]
    fn a_value_of_another_type_is_named_by_its_type_and_not_written() {
        let dictionary = glib::VariantDict::new(None);
        dictionary.insert_value("hour", &7_i32.to_variant());
        dictionary.insert_value("active", &true.to_variant());
        let value =
            glib::Variant::array_from_iter_with_type(glib::VariantTy::VARDICT, [dictionary.end()]);
        let records = read(&value);
        assert_eq!(records.len(), 1);
        assert!(records[0].contains(&("hour".to_owned(), Value::Other("i".to_owned()))));
        assert!(records[0].contains(&("active".to_owned(), Value::Other("b".to_owned()))));
        let rewritten = written(&records);
        assert_eq!(rewritten.n_children(), 1);
        assert_eq!(rewritten.child_value(0).n_children(), 0);
    }

    #[test]
    fn a_value_that_holds_no_records_reads_as_none() {
        assert_eq!(read(&"alarms".to_variant()), Vec::<Record>::new());
        assert_eq!(
            read(&Vec::<String>::new().to_variant()),
            Vec::<Record>::new()
        );
        assert_eq!(record_of(&7_i64.to_variant()), None);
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
                proptest::prop_assert_eq!(record_of(&super::dictionary(record)), Some(record.clone()));
            }
        }
    }
}
