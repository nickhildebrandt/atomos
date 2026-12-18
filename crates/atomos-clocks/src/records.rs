// SPDX-License-Identifier: GPL-3.0-or-later

//! The settings' records -- the alarms and the timers, each an `a{sv}` --
//! turned into the engine's [`Record`]s and back. The engine reads a
//! record and refuses one that does not read (the porting specification's
//! section 2.4); here a value's GLib type becomes the engine's [`Value`], and a type the
//! records never hold is handed on by its name, for the engine to refuse.

use atomos_clocks_model::record::{Record, Value};
use glib::prelude::*;

/// The records of an `aa{sv}` value, in order; nothing where the value is
/// of another type.
#[must_use]
pub fn read(value: &glib::Variant) -> Vec<Record> {
    if value.type_().as_str() != "aa{sv}" {
        return Vec::new();
    }
    value
        .iter()
        .map(|dictionary| {
            dictionary
                .iter()
                .filter_map(|entry| {
                    let key = entry.try_child_value(0)?.str()?.to_owned();
                    let boxed = entry.try_child_value(1)?.as_variant()?;
                    Some((key, of_variant(&boxed)))
                })
                .collect()
        })
        .collect()
}

/// The engine's value of a variant: text, an integer or a list of
/// integers, or the type's name for any other.
fn of_variant(value: &glib::Variant) -> Value {
    if let Some(text) = value.str() {
        return Value::Text(text.to_owned());
    }
    if let Some(integer) = value.get::<i32>() {
        return Value::Integer(i64::from(integer));
    }
    if let Some(integers) = value.get::<Vec<i32>>() {
        return Value::Integers(integers.into_iter().map(i64::from).collect());
    }
    Value::Other(value.type_().to_string())
}

/// The `aa{sv}` value of `records`, each record's entries in its order. An
/// integer beyond 32 bits, which no record the engine writes holds, is
/// written as the nearest that fits.
#[must_use]
pub fn written(records: &[Record]) -> glib::Variant {
    let dictionaries: Vec<glib::Variant> = records
        .iter()
        .map(|record| {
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
        })
        .collect();
    glib::Variant::array_from_iter_with_type(glib::VariantTy::VARDICT, dictionaries)
}

/// The variant of one of the engine's values; none for a value of another
/// type, which the engine never writes.
fn to_variant(value: &Value) -> Option<glib::Variant> {
    match value {
        Value::Text(text) => Some(text.to_variant()),
        Value::Integer(integer) => Some(narrowed(*integer).to_variant()),
        Value::Integers(integers) => Some(
            integers
                .iter()
                .map(|integer| narrowed(*integer))
                .collect::<Vec<i32>>()
                .to_variant(),
        ),
        Value::Other(_) => None,
    }
}

/// An integer as a 32-bit one, clamped.
fn narrowed(integer: i64) -> i32 {
    i32::try_from(integer).unwrap_or(if integer < 0 { i32::MIN } else { i32::MAX })
}

#[cfg(test)]
mod tests {
    use atomos_clocks_model::record::{Record, Value};
    use glib::prelude::*;

    use super::{narrowed, read, written};

    #[test]
    fn records_are_written_and_read_back() {
        let records = vec![
            vec![
                ("name".to_owned(), Value::Text("Wake".to_owned())),
                ("hour".to_owned(), Value::Integer(7)),
                ("days".to_owned(), Value::Integers(vec![1, 5])),
            ],
            vec![("duration".to_owned(), Value::Integer(300))],
        ];
        assert_eq!(read(&written(&records)), records);
    }

    #[test]
    fn a_value_of_another_type_is_named_by_its_type() {
        let dictionary = glib::VariantDict::new(None);
        dictionary.insert_value("hour", &7.5_f64.to_variant());
        dictionary.insert_value("active", &true.to_variant());
        let value =
            glib::Variant::array_from_iter_with_type(glib::VariantTy::VARDICT, [dictionary.end()]);
        let records = read(&value);
        assert_eq!(records.len(), 1);
        assert!(records[0].contains(&("hour".to_owned(), Value::Other("d".to_owned()))));
        assert!(records[0].contains(&("active".to_owned(), Value::Other("b".to_owned()))));
        // The engine never writes such a value, and none is written.
        let rewritten = written(&records);
        assert_eq!(rewritten.n_children(), 1);
        assert_eq!(rewritten.child_value(0).n_children(), 0);
    }

    #[test]
    fn a_value_not_of_records_reads_as_none() {
        assert_eq!(read(&"alarms".to_variant()), Vec::<Record>::new());
        assert_eq!(
            read(&Vec::<String>::new().to_variant()),
            Vec::<Record>::new()
        );
    }

    #[test]
    fn an_integer_beyond_32_bits_is_clamped() {
        assert_eq!(narrowed(i64::MAX), i32::MAX);
        assert_eq!(narrowed(i64::MIN), i32::MIN);
        assert_eq!(narrowed(-5), -5);
    }
}
