// SPDX-License-Identifier: GPL-3.0-or-later

//! A provider's items as D-Bus values and back: an `a{sv}` an item, an
//! `aa{sv}` a list -- the form they take on the bus, written and read by
//! `atomos-dbus`'s one marshalling -- and the descriptions
//! `org.gnome.Shell.SearchProvider2`'s `GetResultMetas` answers, read.
//! Each value is handed to the engine by the type it came with
//! ([`Value`]), which bounds and checks it
//! ([`atomos_shell_model::provided`]).

use atomos_dbus::signature::Type;
use atomos_dbus::value::{self as dbus, Array};
use atomos_shell_model::provided::{self, Item, Malformed, Meta, Time, Value};

/// The items of a list, read to the engine's bound as they are read: one
/// item past [`provided::ITEMS`] at most, which refuses the list, none
/// past it read.
///
/// # Errors
///
/// [`Malformed::Shape`] where `list` is no `aa{sv}`, and the engine's
/// refusal of the list ([`provided::read`]).
pub fn read(list: &dbus::Value) -> Result<Vec<Item>, Malformed> {
    provided::read(&dictionaries(list, provided::ITEMS + 1)?)
}

/// The descriptions of a `GetResultMetas` answer's `aa{sv}`: the first
/// [`provided::RESULTS`] -- as many as the shell asks at most --, none
/// past them read.
///
/// # Errors
///
/// [`Malformed::Shape`] where `metas` is no `aa{sv}`, and the engine's
/// refusal of a description ([`Meta::read`]).
pub fn metas(metas: &dbus::Value) -> Result<Vec<Meta>, Malformed> {
    dictionaries(metas, provided::RESULTS)?
        .iter()
        .map(|entries| Meta::read(entries))
        .collect()
}

/// The type of a list: `aa{sv}`.
#[must_use]
pub fn list_type() -> Type {
    Type::Array(Box::new(Type::Array(Box::new(Type::DictEntry(
        Box::new(Type::String),
        Box::new(Type::Variant),
    )))))
}

/// The entries of each of the first `most` dictionaries of an `aa{sv}`.
fn dictionaries(list: &dbus::Value, most: usize) -> Result<Vec<Vec<(String, Value)>>, Malformed> {
    match list {
        dbus::Value::Array(dictionaries) if list.type_of() == list_type() => Ok(dictionaries
            .items()
            .iter()
            .take(most)
            .filter_map(dbus::Value::array)
            .map(|dictionary| {
                dictionary
                    .entries()
                    .filter_map(|(key, boxed)| {
                        Some((key.string()?.to_owned(), value_of(boxed.variant()?)))
                    })
                    .collect()
            })
            .collect()),
        _ => Err(Malformed::Shape),
    }
}

/// The type of a list of buttons: `a(ss)`.
fn pairs_type() -> Type {
    Type::Array(Box::new(Type::Struct(vec![Type::String, Type::String])))
}

/// A value, by the type it came with: of a list of buttons one past
/// [`provided::BUTTONS`] at most, which refuses the item, none past it
/// read.
fn value_of(value: &dbus::Value) -> Value {
    match value {
        dbus::Value::String(text) => Value::Text(text.clone()),
        dbus::Value::Int64(integer) => Value::Integer(*integer),
        dbus::Value::Boolean(truth) => Value::Boolean(*truth),
        dbus::Value::Array(pairs) if value.type_of() == pairs_type() => Value::Pairs(
            pairs
                .items()
                .iter()
                .take(provided::BUTTONS + 1)
                .filter_map(dbus::Value::fields)
                .filter_map(|fields| {
                    Some((
                        fields.first()?.string()?.to_owned(),
                        fields.get(1)?.string()?.to_owned(),
                    ))
                })
                .collect(),
        ),
        _ => Value::Other,
    }
}

/// The `aa{sv}` of `items`, every key an item has.
#[must_use]
pub fn written(items: &[Item]) -> dbus::Value {
    dbus::Value::Array(Array::of_variant_dictionaries(items.iter().map(entries)))
}

/// The `a{sv}` of one item.
#[must_use]
pub fn dictionary(item: &Item) -> dbus::Value {
    dbus::Value::Array(Array::variant_dictionary(entries(item)))
}

/// The entries of an item's `a{sv}`: every key it has.
fn entries(item: &Item) -> Vec<(String, dbus::Value)> {
    let mut entries: Vec<(String, dbus::Value)> = vec![
        ("id".to_owned(), item.id.as_str().into()),
        ("title".to_owned(), item.title.as_str().into()),
    ];
    let mut text = |key: &str, value: Option<&str>| {
        entries.extend(value.map(|value| (key.to_owned(), value.into())));
    };
    text("subtitle", item.subtitle.as_deref());
    text("icon", item.icon.as_deref());
    entries.extend(item.time.as_ref().map(|time| match time {
        Time::CountsDownTo(at) => ("counts-down-to".to_owned(), (*at).into()),
        Time::CountsUpFrom(at) => ("counts-up-from".to_owned(), (*at).into()),
        Time::StandsAt(at) => ("stands-at".to_owned(), (*at).into()),
        Time::Zone(zone) => ("zone".to_owned(), zone.as_str().into()),
        Time::At(at) => ("at".to_owned(), (*at).into()),
    }));
    entries.extend(
        item.colour
            .map(|colour| ("colour".to_owned(), colour.word().into())),
    );
    if item.urgent {
        entries.push(("urgent".to_owned(), true.into()));
    }
    entries.extend(
        item.action
            .as_ref()
            .map(|action| ("action".to_owned(), action.detailed().into())),
    );
    if !item.buttons.is_empty() {
        entries.push((
            "buttons".to_owned(),
            dbus::Value::Array(Array::of_string_pairs(
                item.buttons
                    .iter()
                    .map(|button| (button.label.clone(), button.action.detailed())),
            )),
        ));
    }
    entries
}
