// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! A provider's items as `GVariant`s and back: an `a{sv}` an item, an
//! `aa{sv}` a list -- the form they take on the bus -- and the
//! descriptions `org.gnome.Shell.SearchProvider2`'s `GetResultMetas`
//! answers, read. Each value is handed to the engine by the type it came
//! with ([`Value`]), which bounds and checks it
//! ([`atomos_shell_model::provided`]).

use atomos_shell_model::provided::{self, Item, Malformed, Meta, Time, Value};
use glib::prelude::*;

/// The items of a list, read whole.
///
/// # Errors
///
/// [`Malformed::Shape`] where `list` is no `aa{sv}`, and the engine's
/// refusal of the list ([`provided::read`]).
pub fn read(list: &glib::Variant) -> Result<Vec<Item>, Malformed> {
    provided::read(&dictionaries(list)?)
}

/// The descriptions of a `GetResultMetas` answer's `aa{sv}`.
///
/// # Errors
///
/// [`Malformed::Shape`] where `metas` is no `aa{sv}`, and the engine's
/// refusal of a description ([`Meta::read`]).
pub fn metas(metas: &glib::Variant) -> Result<Vec<Meta>, Malformed> {
    dictionaries(metas)?
        .iter()
        .map(|entries| Meta::read(entries))
        .collect()
}

/// The entries of each dictionary of an `aa{sv}`.
fn dictionaries(list: &glib::Variant) -> Result<Vec<Vec<(String, Value)>>, Malformed> {
    if list.type_().as_str() != LIST {
        return Err(Malformed::Shape);
    }
    Ok(list
        .iter()
        .map(|dictionary| {
            dictionary
                .iter()
                .filter_map(|entry| {
                    let key = entry.child_value(0).str()?.to_owned();
                    let value = entry.child_value(1).as_variant()?;
                    Some((key, value_of(&value)))
                })
                .collect()
        })
        .collect())
}

/// The type of a list.
const LIST: &str = "aa{sv}";

/// The type of a list of buttons.
const PAIRS: &str = "a(ss)";

/// A value, by the type it came with.
fn value_of(value: &glib::Variant) -> Value {
    if let Some(text) = value.str() {
        return Value::Text(text.to_owned());
    }
    if let Some(integer) = value.get::<i64>() {
        return Value::Integer(integer);
    }
    if let Some(boolean) = value.get::<bool>() {
        return Value::Boolean(boolean);
    }
    if value.type_().as_str() == PAIRS {
        return Value::Pairs(value.get::<Vec<(String, String)>>().unwrap_or_default());
    }
    Value::Other
}

/// The `aa{sv}` of `items`, every key an item has.
#[must_use]
pub fn written(items: &[Item]) -> glib::Variant {
    glib::Variant::array_from_iter_with_type(glib::VariantTy::VARDICT, items.iter().map(dictionary))
}

/// The `a{sv}` of one item.
#[must_use]
pub fn dictionary(item: &Item) -> glib::Variant {
    let dictionary = glib::VariantDict::new(None);
    dictionary.insert("id", item.id.as_str());
    dictionary.insert("title", item.title.as_str());
    if let Some(subtitle) = &item.subtitle {
        dictionary.insert("subtitle", subtitle.as_str());
    }
    if let Some(icon) = &item.icon {
        dictionary.insert("icon", icon.as_str());
    }
    match &item.time {
        Some(Time::CountsDownTo(at)) => dictionary.insert("counts-down-to", *at),
        Some(Time::CountsUpFrom(at)) => dictionary.insert("counts-up-from", *at),
        Some(Time::StandsAt(at)) => dictionary.insert("stands-at", *at),
        Some(Time::Zone(zone)) => dictionary.insert("zone", zone.as_str()),
        Some(Time::At(at)) => dictionary.insert("at", *at),
        None => {}
    }
    if let Some(colour) = item.colour {
        dictionary.insert("colour", colour.word());
    }
    if item.urgent {
        dictionary.insert("urgent", true);
    }
    if let Some(action) = &item.action {
        dictionary.insert("action", action.detailed());
    }
    if !item.buttons.is_empty() {
        let buttons: Vec<(String, String)> = item
            .buttons
            .iter()
            .map(|button| (button.label.clone(), button.action.detailed()))
            .collect();
        dictionary.insert_value("buttons", &buttons.to_variant());
    }
    dictionary.end()
}
