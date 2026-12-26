// SPDX-License-Identifier: GPL-3.0-or-later

//! The dock's ear on the session bus: every
//! `com.canonical.Unity.LauncherEntry.Update` signal, from any sender, its
//! `(s a{sv})` read into the engine's values and merged by the state as
//! that sender's (rules R14.1: GDBus on the main loop); and the bus's
//! `org.freedesktop.DBus.NameOwnerChanged`, by which a unique name that
//! leaves the bus takes its entries off the dock. What an app sends is
//! untrusted: the engine bounds and checks it, and a refused update is
//! said to the journal and dropped.

use atomos_journal::message::shell::SHELL_LAUNCHER_UPDATE_REFUSED;
use atomos_journal::{Journal, Priority};
use atomos_shell_model::launcher::Value;

use crate::state::State;

/// The interface the signal is of.
pub const INTERFACE: &str = "com.canonical.Unity.LauncherEntry";

/// The signal.
pub const SIGNAL: &str = "Update";

/// The message bus's own name, and its interface's, which says who leaves
/// it.
pub const BUS: &str = "org.freedesktop.DBus";

/// The bus's object.
pub const BUS_PATH: &str = "/org/freedesktop/DBus";

/// The bus's signal that a name's owner changed: `(s name, s old_owner,
/// s new_owner)`.
pub const OWNER_CHANGED: &str = "NameOwnerChanged";

/// The most properties one update's dictionary is read for: the API has
/// five, and a launcher's extension a few more.
pub const PROPERTIES: usize = 32;

/// The two subscriptions the dock listens by; dropped, the listening ends.
#[derive(Debug)]
pub struct Listening {
    /// The launcher entries' updates.
    _updates: gio::SignalSubscription,
    /// The bus's names whose owner changed.
    _owners: gio::SignalSubscription,
}

/// Listens on `connection` for updates, which go to `state` as their
/// sender's, and for the senders that leave the bus, whose entries `state`
/// drops; both on the one connection, which hands its messages on in the
/// order the bus sent them, so that a name's leaving is not heard before
/// an update it sent.
#[must_use]
pub fn listen(connection: &gio::DBusConnection, state: &State) -> Listening {
    let updates = connection.subscribe_to_signal(
        None,
        Some(INTERFACE),
        Some(SIGNAL),
        None,
        None,
        gio::DBusSignalFlags::NONE,
        glib::clone!(
            #[weak]
            state,
            move |signal| {
                heard(
                    &state,
                    signal.sender_name,
                    signal.parameters,
                    &mut atomos_journal::Process,
                );
            }
        ),
    );
    let owners = connection.subscribe_to_signal(
        Some(BUS),
        Some(BUS),
        Some(OWNER_CHANGED),
        Some(BUS_PATH),
        None,
        gio::DBusSignalFlags::NONE,
        glib::clone!(
            #[weak]
            state,
            move |signal| owner_changed(&state, signal.parameters)
        ),
    );
    Listening {
        _updates: updates,
        _owners: owners,
    }
}

/// The bus's `NameOwnerChanged` `parameters`: where a unique name left the
/// bus, `state` drops the entries it last updated.
pub fn owner_changed(state: &State, parameters: &glib::Variant) {
    if let Some(name) = left(parameters) {
        state.launcher_vanished(&name);
    }
}

/// The unique name (`:1.42`) that left the bus by `NameOwnerChanged`'s
/// `(sss)`: a name that begins with `:` and has no new owner. None for a
/// well-known name -- which only changes hands, its owner's unique name
/// leaving on its own --, a name that gained an owner, or another type.
#[must_use]
pub fn left(parameters: &glib::Variant) -> Option<String> {
    let (name, _, new_owner): (String, String, String) = parameters.get()?;
    (name.starts_with(':') && new_owner.is_empty()).then_some(name)
}

/// One update's parameters, which the bus name `sender` sent, merged into
/// `state`, or said to `journal` and dropped.
pub fn heard(state: &State, sender: &str, parameters: &glib::Variant, journal: &mut dyn Journal) {
    let Some((uri, properties)) = read(parameters) else {
        journal.say(
            Priority::Notice,
            &SHELL_LAUNCHER_UPDATE_REFUSED,
            format_args!(
                "a launcher entry's update from {sender} was not (s a{{sv}}), and was dropped"
            ),
        );
        return;
    };
    let named: Vec<(&str, Value)> = properties
        .iter()
        .map(|(key, value)| (key.as_str(), *value))
        .collect();
    if let Err(refused) = state.launcher_update(sender, &uri, &named) {
        journal.say(
            Priority::Notice,
            &SHELL_LAUNCHER_UPDATE_REFUSED,
            format_args!(
                "a launcher entry's update from {sender} was refused: {}",
                atomos_error::said(&refused)
            ),
        );
    }
}

/// The URI and the properties of `(s a{sv})`, the first [`PROPERTIES`] of
/// them; none for another type.
#[must_use]
pub fn read(parameters: &glib::Variant) -> Option<(String, Vec<(String, Value)>)> {
    if parameters.type_() != glib::VariantTy::new("(sa{sv})").ok()? {
        return None;
    }
    let uri: String = parameters.child_value(0).get()?;
    let dictionary = parameters.child_value(1);
    let properties = dictionary
        .iter()
        .take(PROPERTIES)
        .filter_map(|entry| {
            let key: String = entry.child_value(0).get()?;
            let boxed = entry.child_value(1);
            let inner = boxed.as_variant()?;
            Some((key, value(&inner)))
        })
        .collect();
    Some((uri, properties))
}

/// A property's value by its type.
fn value(variant: &glib::Variant) -> Value {
    if let Some(double) = variant.get::<f64>() {
        Value::Double(double)
    } else if let Some(boolean) = variant.get::<bool>() {
        Value::Boolean(boolean)
    } else if let Some(integer) = variant.get::<i64>() {
        Value::Integer(integer)
    } else {
        Value::Other
    }
}

#[cfg(test)]
mod tests {
    use atomos_shell_model::launcher::Value;
    use glib::prelude::*;

    use super::{PROPERTIES, left, read, value};

    fn update(properties: &[(&str, glib::Variant)]) -> glib::Variant {
        let dictionary = glib::VariantDict::new(None);
        for (key, value) in properties {
            dictionary.insert_value(key, value);
        }
        glib::Variant::tuple_from_iter(["application://a.desktop".to_variant(), dictionary.end()])
    }

    #[test]
    fn an_update_is_read_by_its_types() {
        let read = read(&update(&[
            ("progress", 0.5_f64.to_variant()),
            ("count", 3_i64.to_variant()),
            ("urgent", true.to_variant()),
            ("quicklist", "/menu".to_variant()),
        ]));
        let Some((uri, mut properties)) = read else {
            panic!("an update was not read");
        };
        properties.sort_by(|one, other| one.0.cmp(&other.0));
        assert_eq!(uri, "application://a.desktop");
        assert_eq!(
            properties,
            vec![
                ("count".to_owned(), Value::Integer(3)),
                ("progress".to_owned(), Value::Double(0.5)),
                ("quicklist".to_owned(), Value::Other),
                ("urgent".to_owned(), Value::Boolean(true)),
            ]
        );
        assert_eq!(value(&1_u8.to_variant()), Value::Other);
    }

    #[test]
    fn another_type_is_not_read_and_the_properties_are_bounded() {
        assert_eq!(read(&"a".to_variant()), None);
        let many: Vec<(String, glib::Variant)> = (0..PROPERTIES + 5)
            .map(|index| (format!("key{index}"), true.to_variant()))
            .collect();
        let named: Vec<(&str, glib::Variant)> = many
            .iter()
            .map(|(key, value)| (key.as_str(), value.clone()))
            .collect();
        let Some((_, properties)) = read(&update(&named)) else {
            panic!("an update was not read");
        };
        assert_eq!(properties.len(), PROPERTIES);
    }

    #[test]
    fn only_a_unique_name_without_a_new_owner_has_left() {
        let changed = |name: &str, old: &str, new: &str| (name, old, new).to_variant();
        assert_eq!(
            left(&changed(":1.42", ":1.42", "")),
            Some(":1.42".to_owned())
        );
        // A unique name that arrived, a well-known name released, another type.
        assert_eq!(left(&changed(":1.42", "", ":1.42")), None);
        assert_eq!(left(&changed("org.gnome.Nautilus", ":1.42", "")), None);
        assert_eq!(left(&(":1.42", "").to_variant()), None);
    }
}
