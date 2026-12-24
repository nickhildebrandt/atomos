// SPDX-License-Identifier: GPL-3.0-or-later

//! The dock's ear on the session bus: every
//! `com.canonical.Unity.LauncherEntry.Update` signal, from any sender, its
//! `(s a{sv})` read into the engine's values and merged by the state as
//! that sender's (rules R14.1: GDBus on the main loop); and each sender
//! that holds an entry followed by GDBus's own follower of a name
//! (`g_bus_watch_name_on_connection`, [`Listening::follow`]), by which a
//! unique name that leaves the bus takes its entries off the dock -- GDBus
//! takes that word from the bus alone, and asks for it before it asks
//! whether the name is there still, so that a sender gone before it is
//! followed is gone all the same. What an app sends is untrusted: the
//! engine bounds and checks it, and a refused update is said to the
//! journal and dropped.

use std::collections::{BTreeMap, BTreeSet};

use atomos_desktop_kit::journal;
use atomos_journal::Priority;
use atomos_shell_model::launcher::Value;

use crate::state::State;

/// The interface the signal is of.
pub const INTERFACE: &str = "com.canonical.Unity.LauncherEntry";

/// The signal.
pub const SIGNAL: &str = "Update";

/// The most properties one update's dictionary is read for: the API has
/// five, and a launcher's extension a few more.
pub const PROPERTIES: usize = 32;

/// The dock's listening on one connection: the updates' subscription and a
/// follower of each sender that holds an entry -- at most
/// [`atomos_shell_model::launcher::ENTRIES`], one match rule of the bus's
/// each --; dropped, the listening ends.
#[derive(Debug)]
pub struct Listening {
    /// The connection listened on.
    connection: gio::DBusConnection,
    /// The launcher entries' updates.
    _updates: gio::SignalSubscription,
    /// GDBus's follower of each sender that holds an entry, by its unique
    /// name.
    followed: BTreeMap<String, gio::WatcherId>,
}

impl Listening {
    /// Follows each of `senders` -- those that hold an entry -- not
    /// followed yet, its leaving the bus dropping its entries from `state`,
    /// and no longer follows a sender that holds none.
    pub fn follow(&mut self, senders: &BTreeSet<String>, state: &State) {
        let (kept, done) = std::mem::take(&mut self.followed)
            .into_iter()
            .partition(|(sender, _)| senders.contains(sender));
        self.followed = kept;
        for (_, watch) in done {
            gio::bus_unwatch_name(watch);
        }
        for sender in senders {
            if self.followed.contains_key(sender) {
                continue;
            }
            let watch = gio::bus_watch_name_on_connection(
                &self.connection,
                sender,
                gio::BusNameWatcherFlags::NONE,
                |_, _, _| {},
                glib::clone!(
                    #[weak]
                    state,
                    move |_, sender| state.launcher_vanished(sender)
                ),
            );
            self.followed.insert(sender.clone(), watch);
        }
    }

    /// The unique names followed: the senders that hold an entry.
    #[must_use]
    pub fn followed(&self) -> Vec<&str> {
        self.followed.keys().map(String::as_str).collect()
    }
}

impl Drop for Listening {
    fn drop(&mut self) {
        for (_, watch) in std::mem::take(&mut self.followed) {
            gio::bus_unwatch_name(watch);
        }
    }
}

/// Listens on `connection` for updates, which go to `state` as their
/// sender's; their senders are followed as the state holds their entries
/// ([`Listening::follow`]).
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
            move |signal| heard(&state, signal.sender_name, signal.parameters)
        ),
    );
    Listening {
        connection: connection.clone(),
        _updates: updates,
        followed: BTreeMap::new(),
    }
}

/// One update's parameters, which the bus name `sender` sent, merged into
/// `state`, or said and dropped.
pub fn heard(state: &State, sender: &str, parameters: &glib::Variant) {
    let Some((uri, properties)) = read(parameters) else {
        journal::say(
            Priority::Notice,
            "a launcher entry's update was not (s a{sv}), and was dropped",
        );
        return;
    };
    let named: Vec<(&str, Value)> = properties
        .iter()
        .map(|(key, value)| (key.as_str(), *value))
        .collect();
    if let Err(refused) = state.launcher_update(sender, &uri, &named) {
        journal::failed(
            Priority::Notice,
            "a launcher entry's update was refused",
            &refused,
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

    use super::{PROPERTIES, read, value};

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
}
