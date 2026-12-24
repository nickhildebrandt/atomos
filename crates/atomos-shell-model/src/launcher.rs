// SPDX-License-Identifier: GPL-3.0-or-later

//! The Unity launcher API's entries, which the dock shows under an app's
//! icon: a progress bar, a count and an urgent mark.
//!
//! An app sends `com.canonical.Unity.LauncherEntry.Update(s app_uri,
//! a{sv} properties)` on the session bus -- `app_uri` is
//! `application://<desktop id>` -- and every property it names replaces
//! the one held: `progress` (`d`), `progress-visible` (`b`), `count` (`x`),
//! `count-visible` (`b`), `urgent` (`b`). This is the protocol GNOME apps
//! speak (Nautilus's operations, GNOME Software's downloads) and
//! dash-to-dock and Ubuntu's dock read; gnome-shell itself has no reader of
//! it, so nothing upstream is ported here.
//!
//! What another process sends is untrusted (the rulebook, R18.2): an
//! identifier is checked and bounded ([`ID_BYTES`]), the entries held are
//! bounded ([`ENTRIES`]), a property of the wrong type or a progress that is
//! no number refuses the update whole, a progress is clamped to 0..1 and a
//! count to 0..[`COUNT`]; the sender's bus name is bounded as D-Bus bounds
//! every name ([`SENDER_BYTES`]).
//!
//! An entry belongs to the bus name that sent its last update -- the
//! sender's unique name, `:1.42` -- and is dropped with every other entry
//! of that name once the name leaves the bus ([`Launchers::vanished`]),
//! which the bus says by `org.freedesktop.DBus.NameOwnerChanged` with no
//! new owner, and the shell follows for each sender that holds an entry
//! ([`Launchers::senders`]): an app that ends mid-download, by a crash or
//! otherwise, leaves no progress on the dock. dash-to-dock's reader does
//! the same: its `launcherAPI.js` drops a remote's entries when its bus
//! name's owner goes away.

use std::collections::{BTreeMap, BTreeSet};

/// The scheme of an entry's `app_uri`.
pub const SCHEME: &str = "application://";

/// The most bytes of a desktop identifier: the desktop entry
/// specification's 255 characters of a name, and its `.desktop`.
pub const ID_BYTES: usize = 255;

/// The most entries held: a session with more apps that report progress has
/// no use for more.
pub const ENTRIES: usize = 1024;

/// The most bytes of a sender's bus name: the D-Bus specification's bound
/// on every name.
pub const SENDER_BYTES: usize = 255;

/// The largest count held: a badge has room for no more digits.
pub const COUNT: i64 = 9999;

/// Why an update was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// The `app_uri` was not `application://<id>.desktop`.
    #[error("{uri:?} names no application: it is not application://<desktop id>")]
    Uri {
        /// What it was, cut to [`ID_BYTES`].
        uri: String,
    },
    /// The sender was no bus name: empty, or longer than [`SENDER_BYTES`].
    #[error("{sender:?} is no bus name: a name has 1 to {SENDER_BYTES} bytes")]
    Sender {
        /// What it was, cut to [`SENDER_BYTES`].
        sender: String,
    },
    /// A property had another type than the API's.
    #[error("the property {key:?} has the wrong type")]
    Type {
        /// The property's name.
        key: String,
    },
    /// The progress was not a number.
    #[error("the progress is not a number")]
    NotANumber,
    /// The entries held are at their bound, and this one is new.
    #[error("{ENTRIES} entries are held already")]
    Full,
}

/// A property's value, by the D-Bus type it came with.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Value {
    /// `d`.
    Double(f64),
    /// `b`.
    Boolean(bool),
    /// `x`.
    Integer(i64),
    /// Any other type.
    Other,
}

/// What an app shows on its icon.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Entry {
    progress: f64,
    progress_visible: bool,
    count: i64,
    count_visible: bool,
    urgent: bool,
}

impl Entry {
    /// The progress, 0 to 1, where it is shown.
    #[must_use]
    pub fn progress(&self) -> Option<f64> {
        self.progress_visible.then_some(self.progress)
    }

    /// The count, where it is shown.
    #[must_use]
    pub fn count(&self) -> Option<i64> {
        self.count_visible.then_some(self.count)
    }

    /// Whether the app asks for attention.
    #[must_use]
    pub const fn urgent(&self) -> bool {
        self.urgent
    }

    /// The entry with the properties of an update, checked first.
    fn updated(mut self, properties: &[(&str, Value)]) -> Result<Self, Refused> {
        for (key, value) in properties {
            match (*key, *value) {
                ("progress", Value::Double(progress)) if progress.is_nan() => {
                    return Err(Refused::NotANumber);
                }
                ("progress", Value::Double(progress)) => self.progress = progress.clamp(0.0, 1.0),
                ("progress-visible", Value::Boolean(visible)) => self.progress_visible = visible,
                ("count", Value::Integer(count)) => self.count = count.clamp(0, COUNT),
                ("count-visible", Value::Boolean(visible)) => self.count_visible = visible,
                ("urgent", Value::Boolean(urgent)) => self.urgent = urgent,
                ("progress" | "progress-visible" | "count" | "count-visible" | "urgent", _) => {
                    return Err(Refused::Type {
                        key: (*key).to_owned(),
                    });
                }
                // Another launcher's property, such as `quicklist`: not
                // the dock's.
                _ => {}
            }
        }
        Ok(self)
    }
}

/// An entry, and the bus name that sent its last update.
#[derive(Debug, Clone, PartialEq)]
struct Held {
    entry: Entry,
    sender: String,
}

/// The entries of every app that sent one, by desktop identifier.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Launchers {
    entries: BTreeMap<String, Held>,
}

impl Launchers {
    /// No entries.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The entry of the desktop identifier `id` (`org.gnome.Nautilus.desktop`).
    #[must_use]
    pub fn entry(&self, id: &str) -> Entry {
        self.entries.get(id).map_or_default(|held| held.entry)
    }

    /// How many entries are held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether none is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The bus name that sent the last update of the desktop identifier
    /// `id`, where one is held.
    #[must_use]
    pub fn sender(&self, id: &str) -> Option<&str> {
        self.entries.get(id).map(|held| held.sender.as_str())
    }

    /// The bus names that hold an entry, each once: those whose leaving
    /// the bus drops entries.
    #[must_use]
    pub fn senders(&self) -> BTreeSet<&str> {
        self.entries
            .values()
            .map(|held| held.sender.as_str())
            .collect()
    }

    /// Merges one `Update` the bus name `sender` sent, whose entry it is
    /// from now on: the desktop identifier it changed.
    ///
    /// # Errors
    ///
    /// [`Refused`] where the sender is no bus name, the URI names no
    /// application, a property has the wrong type, the progress is no
    /// number, or the entries are at their bound and this one is new;
    /// nothing is changed then.
    pub fn update(
        &mut self,
        sender: &str,
        uri: &str,
        properties: &[(&str, Value)],
    ) -> Result<String, Refused> {
        if sender.is_empty() || sender.len() > SENDER_BYTES {
            return Err(Refused::Sender {
                sender: sender.chars().take(SENDER_BYTES).collect(),
            });
        }
        let id = desktop_id(uri)?;
        let known = self.entries.get(id);
        if known.is_none() && self.entries.len() >= ENTRIES {
            return Err(Refused::Full);
        }
        let entry = known
            .map_or_default(|held| held.entry)
            .updated(properties)?;
        self.entries.insert(
            id.to_owned(),
            Held {
                entry,
                sender: sender.to_owned(),
            },
        );
        Ok(id.to_owned())
    }

    /// Drops every entry whose last update the bus name `sender` sent, once
    /// it has left the bus: the desktop identifiers dropped, in their order.
    pub fn vanished(&mut self, sender: &str) -> Vec<String> {
        let gone: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, held)| held.sender == sender)
            .map(|(id, _)| id.clone())
            .collect();
        for id in &gone {
            self.entries.remove(id);
        }
        gone
    }
}

/// The desktop identifier of an `application://` URI: a name of at most
/// [`ID_BYTES`] bytes ending in `.desktop`, without a slash or a control
/// character.
fn desktop_id(uri: &str) -> Result<&str, Refused> {
    let refused = || Refused::Uri {
        uri: uri.chars().take(ID_BYTES).collect(),
    };
    let id = uri.strip_prefix(SCHEME).ok_or_else(refused)?;
    let stem = id.strip_suffix(".desktop").ok_or_else(refused)?;
    if stem.is_empty()
        || id.len() > ID_BYTES
        || id
            .chars()
            .any(|character| character == '/' || character.is_control())
    {
        return Err(refused());
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::{
        COUNT, ENTRIES, Entry, ID_BYTES, Launchers, Refused, SENDER_BYTES, Value, desktop_id,
    };

    const FILES: &str = "application://org.gnome.Nautilus.desktop";

    /// The unique bus name of the app that sends the updates.
    const SENDER: &str = ":1.42";

    /// A shown progress of `progress`.
    fn progress(progress: f64) -> [(&'static str, Value); 2] {
        [
            ("progress", Value::Double(progress)),
            ("progress-visible", Value::Boolean(true)),
        ]
    }

    #[test]
    fn an_update_replaces_what_it_names_and_keeps_the_rest() {
        let mut launchers = Launchers::new();
        assert!(launchers.is_empty());
        assert_eq!(
            launchers.update(
                SENDER,
                FILES,
                &[
                    ("progress", Value::Double(0.25)),
                    ("progress-visible", Value::Boolean(true)),
                    ("count", Value::Integer(3)),
                ],
            ),
            Ok("org.gnome.Nautilus.desktop".to_owned())
        );
        let entry = launchers.entry("org.gnome.Nautilus.desktop");
        assert_eq!(entry.progress(), Some(0.25));
        // A count not made visible is not shown.
        assert_eq!(entry.count(), None);
        assert!(!entry.urgent());
        launchers
            .update(
                SENDER,
                FILES,
                &[
                    ("count-visible", Value::Boolean(true)),
                    ("urgent", Value::Boolean(true)),
                    ("quicklist", Value::Other),
                ],
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let entry = launchers.entry("org.gnome.Nautilus.desktop");
        assert_eq!((entry.progress(), entry.count()), (Some(0.25), Some(3)));
        assert!(entry.urgent());
        assert_eq!(launchers.len(), 1);
        assert_eq!(launchers.entry("other.desktop"), Entry::default());
    }

    #[test]
    fn values_are_bounded_and_nan_is_refused() {
        let mut launchers = Launchers::new();
        let shown = |launchers: &Launchers| launchers.entry("a.desktop");
        let update = |launchers: &mut Launchers, key: &str, value: Value| {
            launchers.update(
                SENDER,
                "application://a.desktop",
                &[
                    (key, value),
                    ("progress-visible", Value::Boolean(true)),
                    ("count-visible", Value::Boolean(true)),
                ],
            )
        };
        update(&mut launchers, "progress", Value::Double(7.0))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(shown(&launchers).progress(), Some(1.0));
        update(&mut launchers, "progress", Value::Double(f64::NEG_INFINITY))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(shown(&launchers).progress(), Some(0.0));
        update(&mut launchers, "count", Value::Integer(-4))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(shown(&launchers).count(), Some(0));
        update(&mut launchers, "count", Value::Integer(i64::MAX))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(shown(&launchers).count(), Some(COUNT));
        let before = shown(&launchers);
        assert_eq!(
            update(&mut launchers, "progress", Value::Double(f64::NAN)),
            Err(Refused::NotANumber)
        );
        assert_eq!(
            update(&mut launchers, "count", Value::Double(1.0)),
            Err(Refused::Type {
                key: "count".to_owned()
            })
        );
        assert_eq!(shown(&launchers), before);
    }

    #[test]
    fn only_an_application_s_uri_names_an_entry() {
        assert_eq!(desktop_id("application://a.desktop"), Ok("a.desktop"));
        for uri in [
            "file:///a.desktop",
            "application://a",
            "application://.desktop",
            "application://x/a.desktop",
            "application://a\n.desktop",
        ] {
            assert!(
                matches!(desktop_id(uri), Err(Refused::Uri { .. })),
                "{uri:?}"
            );
        }
        let long = format!("application://{}.desktop", "a".repeat(ID_BYTES));
        let Err(Refused::Uri { uri }) = desktop_id(&long) else {
            panic!("a long identifier was taken");
        };
        assert_eq!(uri.len(), ID_BYTES);
    }

    #[test]
    fn the_entries_are_bounded_but_a_known_one_still_changes() {
        let mut launchers = Launchers::new();
        for number in 0..ENTRIES {
            launchers
                .update(SENDER, &format!("application://{number}.desktop"), &[])
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        assert_eq!(
            launchers.update(SENDER, "application://new.desktop", &[]),
            Err(Refused::Full)
        );
        assert_eq!(
            launchers.update(
                SENDER,
                "application://0.desktop",
                &[("urgent", Value::Boolean(true))]
            ),
            Ok("0.desktop".to_owned())
        );
        assert_eq!(
            Refused::Full.to_string(),
            format!("{ENTRIES} entries are held already")
        );
    }

    #[test]
    fn a_sender_that_leaves_the_bus_takes_its_entries_along() {
        let mut launchers = Launchers::new();
        for (sender, uri) in [
            (SENDER, FILES),
            (SENDER, "application://b.desktop"),
            (":1.7", "application://a.desktop"),
        ] {
            launchers
                .update(sender, uri, &progress(0.5))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        assert_eq!(launchers.sender("a.desktop"), Some(":1.7"));
        assert_eq!(launchers.sender("gone.desktop"), None);
        assert_eq!(launchers.senders(), [":1.7", SENDER].into());
        // A name that held nothing drops nothing.
        assert_eq!(launchers.vanished(":1.99"), Vec::<String>::new());
        assert_eq!(launchers.len(), 3);
        assert_eq!(
            launchers.vanished(SENDER),
            ["b.desktop", "org.gnome.Nautilus.desktop"]
        );
        assert_eq!(
            launchers.entry("org.gnome.Nautilus.desktop"),
            Entry::default()
        );
        assert_eq!(launchers.entry("b.desktop").progress(), None);
        // Another sender's entry is kept.
        assert_eq!(launchers.len(), 1);
        assert_eq!(launchers.entry("a.desktop").progress(), Some(0.5));
        assert_eq!(launchers.vanished(SENDER), Vec::<String>::new());
        assert_eq!(launchers.senders(), [":1.7"].into());
    }

    #[test]
    fn an_entry_belongs_to_the_sender_of_its_last_update() {
        let mut launchers = Launchers::new();
        launchers
            .update(SENDER, FILES, &progress(0.25))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // A second process of the app -- or a helper of it -- updates it.
        launchers
            .update(":1.43", FILES, &[("count", Value::Integer(2))])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let id = "org.gnome.Nautilus.desktop";
        assert_eq!(launchers.sender(id), Some(":1.43"));
        // The first one leaving drops nothing: the entry is no longer its,
        // and it is followed no more.
        assert_eq!(launchers.senders(), [":1.43"].into());
        assert_eq!(launchers.vanished(SENDER), Vec::<String>::new());
        assert_eq!(launchers.entry(id).progress(), Some(0.25));
        assert_eq!(launchers.vanished(":1.43"), [id]);
        assert!(launchers.is_empty());
        // A refused update leaves the entry its sender's.
        launchers
            .update(SENDER, FILES, &progress(0.5))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            launchers.update(":1.43", FILES, &[("urgent", Value::Integer(1))]),
            Err(Refused::Type {
                key: "urgent".to_owned()
            })
        );
        assert_eq!(launchers.sender(id), Some(SENDER));
    }

    #[test]
    fn a_sender_is_a_bus_name_by_its_length() {
        let mut launchers = Launchers::new();
        let longest = format!(":{}", "1".repeat(SENDER_BYTES - 1));
        assert_eq!(
            launchers.update(&longest, FILES, &[]),
            Ok("org.gnome.Nautilus.desktop".to_owned())
        );
        let before = launchers.clone();
        let long = format!("{longest}1");
        assert_eq!(
            launchers.update(&long, FILES, &progress(1.0)),
            Err(Refused::Sender { sender: longest })
        );
        assert_eq!(
            launchers.update("", FILES, &progress(1.0)),
            Err(Refused::Sender {
                sender: String::new()
            })
        );
        assert_eq!(launchers, before);
        assert_eq!(
            Refused::Sender {
                sender: String::new()
            }
            .to_string(),
            format!("\"\" is no bus name: a name has 1 to {SENDER_BYTES} bytes")
        );
    }
}
