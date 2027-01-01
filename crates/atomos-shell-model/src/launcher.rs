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
//! **An app sets its own entry alone** (the owner, Q-629 b: the dock
//! accepts an update only for the app whose identity is verified, the
//! sender's unit from the kernel). The sender is told once, at its first
//! update ([`Launchers::heard`] answers [`Heard::Ask`]): the shell asks the
//! bus who it is and reads the unit its process runs in, and says what it
//! found ([`Launchers::told`]). Until then its updates wait, in order and
//! bounded ([`PENDING`]); then each is merged where its entry is the
//! sender's app's ([`Identity::App`], `application://<app id>.desktop`) and
//! refused otherwise -- another app's entry, or a sender that is no app's
//! own unit ([`Identity::NoApp`]). A unique name is never another
//! connection's, so what it was told is kept until it leaves the bus; one
//! that could not be told ([`Identity::Untold`]) is asked again at its next
//! update.
//!
//! An entry belongs to the bus name that sent its last update -- the
//! sender's unique name, `:1.42` -- and is dropped with every other entry
//! of that name once the name leaves the bus ([`Launchers::vanished`]),
//! which the bus says by `org.freedesktop.DBus.NameOwnerChanged` with no
//! new owner, and the shell follows for each sender that holds an entry,
//! is being told or was told ([`Launchers::senders`]): an app that ends
//! mid-download, by a crash or otherwise, leaves no progress on the dock.
//! dash-to-dock's reader does the same: its `launcherAPI.js` drops a
//! remote's entries when its bus name's owner goes away. An update that
//! waits for its sender to be told goes with it: what the bus says of the
//! sender after is no longer heard.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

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

/// The most senders being told at once: the bus answers who a sender is
/// within a round trip, so these are only the senders whose first updates
/// arrived in the same moment -- a session's apps that report progress at
/// once, and room to spare. A sender told no longer counts.
pub const ASKING: usize = 256;

/// The most senders being told at once whose first update names one app's
/// entry: an app's processes and the helpers that report for it. What is
/// known of a sender before it is told is the entry it names, so this
/// keeps one app -- under its own name or another's -- from taking every
/// place of [`ASKING`] from the others.
pub const ASKING_PER_APP: usize = 8;

/// The most senders told that hold no entry: kept so that a sender of no
/// app, or one whose entry another sender took, is not asked again at each
/// update. Beyond it the one told longest ago is forgotten, and asked
/// again at its next update. A sender that holds an entry is kept while it
/// does; there are at most [`ENTRIES`] of them.
pub const TOLD: usize = ENTRIES;

/// The most updates of one sender that wait for it to be told: an app
/// sends one as its progress moves by a percent, and the bus answers who
/// it is long before a hundred more.
pub const PENDING: usize = 64;

atomos_error::error! {
    /// Why an update was refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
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
        /// The sender's updates that wait for it to be told are at their bound.
        #[error("{sender} waits to be told with {PENDING} updates")]
        Waiting {
            /// The sender's bus name.
            sender: String,
        },
        /// The senders being told are at their bound.
        #[error("{sender} is not asked about: {ASKING} senders are being told")]
        Crowded {
            /// The sender's bus name.
            sender: String,
        },
        /// The senders being told whose first update names the same entry are
        /// at their bound.
        #[error("{sender} is not asked about: {ASKING_PER_APP} senders that name {id} are being told")]
        CrowdedApp {
            /// The sender's bus name.
            sender: String,
            /// The desktop identifier their first updates name.
            id: String,
        },
        /// The entry is another app's than the one the sender runs as.
        #[error("{sender} runs as {app}, and {uri:?} is another app's entry")]
        AnotherApp {
            /// The sender's bus name.
            sender: String,
            /// The app it runs as.
            app: String,
            /// The entry's URI.
            uri: String,
        },
        /// The sender runs as no app: only an app's own unit sets its entry.
        #[error("{sender} runs as no app, and only an app sets its entry")]
        NoApp {
            /// The sender's bus name.
            sender: String,
        },
        /// Who the sender is could not be told.
        #[error("who {sender} is could not be told")]
        Untold {
            /// The sender's bus name.
            sender: String,
        },
    }
}

/// Who a sender is, as the bus and the kernel tell it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identity {
    /// A process of the app's own unit, by the app's id
    /// (`org.gnome.Nautilus`).
    App(String),
    /// A process of no app's own unit: of the person's outside every
    /// app's, or one where apps run that is no app's.
    NoApp,
    /// Not told: the bus did not answer, or the process could not be read.
    Untold,
}

/// What became of an update heard.
#[derive(Debug, Clone, PartialEq)]
pub enum Heard {
    /// The sender is not told yet, and this is its first: the update waits,
    /// and the shell asks who the sender is.
    Ask,
    /// The sender is being told: the update waits with its others.
    Waiting,
    /// Merged as the sender's app's, or refused.
    Merged(Result<String, Refused>),
}

/// An update that waits for its sender to be told.
#[derive(Debug, Clone, PartialEq)]
struct Pending {
    uri: String,
    properties: Vec<(String, Value)>,
}

/// What is known of a sender.
#[derive(Debug, Clone, PartialEq)]
enum Sender {
    /// Being told: the desktop identifier its first update named, and its
    /// updates since, in order.
    Asking {
        /// The desktop identifier.
        id: String,
        /// The updates.
        waiting: VecDeque<Pending>,
    },
    /// Told, as the `since`th sender told.
    Told {
        /// Who it is.
        identity: Identity,
        /// When it was told, by the count of senders told before it.
        since: u64,
    },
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

/// The entries of every app that sent one, by desktop identifier, and
/// who each sender is.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Launchers {
    entries: BTreeMap<String, Held>,
    senders: BTreeMap<String, Sender>,
    /// How many senders were told so far: the next one's `since`.
    told: u64,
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

    /// One `Update` the bus name `sender` sent: merged where the sender is
    /// told, waiting where it is being told, and the first of a sender not
    /// told yet, which the shell then asks about ([`Heard::Ask`]).
    pub fn heard(&mut self, sender: &str, uri: &str, properties: &[(&str, Value)]) -> Heard {
        if sender.is_empty() || sender.len() > SENDER_BYTES {
            return Heard::Merged(Err(Refused::Sender {
                sender: sender.chars().take(SENDER_BYTES).collect(),
            }));
        }
        // What names no application, or no entry could take, is refused
        // before anything waits: what waits is merged as it is.
        if let Err(refused) = desktop_id(uri).and(Entry::default().updated(properties)) {
            return Heard::Merged(Err(refused));
        }
        let named = || sender.to_owned();
        // The desktop identifier the URI names, checked above.
        let id = uri.strip_prefix(SCHEME).unwrap_or(uri);
        let (asking, asking_for) = self.asking(id);
        match self.senders.get_mut(sender) {
            Some(Sender::Told { identity, .. }) => {
                let identity = identity.clone();
                Heard::Merged(self.merged(sender, &identity, uri, properties))
            }
            Some(Sender::Asking { waiting, .. }) if waiting.len() < PENDING => {
                waiting.push_back(Pending::of(uri, properties));
                Heard::Waiting
            }
            Some(Sender::Asking { .. }) => Heard::Merged(Err(Refused::Waiting { sender: named() })),
            None if asking >= ASKING => Heard::Merged(Err(Refused::Crowded { sender: named() })),
            None if asking_for >= ASKING_PER_APP => Heard::Merged(Err(Refused::CrowdedApp {
                sender: named(),
                id: id.to_owned(),
            })),
            None => {
                self.senders.insert(
                    sender.to_owned(),
                    Sender::Asking {
                        id: id.to_owned(),
                        waiting: VecDeque::from([Pending::of(uri, properties)]),
                    },
                );
                Heard::Ask
            }
        }
    }

    /// How many senders are being told, and how many of them whose first
    /// update named the entry `id`.
    fn asking(&self, id: &str) -> (usize, usize) {
        self.senders
            .values()
            .fold((0, 0), |(asking, asking_for), sender| match sender {
                Sender::Asking { id: named, .. } => {
                    (asking + 1, asking_for + usize::from(named.as_str() == id))
                }
                Sender::Told { .. } => (asking, asking_for),
            })
    }

    /// What the bus and the kernel told of `sender`, asked at its first
    /// update: its updates that waited, each merged or refused in their
    /// order. Kept for its later updates where it is told; forgotten where
    /// it is [`Identity::Untold`], and asked again at its next. Nothing
    /// where the sender left the bus while it was told.
    pub fn told(&mut self, sender: &str, identity: Identity) -> Vec<Result<String, Refused>> {
        let Some(Sender::Asking { waiting, .. }) = self.senders.get_mut(sender) else {
            return Vec::new();
        };
        let pending = std::mem::take(waiting);
        let merged = pending
            .into_iter()
            .map(|update| {
                let properties: Vec<(&str, Value)> = update
                    .properties
                    .iter()
                    .map(|(key, value)| (key.as_str(), *value))
                    .collect();
                self.merged(sender, &identity, &update.uri, &properties)
            })
            .collect();
        if identity == Identity::Untold {
            self.senders.remove(sender);
        } else {
            self.senders.insert(
                sender.to_owned(),
                Sender::Told {
                    identity,
                    since: self.told,
                },
            );
            self.told += 1;
            self.forget_idle();
        }
        merged
    }

    /// Forgets the told senders that hold no entry beyond [`TOLD`] of them,
    /// the one told longest ago first: each is asked again at its next
    /// update.
    fn forget_idle(&mut self) {
        let holders: BTreeSet<&str> = self
            .entries
            .values()
            .map(|held| held.sender.as_str())
            .collect();
        let mut idle: Vec<(u64, String)> = self
            .senders
            .iter()
            .filter_map(|(name, sender)| match sender {
                Sender::Told { since, .. } if !holders.contains(name.as_str()) => {
                    Some((*since, name.clone()))
                }
                Sender::Told { .. } | Sender::Asking { .. } => None,
            })
            .collect();
        let beyond = idle.len().saturating_sub(TOLD);
        idle.sort_unstable();
        for (_, name) in idle.into_iter().take(beyond) {
            self.senders.remove(&name);
        }
    }

    /// One update of `sender`, who is `identity`, merged where its entry
    /// is the sender's app's.
    fn merged(
        &mut self,
        sender: &str,
        identity: &Identity,
        uri: &str,
        properties: &[(&str, Value)],
    ) -> Result<String, Refused> {
        let named = || sender.to_owned();
        match identity {
            Identity::App(app) => {
                let id = desktop_id(uri)?;
                if id.strip_suffix(".desktop") == Some(app.as_str()) {
                    self.update(sender, uri, properties)
                } else {
                    Err(Refused::AnotherApp {
                        sender: named(),
                        app: app.clone(),
                        uri: uri.chars().take(ID_BYTES).collect(),
                    })
                }
            }
            Identity::NoApp => Err(Refused::NoApp { sender: named() }),
            Identity::Untold => Err(Refused::Untold { sender: named() }),
        }
    }

    /// The bus names whose leaving the bus drops something, each once:
    /// those that hold an entry, and those being told -- with the updates
    /// that wait -- or told that hold none, what was told of them: at most
    /// [`ENTRIES`] + [`TOLD`] + [`ASKING`].
    #[must_use]
    pub fn senders(&self) -> BTreeSet<&str> {
        self.entries
            .values()
            .map(|held| held.sender.as_str())
            .chain(self.senders.keys().map(String::as_str))
            .collect()
    }

    /// Merges one `Update` the bus name `sender` sent, whose entry it is
    /// from now on: the desktop identifier it changed.
    ///
    /// # Errors
    ///
    /// [`Refused`] where the URI names no application, a property has the
    /// wrong type, the progress is no number, or the entries are at their
    /// bound and this one is new; nothing is changed then.
    fn update(
        &mut self,
        sender: &str,
        uri: &str,
        properties: &[(&str, Value)],
    ) -> Result<String, Refused> {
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
    /// it has left the bus, and what was told of it or waits for it: the
    /// desktop identifiers dropped, in their order.
    pub fn vanished(&mut self, sender: &str) -> Vec<String> {
        self.senders.remove(sender);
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

/// The properties an entry holds: what an update is kept for.
const KEYS: [&str; 5] = [
    "progress",
    "progress-visible",
    "count",
    "count-visible",
    "urgent",
];

impl Pending {
    /// An update of `uri` with `properties`, kept with the properties an
    /// entry holds alone: another launcher's change nothing.
    fn of(uri: &str, properties: &[(&str, Value)]) -> Self {
        Self {
            uri: uri.to_owned(),
            properties: properties
                .iter()
                .filter(|(key, _)| KEYS.contains(key))
                .map(|(key, value)| ((*key).to_owned(), *value))
                .collect(),
        }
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
        ASKING, ASKING_PER_APP, COUNT, ENTRIES, Entry, Heard, ID_BYTES, Identity, Launchers,
        PENDING, Refused, SENDER_BYTES, TOLD, Value, desktop_id,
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

    /// Verifies: R22.35. Technique: boundary value. Oracle: specification
    /// -- the D-Bus Specification: a bus name has 1 to 255 bytes.
    #[test]
    fn a_sender_is_a_bus_name_by_its_length() {
        let mut launchers = Launchers::new();
        let longest = format!(":{}", "1".repeat(SENDER_BYTES - 1));
        assert_eq!(launchers.heard(&longest, FILES, &[]), Heard::Ask);
        let before = launchers.clone();
        let long = format!("{longest}1");
        assert_eq!(
            launchers.heard(&long, FILES, &progress(1.0)),
            Heard::Merged(Err(Refused::Sender { sender: longest }))
        );
        assert_eq!(
            launchers.heard("", FILES, &progress(1.0)),
            Heard::Merged(Err(Refused::Sender {
                sender: String::new()
            }))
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

    /// The app Files, by its id.
    fn files() -> Identity {
        Identity::App("org.gnome.Nautilus".to_owned())
    }

    /// Verifies: REQ-PERM-97, R22.35. Technique: state transition -- a sender
    /// not told, being told, told. Oracle: specification -- the owner's
    /// Q-629 b: the dock accepts an update only for the app whose identity
    /// is verified; an update for another app is ignored.
    #[test]
    fn a_launcher_entry_update_for_another_app_is_ignored() {
        let mut launchers = Launchers::new();
        // What names no application is refused before the sender is asked.
        assert_eq!(
            launchers.heard(SENDER, "file:///x", &progress(0.5)),
            Heard::Merged(Err(Refused::Uri {
                uri: "file:///x".to_owned()
            }))
        );
        assert_eq!(launchers, Launchers::new());
        let maps = "application://org.gnome.Maps.desktop";
        assert_eq!(launchers.heard(SENDER, maps, &progress(0.5)), Heard::Ask);
        assert_eq!(
            launchers.heard(SENDER, FILES, &progress(0.25)),
            Heard::Waiting
        );
        // Nothing is shown before the sender is told.
        assert!(launchers.is_empty());
        let refused = Refused::AnotherApp {
            sender: SENDER.to_owned(),
            app: "org.gnome.Nautilus".to_owned(),
            uri: maps.to_owned(),
        };
        assert_eq!(
            launchers.told(SENDER, files()),
            [
                Err(refused.clone()),
                Ok("org.gnome.Nautilus.desktop".to_owned())
            ]
        );
        assert_eq!(
            refused.to_string(),
            format!("{SENDER} runs as org.gnome.Nautilus, and \"{maps}\" is another app's entry")
        );
        // Told, the sender's later updates are merged or refused at once.
        assert_eq!(
            launchers.heard(SENDER, maps, &progress(0.9)),
            Heard::Merged(Err(refused))
        );
        assert_eq!(
            launchers.heard(SENDER, FILES, &progress(0.75)),
            Heard::Merged(Ok("org.gnome.Nautilus.desktop".to_owned()))
        );
        assert_eq!(launchers.entry("org.gnome.Maps.desktop"), Entry::default());
        assert_eq!(
            launchers.entry("org.gnome.Nautilus.desktop").progress(),
            Some(0.75)
        );
        // A refusal of the entry's own still says why.
        assert_eq!(
            launchers.heard(SENDER, "file:///x", &progress(0.5)),
            Heard::Merged(Err(Refused::Uri {
                uri: "file:///x".to_owned()
            }))
        );
        // Told twice, the second word changes nothing.
        assert_eq!(launchers.told(SENDER, Identity::NoApp), []);
        assert_eq!(
            launchers.heard(SENDER, FILES, &progress(1.0)),
            Heard::Merged(Ok("org.gnome.Nautilus.desktop".to_owned()))
        );
    }

    /// Verifies: REQ-PERM-97, R22.35. Technique: partition -- no app, untold.
    /// Oracle: specification -- the owner's Q-629 b: only an app whose
    /// identity is verified sets its entry; what was not told is asked
    /// again.
    #[test]
    fn a_sender_of_no_app_sets_nothing_and_one_untold_is_asked_again() {
        let mut launchers = Launchers::new();
        assert_eq!(launchers.heard(":1.7", FILES, &progress(0.5)), Heard::Ask);
        let no_app = Refused::NoApp {
            sender: ":1.7".to_owned(),
        };
        assert_eq!(
            launchers.told(":1.7", Identity::NoApp),
            [Err(no_app.clone())]
        );
        assert_eq!(
            launchers.heard(":1.7", FILES, &progress(0.5)),
            Heard::Merged(Err(no_app.clone()))
        );
        assert_eq!(
            no_app.to_string(),
            ":1.7 runs as no app, and only an app sets its entry"
        );
        assert_eq!(launchers.heard(SENDER, FILES, &progress(0.5)), Heard::Ask);
        // Both followed: the one told of no app, the other being told.
        assert_eq!(launchers.senders(), [":1.7", SENDER].into());
        let untold = Refused::Untold {
            sender: SENDER.to_owned(),
        };
        assert_eq!(
            launchers.told(SENDER, Identity::Untold),
            [Err(untold.clone())]
        );
        // What was not told is kept no more, nor followed.
        assert_eq!(launchers.senders(), [":1.7"].into());
        assert_eq!(
            untold.to_string(),
            format!("who {SENDER} is could not be told")
        );
        assert!(launchers.is_empty());
        // Not kept: its next update asks again. Another launcher's
        // property waits with it and changes nothing.
        assert_eq!(
            launchers.heard(
                SENDER,
                FILES,
                &[
                    ("progress", Value::Double(0.5)),
                    ("progress-visible", Value::Boolean(true)),
                    ("quicklist", Value::Other),
                ],
            ),
            Heard::Ask
        );
        assert_eq!(
            launchers.told(SENDER, files()),
            [Ok("org.gnome.Nautilus.desktop".to_owned())]
        );
    }

    /// Verifies: REQ-PERM-97, R22.35. Technique: state transition -- the sender
    /// leaves while it is being told. Oracle: invariant -- an app that ended
    /// leaves no progress on the dock, whenever the bus's answer comes.
    #[test]
    fn a_sender_that_leaves_while_it_is_told_leaves_nothing() {
        let mut launchers = Launchers::new();
        assert_eq!(launchers.heard(SENDER, FILES, &progress(0.5)), Heard::Ask);
        // Followed while it is told, though it holds no entry yet.
        assert_eq!(launchers.senders(), [SENDER].into());
        assert_eq!(launchers.vanished(SENDER), Vec::<String>::new());
        assert!(launchers.senders().is_empty());
        assert_eq!(launchers.told(SENDER, files()), []);
        assert!(launchers.is_empty());
        // Its name is never another's: it is not asked again, nor told.
        assert_eq!(launchers, Launchers::new());
    }

    /// Verifies: R18.2. Technique: boundary value. Oracle: specification --
    /// R18.2: what another process sends is bounded: the updates that wait
    /// for one sender, and the senders held.
    #[test]
    fn what_waits_and_who_is_held_are_bounded() {
        let mut launchers = Launchers::new();
        assert_eq!(launchers.heard(SENDER, FILES, &progress(0.0)), Heard::Ask);
        for _ in 1..PENDING {
            assert_eq!(
                launchers.heard(SENDER, FILES, &progress(0.5)),
                Heard::Waiting
            );
        }
        let waiting = Refused::Waiting {
            sender: SENDER.to_owned(),
        };
        assert_eq!(
            launchers.heard(SENDER, FILES, &progress(1.0)),
            Heard::Merged(Err(waiting.clone()))
        );
        assert_eq!(
            waiting.to_string(),
            format!("{SENDER} waits to be told with {PENDING} updates")
        );
        let merged = launchers.told(SENDER, files());
        assert_eq!(merged.len(), PENDING);
        assert!(merged.iter().all(Result::is_ok));
        assert_eq!(
            launchers.entry("org.gnome.Nautilus.desktop").progress(),
            Some(0.5)
        );
        // The senders being told that name one app's entry.
        for number in 0..ASKING_PER_APP {
            assert_eq!(
                launchers.heard(&format!(":2.{number}"), FILES, &[]),
                Heard::Ask
            );
        }
        let crowded = Refused::CrowdedApp {
            sender: format!(":2.{ASKING_PER_APP}"),
            id: "org.gnome.Nautilus.desktop".to_owned(),
        };
        assert_eq!(
            launchers.heard(&format!(":2.{ASKING_PER_APP}"), FILES, &[]),
            Heard::Merged(Err(crowded.clone()))
        );
        assert_eq!(
            crowded.to_string(),
            format!(
                ":2.{ASKING_PER_APP} is not asked about: {ASKING_PER_APP} senders that name \
                 org.gnome.Nautilus.desktop are being told"
            )
        );
        // Every sender being told, whichever entries they name.
        for number in ASKING_PER_APP..ASKING {
            assert_eq!(
                launchers.heard(
                    &format!(":3.{number}"),
                    &format!("application://a{number}.desktop"),
                    &[]
                ),
                Heard::Ask
            );
        }
        let beyond = Refused::Crowded {
            sender: ":3.0".to_owned(),
        };
        assert_eq!(
            launchers.heard(":3.0", "application://b.desktop", &[]),
            Heard::Merged(Err(beyond.clone()))
        );
        assert_eq!(
            beyond.to_string(),
            format!(":3.0 is not asked about: {ASKING} senders are being told")
        );
        // A sender told no longer counts.
        assert_eq!(
            launchers.told(":2.0", Identity::NoApp),
            [Err(Refused::NoApp {
                sender: ":2.0".to_owned()
            })]
        );
        assert_eq!(
            launchers.heard(":3.0", "application://b.desktop", &[]),
            Heard::Ask
        );
    }

    /// Verifies: R18.2, REQ-PERM-97. Technique: boundary value -- [`TOLD`]
    /// senders told that hold no entry, and more. Oracle: specification --
    /// R18.2: one app that opens a connection after another, each sending
    /// one update and staying, keeps no other app's progress off the dock;
    /// the sender told longest ago is asked again, never refused.
    #[test]
    fn one_app_s_many_connections_keep_no_other_app_off_the_dock() {
        let mut launchers = Launchers::new();
        let maps = "application://org.gnome.Maps.desktop";
        let last = TOLD + 4;
        for number in 0..=last {
            let sender = format!(":4.{number}");
            assert_eq!(launchers.heard(&sender, maps, &progress(0.5)), Heard::Ask);
            assert_eq!(
                launchers.told(&sender, Identity::App("org.gnome.Maps".to_owned())),
                [Ok("org.gnome.Maps.desktop".to_owned())]
            );
        }
        let newest = format!(":4.{last}");
        assert_eq!(
            launchers.sender("org.gnome.Maps.desktop"),
            Some(newest.as_str())
        );
        assert_eq!(launchers.heard(SENDER, FILES, &progress(0.25)), Heard::Ask);
        assert_eq!(
            launchers.told(SENDER, files()),
            [Ok("org.gnome.Nautilus.desktop".to_owned())]
        );
        assert_eq!(
            launchers.entry("org.gnome.Nautilus.desktop").progress(),
            Some(0.25)
        );
        // Told longest ago and holding no entry: forgotten, asked again.
        assert_eq!(launchers.heard(":4.0", maps, &progress(0.75)), Heard::Ask);
        // Told lately: still told, its update merged at once.
        assert_eq!(
            launchers.heard(&format!(":4.{}", last - 1), maps, &progress(0.75)),
            Heard::Merged(Ok("org.gnome.Maps.desktop".to_owned()))
        );
    }

    /// Verifies: R18.2. Technique: equivalence partitioning. Oracle:
    /// specification -- R18.2: what no entry could take is refused where
    /// it arrives, and nothing of it waits for its sender to be told.
    #[test]
    fn an_update_no_entry_could_take_waits_for_nobody() {
        let mut launchers = Launchers::new();
        assert_eq!(
            launchers.heard(SENDER, FILES, &progress(f64::NAN)),
            Heard::Merged(Err(Refused::NotANumber))
        );
        assert_eq!(
            launchers.heard(SENDER, FILES, &[("count", Value::Boolean(true))]),
            Heard::Merged(Err(Refused::Type {
                key: "count".to_owned()
            }))
        );
        assert_eq!(launchers, Launchers::new());
        assert_eq!(launchers.heard(SENDER, FILES, &progress(0.5)), Heard::Ask);
        assert_eq!(
            launchers.told(SENDER, files()),
            [Ok("org.gnome.Nautilus.desktop".to_owned())]
        );
    }
}
