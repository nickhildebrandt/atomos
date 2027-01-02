// SPDX-License-Identifier: Apache-2.0

//! A desktop entry as the Desktop Entry Specification 1.5 holds one: a key
//! file ([`crate::keyfile`]) whose first group is `[Desktop Entry]`, read
//! strictly, so that an entry read is one every implementation of the
//! specification reads alike.
//!
//! Beyond the key file's grammar, [`read`] refuses
//!
//! - a first group other than `[Desktop Entry]` ("Basic format of the
//!   file": nothing but comments before it; GIO's `GDesktopAppInfo` loads
//!   none either);
//! - a group named twice, a key given twice in a group with the same
//!   locale ("Multiple groups may not have the same name. Multiple keys in
//!   the same group may not have the same name");
//! - a group's name of other than ASCII ("Group headers"); a key of other
//!   than `A-Za-z0-9-`, or a locale not of the form
//!   `lang_COUNTRY.ENCODING@MODIFIER` ("Entries", "Localized values for
//!   keys");
//! - a value that does not read as its type: a boolean of the
//!   specification ([`Flag`]) other than `true` or `false`, a list of it
//!   ([`List`]) or any other value with an escape the key file does not
//!   take ("Possible value types");
//! - a `Type` other than `Application`, `Link` and `Directory` ([`Kind`]),
//!   and an entry without its `Type` and `Name`, an application without
//!   `Exec` that is not D-Bus activatable, a link without `URL`
//!   ("Recognized desktop entry keys");
//! - an `Exec` the specification does not allow ([`crate::exec`]), and an
//!   action `Actions` names without its group, its `Name`, or, for an
//!   application that is not D-Bus activatable, its `Exec` ("Additional
//!   applications actions").
//!
//! The entry keeps its key file whole ([`Entry::key_file`]): its lines,
//! comments and translations as they were, which a writer copies.

use std::collections::{BTreeMap, BTreeSet};

use crate::exec::{self, Command};
use crate::keyfile::{self, KeyFile, Locale, Malformed, Value};

/// The group every desktop entry begins with.
pub const GROUP: &str = "Desktop Entry";

/// What begins the name of an action's group, before the action's
/// identifier.
pub const ACTION: &str = "Desktop Action ";

/// A desktop entry, read and held to the specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The key file, whole.
    file: KeyFile,
    /// The entry's type.
    kind: Kind,
    /// Its `Exec`, read.
    exec: Option<Command>,
    /// Each action `Actions` names, in its order.
    actions: Vec<Action>,
    /// The message of each key a translation gives a value of.
    messages: Vec<Message>,
}

/// The value of a key a translation gives a value of, without a locale, as
/// the one message a translation translates ([`Localised::message`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// The index of the key's line among the key file's lines
    /// ([`KeyFile::lines`]).
    pub line: usize,
    /// The key.
    pub key: Localised,
    /// The message.
    pub text: String,
}

/// An action of an application ("Additional applications actions").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    /// Its identifier, which names its group.
    id: String,
    /// Its `Exec`, read.
    exec: Option<Command>,
}

/// The type of a desktop entry, its `Type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// An application.
    Application,
    /// A link to a URL.
    Link,
    /// A directory of a menu.
    Directory,
}

/// A boolean key of the specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flag {
    /// `NoDisplay`: the application is shown in no menu.
    NoDisplay,
    /// `Hidden`: the entry is as if deleted.
    Hidden,
    /// `DBusActivatable`: the application is started by D-Bus activation.
    DBusActivatable,
    /// `Terminal`: the program runs in a terminal.
    Terminal,
    /// `StartupNotify`: the application says when it has started.
    StartupNotify,
    /// `PrefersNonDefaultGPU`: the application prefers a discrete GPU.
    PrefersNonDefaultGpu,
    /// `SingleMainWindow`: the application has one main window.
    SingleMainWindow,
}

/// A key of the specification whose value is a list of strings, that a
/// reader of an entry asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum List {
    /// `Actions`: the identifiers of the application's actions.
    Actions,
    /// `MimeType`: the media types the application opens.
    MimeType,
    /// `OnlyShowIn`: the desktops alone the entry is shown in.
    OnlyShowIn,
    /// `NotShowIn`: the desktops the entry is not shown in.
    NotShowIn,
    /// `Implements`: the interfaces the application implements.
    Implements,
}

/// A key a translation gives a value of in each language: the
/// specification's keys of type `localestring` -- `Name`, `GenericName`,
/// `Comment` -- and `Keywords`, of type `localestrings`, a list. GNU
/// gettext's `xgettext` takes each as one message, a list whole, and
/// `msgfmt --desktop` writes each language's beside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Localised {
    /// `Name`.
    Name,
    /// `GenericName`.
    GenericName,
    /// `Comment`.
    Comment,
    /// `Keywords`.
    Keywords,
}

/// Why a text is no desktop entry the specification allows.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It is no key file.
    #[error("it is no key file")]
    KeyFile(#[source] keyfile::Error),
    /// Its first group is not `[Desktop Entry]`.
    #[error("its first group is {0:?}, and a desktop entry's is [Desktop Entry]")]
    FirstGroup(Option<String>),
    /// A group named twice.
    #[error("the group [{0}] is named twice")]
    RepeatedGroup(String),
    /// A key given twice in a group, with the same locale.
    #[error("the key {key} is given twice in [{group}]")]
    RepeatedKey {
        /// The group.
        group: String,
        /// The key, with its locale.
        key: String,
    },
    /// A group's name of other than ASCII.
    #[error("the group [{0}] is named with other than ASCII")]
    GroupName(String),
    /// A key of other than `A-Za-z0-9-`, or a locale of no locale's form.
    #[error("the key {key} in [{group}] is no key of the specification's form")]
    KeyName {
        /// The group.
        group: String,
        /// The key, with its locale.
        key: String,
    },
    /// A value that does not read as its type.
    #[error("the value of {key} in [{group}] does not read")]
    Value {
        /// The group.
        group: String,
        /// The key.
        key: String,
        /// Why.
        #[source]
        source: Malformed,
    },
    /// A boolean that is neither `true` nor `false`.
    #[error("{key} in [{group}] is {value:?}, and a boolean is true or false")]
    Boolean {
        /// The group.
        group: String,
        /// The key.
        key: String,
        /// The value, as written.
        value: String,
    },
    /// A `Type` the specification does not define.
    #[error("the type {0:?} is none of Application, Link and Directory")]
    Kind(String),
    /// A key the entry must have.
    #[error("[{group}] has no {key}")]
    Missing {
        /// The group.
        group: String,
        /// The key.
        key: &'static str,
    },
    /// An action `Actions` names without its group.
    #[error("Actions names {0}, and the entry has no [Desktop Action {0}]")]
    Action(String),
    /// An `Exec` the specification does not allow.
    #[error("the Exec of [{group}] does not read")]
    Exec {
        /// The group.
        group: String,
        /// Why.
        #[source]
        source: exec::Error,
    },
}

/// The desktop entry `text`.
///
/// # Errors
///
/// [`Error`] where it is none the specification allows.
pub fn read(text: &str) -> Result<Entry, Error> {
    let file = keyfile::read(text).map_err(Error::KeyFile)?;
    if file.start_group() != Some(GROUP) {
        return Err(Error::FirstGroup(file.start_group().map(str::to_owned)));
    }
    let Shape {
        messages,
        groups,
        named,
        mut commands,
        actions: listed,
    } = shaped(&file)?;
    let value = |key: &str| file.value(GROUP, key);
    let kind = match value("Type").map(Value::raw) {
        None => return Err(missing(GROUP, "Type")),
        Some("Application") => Kind::Application,
        Some("Link") => Kind::Link,
        Some("Directory") => Kind::Directory,
        Some(other) => return Err(Error::Kind(other.to_owned())),
    };
    if value("Name").is_none() {
        return Err(missing(GROUP, "Name"));
    }
    let activatable = value(Flag::DBusActivatable.word()).map(Value::raw) == Some("true");
    let exec = command(commands.remove(GROUP), GROUP)?;
    if kind == Kind::Application && exec.is_none() && !activatable {
        return Err(missing(GROUP, "Exec"));
    }
    if kind == Kind::Link && value("URL").is_none() {
        return Err(missing(GROUP, "URL"));
    }
    let mut actions = Vec::new();
    for id in listed {
        let group = format!("{ACTION}{id}");
        if !groups.contains(group.as_str()) {
            return Err(Error::Action(id));
        }
        if !named.contains(group.as_str()) {
            return Err(missing(&group, "Name"));
        }
        let exec = command(commands.get(group.as_str()).cloned(), &group)?;
        if exec.is_none() && !activatable {
            return Err(missing(&group, "Exec"));
        }
        actions.push(Action { id, exec });
    }
    Ok(Entry {
        file,
        kind,
        exec,
        actions,
        messages,
    })
}

/// What one pass over a desktop entry's key file finds, each looked up in
/// a time that grows with no more than the logarithm of the file's length.
struct Shape<'a> {
    /// The message of each key a translation gives a value of, without a
    /// locale, in the file's order.
    messages: Vec<Message>,
    /// Every group's name.
    groups: BTreeSet<&'a str>,
    /// Every group with a `Name` without a locale.
    named: BTreeSet<&'a str>,
    /// Each group's `Exec` without a locale, its escapes taken out.
    commands: BTreeMap<&'a str, String>,
    /// The identifiers `Actions` names in `[Desktop Entry]`, in order.
    actions: Vec<String>,
}

/// The groups, keys and values of `file` held to the specification's form,
/// and what they hold that a desktop entry is read by.
fn shaped(file: &KeyFile) -> Result<Shape<'_>, Error> {
    let mut shape = Shape {
        messages: Vec::new(),
        groups: BTreeSet::new(),
        named: BTreeSet::new(),
        commands: BTreeMap::new(),
        actions: Vec::new(),
    };
    let mut keys: BTreeSet<(&str, &str, Option<&str>)> = BTreeSet::new();
    let mut group = "";
    for (line, read) in file.lines().iter().enumerate() {
        let pair = match read {
            keyfile::Line::Group(name) => {
                if !shape.groups.insert(name) {
                    return Err(Error::RepeatedGroup(name.clone()));
                }
                if !name.is_ascii() {
                    return Err(Error::GroupName(name.clone()));
                }
                group = name;
                continue;
            }
            keyfile::Line::Pair(pair) => pair,
            keyfile::Line::Blank | keyfile::Line::Comment(_) => continue,
        };
        let (key, locale) = (pair.key(), pair.locale());
        let named = || match locale {
            Some(locale) => format!("{key}[{locale}]"),
            None => key.to_owned(),
        };
        if !keys.insert((group, key, locale)) {
            return Err(Error::RepeatedKey {
                group: group.to_owned(),
                key: named(),
            });
        }
        let formed = key
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
            && locale.is_none_or(|locale| locale.parse::<Locale>().is_ok());
        if !formed {
            return Err(Error::KeyName {
                group: group.to_owned(),
                key: named(),
            });
        }
        let value = pair.value();
        let refused = |source| malformed(group, key, source);
        if Flag::of(key).is_some() {
            if !matches!(value.raw(), "true" | "false") {
                return Err(Error::Boolean {
                    group: group.to_owned(),
                    key: key.to_owned(),
                    value: value.raw().to_owned(),
                });
            }
        } else if let Some(localised) = Localised::of(key) {
            let text = localised.message(value).map_err(refused)?;
            if locale.is_none() {
                if localised == Localised::Name {
                    shape.named.insert(group);
                }
                shape.messages.push(Message {
                    line,
                    key: localised,
                    text,
                });
            }
        } else if STRINGS.contains(&key) {
            let text = value.string().map_err(refused)?;
            if key == "Exec" && locale.is_none() {
                shape.commands.insert(group, text);
            }
        } else {
            let list = value.list().map_err(refused)?;
            if group == GROUP && key == List::Actions.word() && locale.is_none() {
                shape.actions = list;
            }
        }
    }
    Ok(shape)
}

/// The keys of the specification whose value is one string, which an
/// escaped `;` does not belong in.
const STRINGS: [&str; 11] = [
    "Type",
    "Version",
    "Name",
    "GenericName",
    "Comment",
    "Icon",
    "TryExec",
    "Exec",
    "Path",
    "StartupWMClass",
    "URL",
];

/// The `Exec` of `group`, `line`, read, where it has one.
fn command(line: Option<String>, group: &str) -> Result<Option<Command>, Error> {
    line.map(|line| {
        exec::read(&line).map_err(|source| Error::Exec {
            group: group.to_owned(),
            source,
        })
    })
    .transpose()
}

/// That `group` lacks `key`.
fn missing(group: &str, key: &'static str) -> Error {
    Error::Missing {
        group: group.to_owned(),
        key,
    }
}

/// That `key` of `group` does not read, for `source`.
fn malformed(group: &str, key: &str, source: Malformed) -> Error {
    Error::Value {
        group: group.to_owned(),
        key: key.to_owned(),
        source,
    }
}

impl Entry {
    /// The key file, whole: every line as it was read.
    #[must_use]
    pub const fn key_file(&self) -> &KeyFile {
        &self.file
    }

    /// The entry's type.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        self.kind
    }

    /// Whether the boolean `flag` is `true`; an absent one is `false`.
    #[must_use]
    pub fn is(&self, flag: Flag) -> bool {
        self.file.value(GROUP, flag.word()).map(Value::raw) == Some("true")
    }

    /// The list `list` holds: none where it is not there.
    #[must_use]
    pub fn list(&self, list: List) -> Vec<String> {
        // Every list was read when the entry was.
        self.file.list(GROUP, list.word()).unwrap_or_default()
    }

    /// The string `key` holds in `[Desktop Entry]`, where it is there and
    /// is one of the specification's strings, or for `locale`, where one
    /// is given and a translation of it is there.
    #[must_use]
    pub fn string(&self, key: &str, locale: Option<&Locale>) -> Option<String> {
        if !STRINGS.contains(&key) {
            return None;
        }
        let value = match locale {
            Some(locale) => self.file.localised(GROUP, key, locale),
            None => self.file.value(GROUP, key),
        };
        // Every string was read when the entry was.
        value.and_then(|value| value.string().ok())
    }

    /// Its `Exec`, where it has one.
    #[must_use]
    pub const fn exec(&self) -> Option<&Command> {
        self.exec.as_ref()
    }

    /// Each action `Actions` names, in its order.
    #[must_use]
    pub fn actions(&self) -> &[Action] {
        &self.actions
    }

    /// The message of each key a translation gives a value of, without a
    /// locale, in every group, in the file's order: what `xgettext` takes
    /// of the entry, and what `msgfmt --desktop` writes each language's
    /// translation of before.
    #[must_use]
    pub fn messages(&self) -> &[Message] {
        &self.messages
    }
}

impl Action {
    /// Its identifier: its group is `[Desktop Action <id>]`.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Its `Exec`, where it has one.
    #[must_use]
    pub const fn exec(&self) -> Option<&Command> {
        self.exec.as_ref()
    }
}

impl Flag {
    /// Every boolean key of the specification.
    const ALL: [Self; 7] = [
        Self::NoDisplay,
        Self::Hidden,
        Self::DBusActivatable,
        Self::Terminal,
        Self::StartupNotify,
        Self::PrefersNonDefaultGpu,
        Self::SingleMainWindow,
    ];

    /// The boolean key `key`, where it is one.
    fn of(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|flag| flag.word() == key)
    }

    /// The key as an entry writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::NoDisplay => "NoDisplay",
            Self::Hidden => "Hidden",
            Self::DBusActivatable => "DBusActivatable",
            Self::Terminal => "Terminal",
            Self::StartupNotify => "StartupNotify",
            Self::PrefersNonDefaultGpu => "PrefersNonDefaultGPU",
            Self::SingleMainWindow => "SingleMainWindow",
        }
    }
}

impl List {
    /// The key as an entry writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Actions => "Actions",
            Self::MimeType => "MimeType",
            Self::OnlyShowIn => "OnlyShowIn",
            Self::NotShowIn => "NotShowIn",
            Self::Implements => "Implements",
        }
    }
}

impl Localised {
    /// Every key a translation gives a value of, in the specification's
    /// order.
    pub const ALL: [Self; 4] = [Self::Name, Self::GenericName, Self::Comment, Self::Keywords];

    /// The key `key`, where a translation gives a value of it.
    #[must_use]
    pub fn of(key: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|localised| localised.word() == key)
    }

    /// The key as an entry writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Name => "Name",
            Self::GenericName => "GenericName",
            Self::Comment => "Comment",
            Self::Keywords => "Keywords",
        }
    }

    /// `value` as the one message a translation translates: a string with
    /// its escapes taken out, `Keywords` a list kept whole.
    ///
    /// # Errors
    ///
    /// [`Malformed`] where the value does not read as its type.
    pub fn message(self, value: &Value) -> Result<String, Malformed> {
        match self {
            Self::Keywords => value.whole_list(),
            Self::Name | Self::GenericName | Self::Comment => value.string(),
        }
    }

    /// The value a translation `message` is written as: the inverse of
    /// [`Localised::message`].
    ///
    /// # Errors
    ///
    /// [`keyfile::Unwritable`] where the message holds a control character
    /// no escape writes.
    pub fn value(self, message: &str) -> Result<Value, keyfile::Unwritable> {
        match self {
            Self::Keywords => Value::from_whole_list(message),
            Self::Name | Self::GenericName | Self::Comment => Value::from_string(message),
        }
    }
}
