// SPDX-License-Identifier: GPL-3.0-or-later

//! The actions apps offer on files (decision 0329): a kind of decision
//! 0262's providers, declared by the desktop entry's `Implements=` with
//! [`FILE_ACTION`], its keys in the entry's group of that name -- the
//! Desktop Entry Specification's place for an interface's keys -- and run
//! as the app's own action, `ActivateAction`, with the files chosen:
//!
//! ```text
//! [Desktop Entry]
//! Implements=de.ts13.atomos.FileAction1;
//!
//! [de.ts13.atomos.FileAction1]
//! Name=Open in Console
//! Action=open-folders
//! MimeType=inode/directory;
//! Count=1
//! ```
//!
//! - `Name` (required, translated as every `Name` of an entry is): what the
//!   menu says, at most [`NAME_CHARACTERS`] characters, no control or
//!   format character;
//! - `Icon`: a themed icon's name;
//! - `Action` (required): the name of the app's action that takes the
//!   files, a list of their URIs (`as`);
//! - `MimeType` (required): the types it takes, as the entry's own
//!   `MimeType` names them -- a type, a media type's every type (`image/*`),
//!   every file ([`ANY_FILE`]), a folder ([`FOLDER`]); at most [`TYPES`];
//! - `Count` (required): how many it takes at once -- `1`, `2-5`, `1-` --
//!   never more than [`MOST_FILES`];
//! - `Changes`: `true` where it writes the files it is handed, which the
//!   hand-over then grants; `false`, its default, reads them alone.
//!
//! Whether a type is another's is GIO's to say (`g_content_type_is_a`,
//! the shared MIME-info database's subclasses and its media-type and
//! catch-all rules): the caller hands it in, and nothing here reads the
//! database. A file is always local here: Files shows no file without a
//! path (no gvfs, M22.23), so no key says local or remote.
//!
//! What a menu shows of the actions ([`offer`]) is decided once, by a
//! fixed rule, from the selection alone: the actions that take every file
//! chosen and their number, the one made for the files' own type before
//! the one for a type above it, before the one for a whole media type,
//! before the one for any file -- then by name, in the desktop's one
//! order of names, then by app -- the first [`SHOWN`] shown and the rest
//! under "More Actions". An action named as
//! one of the menu's own items is withheld, and so is every action of a
//! name two take: no app takes another's name, nor the one of whichever
//! came first.
//! Nothing reads what a person used: a menu that moved its items by use
//! would move them under the person's hand (GNOME's HIG keeps a menu's
//! order fixed).

use std::collections::BTreeSet;
use std::str::FromStr;

use crate::provided::{FILE_ACTION, NAME_BYTES, cut, is_action_name};

/// The most characters of an action's name: a menu's line.
pub const NAME_CHARACTERS: usize = 64;

/// The most types an action names.
pub const TYPES: usize = 32;

/// The most bytes of each half of a type, RFC 6838's bound (section 4.2).
pub(crate) const PART_BYTES: usize = 127;

/// The most files an action is handed at once: more than a person chooses
/// one by one, few enough for one call on the bus.
pub const MOST_FILES: usize = 1024;

/// The most actions a menu shows before "More Actions".
pub const SHOWN: usize = 3;

/// The type of a folder, as the shared MIME-info database names it.
pub const FOLDER: &str = "inode/directory";

/// The type every file is of, and no folder: the shared MIME-info
/// database's catch-all.
pub const ANY_FILE: &str = "application/octet-stream";

/// The group's keys.
pub(crate) mod keys {
    /// What the menu says.
    pub(crate) const NAME: &str = "Name";
    /// A themed icon's name.
    pub(crate) const ICON: &str = "Icon";
    /// The app's action.
    pub(crate) const ACTION: &str = "Action";
    /// The types it takes.
    pub(crate) const MIME_TYPE: &str = "MimeType";
    /// How many files it takes at once.
    pub(crate) const COUNT: &str = "Count";
    /// Whether it writes the files.
    pub(crate) const CHANGES: &str = "Changes";
    /// Every key, in the order a group is read.
    pub(crate) const ALL: [&str; 6] = [NAME, ICON, ACTION, MIME_TYPE, COUNT, CHANGES];
}

atomos_error::error! {
    /// Why an action's declaration was refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// A required key is not there.
        #[error("the {FILE_ACTION} group has no key {key}")]
        Missing {
            /// The key.
            key: &'static str,
        },
        /// A key no file action has.
        #[error("the {FILE_ACTION} group has a key {key:?}, which no file action has")]
        Unknown {
            /// The key, cut to [`NAME_BYTES`].
            key: String,
        },
        /// A key twice.
        #[error("the {FILE_ACTION} group has the key {key} twice")]
        Repeated {
            /// The key.
            key: &'static str,
        },
        /// A key's value is empty.
        #[error("the key {key} is empty")]
        Empty {
            /// The key.
            key: &'static str,
        },
        /// The name is longer than [`NAME_CHARACTERS`].
        #[error("the name is longer than {NAME_CHARACTERS} characters")]
        Long,
        /// The name holds a control or format character, which would change
        /// how it reads -- a line's end, a direction's override, an invisible
        /// joiner.
        #[error("the name holds the character U+{character:04X}, which no menu shows")]
        Character {
            /// The character's code point.
            character: u32,
        },
        /// The action is no action's name.
        #[error("{name:?} is no name of an action of the app's")]
        Action {
            /// The name, cut to [`NAME_BYTES`].
            name: String,
        },
        /// The icon is no themed icon's name.
        #[error("{name:?} is no name of a themed icon")]
        Icon {
            /// The name, cut to [`NAME_BYTES`].
            name: String,
        },
        /// A type is no type.
        #[error("{value:?} is no type of file")]
        Type {
            /// The value, cut to [`NAME_BYTES`].
            value: String,
        },
        /// More than [`TYPES`] types.
        #[error("the action names more than {TYPES} types")]
        Types,
        /// The count is no count.
        #[error("{value:?} is no count of files: 1, 2-5 or 1- are")]
        Count {
            /// The value, cut to [`NAME_BYTES`].
            value: String,
        },
        /// `Changes` is no boolean.
        #[error("{value:?} is no boolean: true or false")]
        Changes {
            /// The value, cut to [`NAME_BYTES`].
            value: String,
        },
    }
}

/// What an action does to the files it is handed, and so what the
/// hand-over grants it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Access {
    /// It reads them.
    #[default]
    Read,
    /// It reads and writes them.
    Write,
}

/// How many files an action takes at once: from `least` to `most`, both
/// counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Count {
    least: usize,
    most: usize,
}

impl Count {
    /// The fewest.
    #[must_use]
    pub const fn least(self) -> usize {
        self.least
    }

    /// The most.
    #[must_use]
    pub const fn most(self) -> usize {
        self.most
    }

    /// Whether `files` files are a number it takes.
    #[must_use]
    pub(crate) const fn holds(self, files: usize) -> bool {
        self.least <= files && files <= self.most
    }
}

impl FromStr for Count {
    type Err = Malformed;

    /// `n`, `n-` or `n-m`: a number from 1 to [`MOST_FILES`] written
    /// without a sign or a leading nought, `m` no smaller than `n`.
    fn from_str(value: &str) -> Result<Self, Malformed> {
        let refused = || Malformed::Count {
            value: cut(value, NAME_BYTES),
        };
        let number = |digits: &str| {
            let plain = !digits.is_empty()
                && !digits.starts_with('0')
                && digits.bytes().all(|byte| byte.is_ascii_digit());
            plain
                .then(|| digits.parse::<usize>().ok())
                .flatten()
                .filter(|number| *number <= MOST_FILES)
        };
        let (least, most) = match value.split_once('-') {
            None => {
                let only = number(value).ok_or_else(refused)?;
                (only, only)
            }
            Some((least, "")) => (number(least).ok_or_else(refused)?, MOST_FILES),
            Some((least, most)) => (
                number(least).ok_or_else(refused)?,
                number(most).ok_or_else(refused)?,
            ),
        };
        if least > most {
            return Err(refused());
        }
        Ok(Self { least, most })
    }
}

/// How closely an action's types fit a file's: the closer, the earlier
/// the action stands in a menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Fit {
    /// The file's own type.
    Exact,
    /// A type the file's is one of (`text/plain` for a program's source).
    Supertype,
    /// Every type of a media type (`image/*`).
    Media,
    /// Every file ([`ANY_FILE`]).
    Any,
}

/// An action an app offers on files, read from its declaration.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileAction {
    name: String,
    icon: Option<String>,
    action: String,
    types: Vec<String>,
    count: Count,
    access: Access,
}

impl FileAction {
    /// The action the keys of its group declare: each key with its value as
    /// a desktop entry's reader hands it, unescaped, the name in the
    /// person's language already chosen.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for a key missing, unknown or twice, and for a value
    /// that is not what its key holds: the action is refused whole.
    pub fn read(group: &[(String, String)]) -> Result<Self, Malformed> {
        let mut values: [Option<&str>; keys::ALL.len()] = [None; keys::ALL.len()];
        for (key, value) in group {
            let index = keys::ALL
                .iter()
                .position(|known| known == key)
                .ok_or_else(|| Malformed::Unknown {
                    key: cut(key, NAME_BYTES),
                })?;
            if values[index].replace(value).is_some() {
                return Err(Malformed::Repeated {
                    key: keys::ALL[index],
                });
            }
        }
        let [name, icon, action, types, count, changes] = values;
        Ok(Self {
            name: shown(required(keys::NAME, name)?)?,
            icon: icon.map(themed).transpose()?,
            action: action_named(required(keys::ACTION, action)?)?,
            types: types_listed(required(keys::MIME_TYPE, types)?)?,
            count: required(keys::COUNT, count)?.parse()?,
            access: changes.map_or(Ok(Access::Read), access)?,
        })
    }

    /// What the menu says.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Its themed icon's name, where it names one.
    #[must_use]
    pub fn icon(&self) -> Option<&str> {
        self.icon.as_deref()
    }

    /// The app's action that takes the files.
    #[must_use]
    pub fn action(&self) -> &str {
        &self.action
    }

    /// The types it takes, as declared.
    #[must_use]
    pub fn types(&self) -> &[String] {
        &self.types
    }

    /// How many files it takes at once.
    #[must_use]
    pub const fn count(&self) -> Count {
        self.count
    }

    /// What it does to the files.
    #[must_use]
    pub const fn access(&self) -> Access {
        self.access
    }

    /// How closely it fits a file of `content_type`, where it takes one:
    /// its closest type's fit. `is_a` says whether a type is of another
    /// (GIO's `g_content_type_is_a`).
    #[must_use]
    pub(crate) fn fit(
        &self,
        content_type: &str,
        is_a: &impl Fn(&str, &str) -> bool,
    ) -> Option<Fit> {
        self.types
            .iter()
            .filter_map(|declared| {
                if declared == content_type {
                    Some(Fit::Exact)
                } else if !is_a(content_type, declared) {
                    None
                } else if declared == ANY_FILE {
                    Some(Fit::Any)
                } else if declared.ends_with("/*") {
                    Some(Fit::Media)
                } else {
                    Some(Fit::Supertype)
                }
            })
            .min()
    }

    /// Whether it takes the files `chosen`, by their types, and how
    /// closely: the loosest of their fits. `None` for a number of files it
    /// does not take, or a file of a type it does not.
    #[must_use]
    pub fn takes(&self, chosen: &[&str], is_a: &impl Fn(&str, &str) -> bool) -> Option<Fit> {
        if !self.count.holds(chosen.len()) {
            return None;
        }
        chosen
            .iter()
            .map(|content_type| self.fit(content_type, is_a))
            .try_fold(Fit::Exact, |loosest, fit| fit.map(|fit| loosest.max(fit)))
    }
}

/// An action, and the app that declares it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Declared {
    /// The app's desktop file ID.
    pub app: String,
    /// The action.
    pub action: FileAction,
}

/// What a menu shows of the actions for a selection.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Offer<'a> {
    /// The actions in the menu itself, at most [`SHOWN`].
    pub shown: Vec<&'a Declared>,
    /// The actions under "More Actions".
    pub more: Vec<&'a Declared>,
    /// The actions that take the selection and are not shown: each named
    /// as one of the menu's own items, or as another action that takes it.
    pub withheld: Vec<&'a Declared>,
}

/// What a menu shows of `declared` for the files `chosen`, by their types,
/// beside the menu's own items `own`: see the module's rule. `is_a` says
/// whether a type is of another.
#[must_use]
pub fn offer<'a>(
    declared: &'a [Declared],
    chosen: &[&str],
    own: &[&str],
    is_a: impl Fn(&str, &str) -> bool,
) -> Offer<'a> {
    let mut fitting: Vec<(Fit, String, &Declared)> = declared
        .iter()
        .filter_map(|declared| {
            let fit = declared.action.takes(chosen, &is_a)?;
            Some((fit, folded(declared.action.name()), declared))
        })
        .collect();
    fitting.sort_by(|(one_fit, _, one), (other_fit, _, other)| {
        one_fit
            .cmp(other_fit)
            .then_with(|| atomos_matching::compare_names(one.action.name(), other.action.name()))
            .then_with(|| one.app.cmp(&other.app))
    });
    let own: BTreeSet<String> = own.iter().map(|label| folded(label)).collect();
    let mut seen = BTreeSet::new();
    let shared: BTreeSet<&str> = fitting
        .iter()
        .filter(|(_, name, _)| !seen.insert(name.as_str()))
        .map(|(_, name, _)| name.as_str())
        .collect();
    let withheld: Vec<bool> = fitting
        .iter()
        .map(|(_, name, _)| own.contains(name) || shared.contains(name.as_str()))
        .collect();
    let mut offer = Offer::default();
    for ((_, _, declared), withheld) in fitting.into_iter().zip(withheld) {
        if withheld {
            offer.withheld.push(declared);
        } else if offer.shown.len() < SHOWN {
            offer.shown.push(declared);
        } else {
            offer.more.push(declared);
        }
    }
    offer
}

/// A menu item's label as it is compared with another's: without its
/// access keys' marks and a closing ellipsis, its runs of white space one
/// space, in lower case -- so that `Mo_ve to Trash` and `move to  trash...`
/// are one name.
#[must_use]
pub fn folded(label: &str) -> String {
    let marked: String = label
        .chars()
        .filter(|character| *character != '_')
        .collect();
    let trimmed = marked.trim();
    let open = trimmed
        .strip_suffix('\u{2026}')
        .or_else(|| trimmed.strip_suffix("..."))
        .unwrap_or(trimmed);
    open.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// The value of the required `key`, trimmed: missing or empty, refused.
fn required<'v>(key: &'static str, value: Option<&'v str>) -> Result<&'v str, Malformed> {
    let value = value.ok_or(Malformed::Missing { key })?.trim();
    if value.is_empty() {
        return Err(Malformed::Empty { key });
    }
    Ok(value)
}

/// The name a menu shows: bounded, with no control or format character.
fn shown(name: &str) -> Result<String, Malformed> {
    if let Some(character) = name.chars().find(|character| !shows(*character)) {
        return Err(Malformed::Character {
            character: u32::from(character),
        });
    }
    if name.chars().count() > NAME_CHARACTERS {
        return Err(Malformed::Long);
    }
    Ok(name.to_owned())
}

/// Whether a menu shows `character` as it is: no control character, and
/// none that moves, hides or joins what is around it or shows as nothing
/// -- Unicode 18.0's format characters (`Cf`), its line and paragraph
/// separators (`Zl`, `Zp`) and its default-ignorable code points
/// (`DerivedCoreProperties.txt`), the variation selectors and the Hangul
/// fillers among them. Letters that look like others stay: a name is a
/// translated text in any script.
fn shows(character: char) -> bool {
    !(character.is_control()
        || matches!(
            character,
            '\u{ad}'
                | '\u{34f}'
                | '\u{600}'..='\u{605}'
                | '\u{61c}'
                | '\u{6dd}'
                | '\u{70f}'
                | '\u{890}'..='\u{891}'
                | '\u{8e2}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff0}'..='\u{fffb}'
                | '\u{110bd}'
                | '\u{110cd}'
                | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
        ))
}

/// A themed icon's name: ASCII letters, digits, `-`, `_` and `.`, not
/// starting with `.`, within [`NAME_BYTES`] -- never a path or a URI, which
/// would have the menu read a file an app names.
fn themed(name: &str) -> Result<String, Malformed> {
    let valid = !name.is_empty()
        && name.len() <= NAME_BYTES
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
    if !valid {
        return Err(Malformed::Icon {
            name: cut(name, NAME_BYTES),
        });
    }
    Ok(name.to_owned())
}

/// The name of an application's action, within [`NAME_BYTES`].
fn action_named(name: &str) -> Result<String, Malformed> {
    if name.len() > NAME_BYTES || !is_action_name(name) {
        return Err(Malformed::Action {
            name: cut(name, NAME_BYTES),
        });
    }
    Ok(name.to_owned())
}

/// The types of a list, each closed by `;`, the last `;` optional, as the
/// entry's own `MimeType` lists them.
fn types_listed(list: &str) -> Result<Vec<String>, Malformed> {
    let types: Vec<&str> = list
        .strip_suffix(';')
        .unwrap_or(list)
        .split(';')
        .map(str::trim)
        .collect();
    if types.len() > TYPES {
        return Err(Malformed::Types);
    }
    types
        .into_iter()
        .map(|value| {
            is_type(value)
                .then(|| value.to_owned())
                .ok_or_else(|| Malformed::Type {
                    value: cut(value, NAME_BYTES),
                })
        })
        .collect()
}

/// Whether `value` is a type: two of RFC 6838's restricted names (section
/// 4.2) around a `/`, the second of which may be `*`, every type of the
/// first.
fn is_type(value: &str) -> bool {
    let Some((media, sub)) = value.split_once('/') else {
        return false;
    };
    is_restricted_name(media) && (sub == "*" || is_restricted_name(sub))
}

/// RFC 6838's `restricted-name`: a letter or digit, then up to 126 of
/// letters, digits and `!#$&-^_.+`.
fn is_restricted_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= PART_BYTES
        && bytes
            .next()
            .is_some_and(|first| first.is_ascii_alphanumeric())
        && bytes.all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#' | b'$' | b'&' | b'-' | b'^' | b'_' | b'.' | b'+'
                )
        })
}

/// `Changes`, a boolean as the Desktop Entry Specification writes one.
fn access(value: &str) -> Result<Access, Malformed> {
    match value {
        "true" => Ok(Access::Write),
        "false" => Ok(Access::Read),
        other => Err(Malformed::Changes {
            value: cut(other, NAME_BYTES),
        }),
    }
}

#[cfg(test)]
mod tests {
    mod reading {
        use crate::file_action::{
            Access, FileAction, MOST_FILES, Malformed, NAME_CHARACTERS, TYPES, keys,
        };
        use crate::provided::NAME_BYTES;

        fn group(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
            pairs
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect()
        }

        fn console() -> Vec<(String, String)> {
            group(&[
                (keys::NAME, "Open in Console"),
                (keys::ACTION, "open-folders"),
                (keys::MIME_TYPE, "inode/directory;"),
                (keys::COUNT, "1-"),
            ])
        }

        fn with(key: &str, value: &str) -> Result<FileAction, Malformed> {
            let mut pairs = console();
            pairs.retain(|(known, _)| known != key);
            pairs.push((key.to_owned(), value.to_owned()));
            FileAction::read(&pairs)
        }

        /// Verifies: R14.3. Technique: scenario, the Console's declaration.
        /// Oracle: specification (decision 0329's keys).
        #[test]
        fn a_declaration_of_every_required_key_reads_with_its_defaults() {
            let action = FileAction::read(&console())
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(action.name(), "Open in Console");
            assert_eq!(action.icon(), None);
            assert_eq!(action.action(), "open-folders");
            assert_eq!(action.types(), ["inode/directory"]);
            assert_eq!(
                (action.count().least(), action.count().most()),
                (1, MOST_FILES)
            );
            assert_eq!(action.access(), Access::Read);
        }

        /// Verifies: R14.3. Technique: decision table, each optional key's
        /// value. Oracle: specification.
        #[test]
        fn an_icon_and_changes_are_read_where_given() {
            let mut pairs = console();
            pairs.push((keys::ICON.to_owned(), "utilities-terminal".to_owned()));
            pairs.push((keys::CHANGES.to_owned(), "true".to_owned()));
            let action = FileAction::read(&pairs)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(action.icon(), Some("utilities-terminal"));
            assert_eq!(action.access(), Access::Write);
            assert_eq!(
                with(keys::CHANGES, "false").map(|action| action.access()),
                Ok(Access::Read)
            );
        }

        /// Verifies: R14.3, R18.2. Technique: decision table, every required
        /// key left out, and a key repeated or unknown. Oracle:
        /// specification.
        #[test]
        fn a_key_missing_repeated_or_unknown_refuses_the_declaration() {
            for key in [keys::NAME, keys::ACTION, keys::MIME_TYPE, keys::COUNT] {
                let mut pairs = console();
                pairs.retain(|(known, _)| known != key);
                assert_eq!(
                    FileAction::read(&pairs),
                    Err(Malformed::Missing { key }),
                    "{key}"
                );
                assert_eq!(with(key, " "), Err(Malformed::Empty { key }), "{key}");
            }
            let mut pairs = console();
            pairs.push((keys::ACTION.to_owned(), "other".to_owned()));
            assert_eq!(
                FileAction::read(&pairs),
                Err(Malformed::Repeated { key: keys::ACTION })
            );
            for unknown in ["Exec", "Name[de]", "X-Priority"] {
                assert_eq!(
                    with(unknown, "x"),
                    Err(Malformed::Unknown {
                        key: unknown.to_owned()
                    })
                );
            }
            let long = "K".repeat(NAME_BYTES + 9);
            assert_eq!(
                with(&long, "x"),
                Err(Malformed::Unknown {
                    key: "K".repeat(NAME_BYTES)
                })
            );
        }

        /// Verifies: R14.3, R18.2. Technique: boundary value, the name's
        /// length, and partition, the characters a menu does not show.
        /// Oracle: specification.
        #[test]
        fn a_name_too_long_or_with_a_hidden_character_is_refused() {
            let longest = "\u{e9}".repeat(NAME_CHARACTERS);
            assert_eq!(
                with(keys::NAME, &longest).map(|action| action.name().to_owned()),
                Ok(longest.clone())
            );
            assert_eq!(
                with(keys::NAME, &format!("{longest}e")),
                Err(Malformed::Long)
            );
            assert_eq!(
                with(keys::NAME, "  Open here \t").map(|action| action.name().to_owned()),
                Ok("Open here".to_owned())
            );
            for (name, character) in [
                ("Open\nhere", 0x0a),
                ("Open\u{7}", 0x07),
                ("Op\u{85}en", 0x85),
                ("\u{202e}ereh nepO", 0x202e),
                ("Op\u{200b}en", 0x200b),
                ("Op\u{2028}en", 0x2028),
                ("Open\u{2067}", 0x2067),
                ("Open\u{feff}", 0xfeff),
                ("Open\u{ad}", 0xad),
                ("Open\u{61c}", 0x061c),
                ("Open\u{e0041}", 0xe0041),
                ("Open\u{fe0f}", 0xfe0f),
                ("Op\u{34f}en", 0x034f),
                ("Op\u{3164}en", 0x3164),
                ("Op\u{180b}en", 0x180b),
                ("Open\u{e0100}", 0xe0100),
            ] {
                assert_eq!(
                    with(keys::NAME, name),
                    Err(Malformed::Character { character }),
                    "{name:?}"
                );
            }
        }

        /// Verifies: R14.3, R18.2. Technique: partition, an action's and an
        /// icon's names. Oracle: specification (GIO's
        /// `g_action_name_is_valid`; a themed icon is no path).
        #[test]
        fn an_action_or_an_icon_that_is_no_name_is_refused() {
            for name in ["open folders", "open/x", "\u{e9}", "open::x"] {
                assert_eq!(
                    with(keys::ACTION, name),
                    Err(Malformed::Action {
                        name: name.to_owned()
                    })
                );
            }
            let long = "a".repeat(NAME_BYTES + 1);
            assert_eq!(
                with(keys::ACTION, &long),
                Err(Malformed::Action {
                    name: "a".repeat(NAME_BYTES)
                })
            );
            assert_eq!(
                with(keys::ACTION, "open.folders-2").map(|action| action.action().to_owned()),
                Ok("open.folders-2".to_owned())
            );
            for name in ["/usr/share/icons/x.png", "file:///x", ".hidden", "", "a b"] {
                assert_eq!(
                    with(keys::ICON, name),
                    Err(Malformed::Icon {
                        name: name.to_owned()
                    }),
                    "{name:?}"
                );
            }
            assert_eq!(
                with(keys::ICON, &long),
                Err(Malformed::Icon {
                    name: "a".repeat(NAME_BYTES)
                })
            );
            assert!(with(keys::ICON, "org.gnome.Console_2-symbolic").is_ok());
        }

        /// Verifies: R14.3, R18.2. Technique: syntax, RFC 6838's grammar of
        /// a type, and boundary value, the number of types. Oracle:
        /// specification.
        #[test]
        fn types_read_as_rfc_6838_writes_them_and_no_more_than_their_bound() {
            assert_eq!(
                with(
                    keys::MIME_TYPE,
                    "image/*;text/plain; application/vnd.ms-excel.sheet.macroEnabled.12"
                )
                .map(|action| action.types().to_vec()),
                Ok(vec![
                    "image/*".to_owned(),
                    "text/plain".to_owned(),
                    "application/vnd.ms-excel.sheet.macroEnabled.12".to_owned()
                ])
            );
            let part = "a".repeat(127);
            assert!(with(keys::MIME_TYPE, &format!("{part}/{part}")).is_ok());
            for refused in [
                "image",
                "*/*",
                "image/",
                "/png",
                "image/png/x",
                "image/p ng",
                "-image/png",
                "image/;",
                ";",
                "image/png;;text/plain",
            ] {
                assert!(
                    matches!(with(keys::MIME_TYPE, refused), Err(Malformed::Type { .. })),
                    "{refused}"
                );
            }
            assert!(matches!(
                with(keys::MIME_TYPE, &format!("{part}a/png")),
                Err(Malformed::Type { .. })
            ));
            let most = vec!["text/plain"; TYPES].join(";");
            assert!(with(keys::MIME_TYPE, &most).is_ok());
            assert_eq!(
                with(keys::MIME_TYPE, &format!("{most};text/plain")),
                Err(Malformed::Types)
            );
        }

        /// Verifies: R14.3, R18.2. Technique: syntax and boundary value, the
        /// count's three forms and its bounds. Oracle: specification.
        #[test]
        fn a_count_is_one_number_a_range_or_an_open_range_within_the_bound() {
            let read = |value: &str| {
                with(keys::COUNT, value).map(|action| {
                    let count = action.count();
                    (count.least(), count.most())
                })
            };
            assert_eq!(read("1"), Ok((1, 1)));
            assert_eq!(read("2-5"), Ok((2, 5)));
            assert_eq!(read("3-3"), Ok((3, 3)));
            assert_eq!(read("2-"), Ok((2, MOST_FILES)));
            assert_eq!(read(&MOST_FILES.to_string()), Ok((MOST_FILES, MOST_FILES)));
            let past = (MOST_FILES + 1).to_string();
            for refused in [
                "0",
                "01",
                "+1",
                "-1",
                "5-2",
                "1-2-3",
                "one",
                "1 -",
                "99999999999999999999999",
                past.as_str(),
            ] {
                assert_eq!(
                    read(refused),
                    Err(Malformed::Count {
                        value: refused.to_owned()
                    }),
                    "{refused}"
                );
            }
        }

        /// Verifies: R14.3. Technique: partition, the booleans of the
        /// Desktop Entry Specification and what is none. Oracle:
        /// specification.
        #[test]
        fn changes_is_true_or_false_alone() {
            for refused in ["1", "yes", "True", ""] {
                assert_eq!(
                    with(keys::CHANGES, refused),
                    Err(Malformed::Changes {
                        value: refused.to_owned()
                    })
                );
            }
        }

        /// Verifies: R13.2. Technique: scenario, each refusal said. Oracle:
        /// specification (the error names what it refuses).
        #[test]
        fn each_refusal_says_what_it_refuses() {
            assert_eq!(
                Malformed::Missing { key: keys::NAME }.to_string(),
                "the de.ts13.atomos.FileAction1 group has no key Name"
            );
            assert_eq!(
                Malformed::Character { character: 0x202e }.to_string(),
                "the name holds the character U+202E, which no menu shows"
            );
            assert_eq!(
                Malformed::Count {
                    value: "0".to_owned()
                }
                .to_string(),
                "\"0\" is no count of files: 1, 2-5 or 1- are"
            );
        }
    }

    mod offering {
        use crate::file_action::{
            ANY_FILE, Declared, FOLDER, FileAction, Fit, Offer, SHOWN, folded, keys, offer,
        };

        /// GIO's answer for the types these tests use: a type is its own, a
        /// program's source is text, a type of a media type is of its
        /// `/*`, and every file but a folder is of [`ANY_FILE`].
        fn is_a(content_type: &str, other: &str) -> bool {
            content_type == other
                || (content_type == "text/rust" && other == "text/plain")
                || other
                    .strip_suffix("/*")
                    .is_some_and(|media| content_type.split('/').next() == Some(media))
                || (other == ANY_FILE && !content_type.starts_with("inode/"))
        }

        fn declared(app: &str, name: &str, types: &str, count: &str) -> Declared {
            let pairs: Vec<(String, String)> = [
                (keys::NAME, name),
                (keys::ACTION, "act"),
                (keys::MIME_TYPE, types),
                (keys::COUNT, count),
            ]
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
            Declared {
                app: app.to_owned(),
                action: FileAction::read(&pairs)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            }
        }

        fn names(shown: &[&Declared]) -> Vec<String> {
            shown
                .iter()
                .map(|declared| declared.action.name().to_owned())
                .collect()
        }

        /// Verifies: R23.17. Technique: decision table, a type's four fits
        /// and none. Oracle: specification (decision 0329's order).
        #[test]
        fn a_file_s_own_type_fits_before_a_type_above_it_a_media_type_and_any_file() {
            let action = declared(
                "a.desktop",
                "Act",
                &format!("text/rust;text/plain;image/*;{ANY_FILE}"),
                "1",
            )
            .action;
            assert_eq!(action.fit("text/rust", &is_a), Some(Fit::Exact));
            assert_eq!(action.fit("image/png", &is_a), Some(Fit::Media));
            assert_eq!(action.fit("audio/ogg", &is_a), Some(Fit::Any));
            assert_eq!(action.fit(FOLDER, &is_a), None);
            let plain = declared("a.desktop", "Act", "text/plain", "1").action;
            assert_eq!(plain.fit("text/rust", &is_a), Some(Fit::Supertype));
        }

        /// Verifies: R23.17. Technique: decision table, the number of files
        /// and each file's type. Oracle: specification.
        #[test]
        fn an_action_takes_a_selection_of_a_number_it_takes_whose_every_file_fits() {
            let action = declared("a.desktop", "Act", "text/plain;image/*", "2-3").action;
            assert_eq!(action.takes(&["text/plain"], &is_a), None);
            assert_eq!(
                action.takes(&["text/plain", "image/png"], &is_a),
                Some(Fit::Media)
            );
            assert_eq!(
                action.takes(&["text/plain", "text/rust", "text/plain"], &is_a),
                Some(Fit::Supertype)
            );
            assert_eq!(action.takes(&["text/plain", FOLDER], &is_a), None);
            assert_eq!(action.takes(&["text/plain"; 4], &is_a), None);
            assert_eq!(action.takes(&[], &is_a), None);
        }

        /// Verifies: R23.17. Technique: scenario, a selection four actions
        /// take and one that does not. Oracle: specification (the fixed
        /// order, then [`SHOWN`] in the menu and the rest under More).
        #[test]
        fn the_closest_fits_come_first_then_by_name_and_past_three_under_more() {
            let all = [
                declared("z.desktop", "Zip", ANY_FILE, "1-"),
                declared("v.desktop", "View", "text/*", "1-"),
                declared("e.desktop", "Edit", "text/rust", "1"),
                declared("b.desktop", "Beautify", "text/rust", "1"),
                declared("c.desktop", "Convert", "image/*", "1-"),
                declared("a.desktop", "Annotate", "text/plain", "1"),
            ];
            let offer = offer(&all, &["text/rust"], &[], is_a);
            assert_eq!(names(&offer.shown), ["Beautify", "Edit", "Annotate"]);
            assert_eq!(names(&offer.more), ["View", "Zip"]);
            assert_eq!(offer.withheld, [] as [&Declared; 0]);
            assert_eq!(offer.shown.len(), SHOWN);
        }

        /// Verifies: R23.17, R23.4. Technique: partition. Oracle:
        /// specification (actions of one fit by the one order of names,
        /// decision 0205: numbers by value, accents after the letters).
        #[test]
        fn actions_of_one_fit_are_in_the_desktops_one_order_of_names() {
            let all = [
                declared("a.desktop", "Resize to 10", ANY_FILE, "1-"),
                declared("b.desktop", "Resize to 2", ANY_FILE, "1-"),
                declared("c.desktop", "\u{C9}diter", ANY_FILE, "1-"),
                declared("d.desktop", "Envoyer", ANY_FILE, "1-"),
            ];
            let offer = offer(&all, &["text/plain"], &[], is_a);
            assert_eq!(
                names(&offer.shown),
                ["\u{C9}diter", "Envoyer", "Resize to 2"]
            );
            assert_eq!(names(&offer.more), ["Resize to 10"]);
        }

        /// Verifies: R23.17, R18.2. Technique: boundary, one name written
        /// alike by two apps. Oracle: specification (both withheld, as two
        /// apps of one name are, and listed by their apps).
        #[test]
        fn one_name_of_two_apps_is_withheld_in_the_order_of_the_apps() {
            let all = [
                declared("z.desktop", "Envoyer", ANY_FILE, "1-"),
                declared("y.desktop", "Envoyer", ANY_FILE, "1-"),
            ];
            let offer = offer(&all, &["text/plain"], &[], is_a);
            assert!(offer.shown.is_empty() && offer.more.is_empty());
            let apps: Vec<&str> = offer
                .withheld
                .iter()
                .map(|declared| declared.app.as_str())
                .collect();
            assert_eq!(apps, ["y.desktop", "z.desktop"]);
        }

        /// Verifies: R23.17, R18.2. Technique: decision table, a name equal
        /// to one of the menu's own, two apps of one name, and one of them
        /// for another selection. Oracle: specification (no action named as
        /// another item).
        #[test]
        fn an_action_named_as_the_menu_s_own_item_or_as_another_is_withheld() {
            let all = [
                declared("t.desktop", "move to  TRASH\u{2026}", ANY_FILE, "1-"),
                declared("b.desktop", "Share", ANY_FILE, "1-"),
                declared("a.desktop", "share", ANY_FILE, "1-"),
                declared("c.desktop", "Open", "text/plain", "1"),
                declared("d.desktop", "Print", ANY_FILE, "1-"),
            ];
            let Offer {
                shown,
                more,
                withheld,
            } = offer(&all, &["text/plain"], &["_Open", "Mo_ve to Trash"], is_a);
            assert_eq!(names(&shown), ["Print"]);
            assert_eq!(more, [] as [&Declared; 0]);
            let withheld: Vec<&str> = withheld
                .iter()
                .map(|declared| declared.app.as_str())
                .collect();
            assert_eq!(
                withheld,
                ["c.desktop", "t.desktop", "a.desktop", "b.desktop"]
            );
            let images = offer(&all, &["image/png"], &[], is_a);
            assert_eq!(names(&images.shown), ["move to  TRASH\u{2026}", "Print"]);
            assert_eq!(images.withheld.len(), 2);
        }

        /// Verifies: R23.17. Technique: partition, what is one name.
        /// Oracle: specification.
        #[test]
        fn a_label_is_compared_without_its_marks_ellipsis_spacing_and_case() {
            assert_eq!(folded("Mo_ve to Trash"), "move to trash");
            assert_eq!(folded("  Rena_me\u{2026}"), "rename");
            assert_eq!(folded("Compress..."), "compress");
            assert_eq!(folded("\u{c4}NDERN"), "\u{e4}ndern");
            assert_eq!(folded("Open\u{a0} in   Console"), "open in console");
        }

        /// Verifies: R23.17. Technique: scenario, a folder's place. Oracle:
        /// specification.
        #[test]
        fn a_folder_is_offered_only_what_takes_folders() {
            let all = [
                declared("c.desktop", "Open in Console", FOLDER, "1-"),
                declared("z.desktop", "Zip", ANY_FILE, "1-"),
            ];
            let offer = offer(&all, &[FOLDER], &[], is_a);
            assert_eq!(names(&offer.shown), ["Open in Console"]);
        }
    }
}
