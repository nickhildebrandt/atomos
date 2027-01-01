// SPDX-License-Identifier: Apache-2.0

//! The names ZFS is handed, each checked as OpenZFS 2.4.5 checks it before
//! the library or the kernel sees it (`entity_namecheck()`,
//! `zfs_component_namecheck()` of `module/zcommon/zfs_namecheck.c`,
//! `zfs_prop_user()` of `module/zcommon/zfs_prop.c`, `dsl_dataset_user_hold_check()`
//! of `module/zfs/dsl_userhold.c`): a dataset, a snapshot of one, a bookmark
//! of one, a hold's tag and a user property's name. A value of one of
//! these types is a name ZFS takes, so a call that takes one has nothing
//! left to check but what only the pool knows.
//!
//! atomos is stricter than ZFS in one place: a component may not hold `%`,
//! which ZFS allows only for the temporary clones of its own online
//! receive, never for a name a caller gives.

use std::fmt;

/// The longest name of a dataset, a snapshot or a bookmark, in bytes:
/// `ZFS_MAX_DATASET_NAME_LEN` (`<sys/fs/zfs.h>`) less its NUL.
pub const MOST_NAME: usize = 255;

/// The most slashes a dataset's name holds: fewer than
/// `zfs_max_dataset_nesting` (`zfs_namecheck.c`), which is 50.
pub const MOST_NESTING: usize = 49;

/// The longest tag of a hold, in bytes: what a hold that ends with its
/// process leaves room for -- `MAXNAMELEN` (256) less the prefix
/// `MAX_TAG_PREFIX_LEN` (17) the kernel gives such a hold and the NUL
/// (`dsl_dataset_user_hold_check()`), so that a tag is good for either
/// kind of hold.
pub const MOST_TAG: usize = 238;

/// The longest name of a user property, in bytes: `ZAP_MAXNAMELEN` (256)
/// less its NUL (`zfs_check_userprops()`).
pub const MOST_PROPERTY: usize = 255;

/// The longest value of a user property, in bytes: `ZAP_MAXVALUELEN`
/// (8192) less its NUL (`zfs_check_userprops()`).
pub const MOST_VALUE: usize = 8191;

atomos_error::error! {
    /// Why a name was refused, as `namecheck_err_t` (`zfs_namecheck.h`) names
    /// the reasons.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refused {
        /// Longer than its most (`NAME_ERR_TOOLONG`).
        #[error("{name:?} is {length} bytes, longer than the {most} ZFS takes")]
        Long {
            /// The name.
            name: String,
            /// Its length.
            length: usize,
            /// Its most.
            most: usize,
        },
        /// A component, or the whole, is empty (`NAME_ERR_EMPTY_COMPONENT`),
        /// or begins or ends with a slash (`NAME_ERR_LEADING_SLASH`,
        /// `NAME_ERR_TRAILING_SLASH`).
        #[error("{name:?} has an empty component")]
        Empty {
            /// The name.
            name: String,
        },
        /// A character ZFS does not take in it (`NAME_ERR_INVALCHAR`).
        #[error("{name:?} holds {character:?}, which ZFS does not take there")]
        Character {
            /// The name.
            name: String,
            /// The character.
            character: char,
        },
        /// A component that is `.` or `..` (`NAME_ERR_SELF_REF`,
        /// `NAME_ERR_PARENT_REF`).
        #[error("{name:?} has a component that is . or ..")]
        Relative {
            /// The name.
            name: String,
        },
        /// Nested deeper than ZFS takes.
        #[error("{name:?} is nested deeper than the {MOST_NESTING} levels ZFS takes")]
        Deep {
            /// The name.
            name: String,
        },
        /// Not of its kind: a snapshot's name without one `@`, a bookmark's
        /// without one `#`, a dataset's with either (`NAME_ERR_NO_AT`,
        /// `NAME_ERR_NO_POUND`, `NAME_ERR_MULTIPLE_DELIMITERS`), or a user
        /// property's without a `:`.
        #[error("{name:?} is no {kind}'s name")]
        Kind {
            /// The name.
            name: String,
            /// What it was to name.
            kind: &'static str,
        },
    }
}

/// Whether ZFS takes `character` in a component (`valid_char()`).
fn component_character(character: char) -> bool {
    character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.' | ':' | ' ')
}

/// `name` refused as `Long` where it is longer than `most` bytes.
fn within(name: &str, most: usize) -> Result<(), Refused> {
    if name.len() > most {
        return Err(Refused::Long {
            name: name.to_owned(),
            length: name.len(),
            most,
        });
    }
    Ok(())
}

/// The component `component` of `name` checked: not empty, not `.` or
/// `..`, of ZFS's characters alone.
fn component(name: &str, component: &str) -> Result<(), Refused> {
    if component.is_empty() {
        return Err(Refused::Empty {
            name: name.to_owned(),
        });
    }
    if component == "." || component == ".." {
        return Err(Refused::Relative {
            name: name.to_owned(),
        });
    }
    match component.chars().find(|c| !component_character(*c)) {
        Some(character) => Err(Refused::Character {
            name: name.to_owned(),
            character,
        }),
        None => Ok(()),
    }
}

/// The dataset part `path` of `name` checked: components joined by
/// slashes, at most [`MOST_NESTING`] of them.
fn path(name: &str, path: &str) -> Result<(), Refused> {
    for part in path.split('/') {
        component(name, part)?;
    }
    if path.matches('/').count() > MOST_NESTING {
        return Err(Refused::Deep {
            name: name.to_owned(),
        });
    }
    Ok(())
}

/// `name` split at its one `delimiter` into the dataset's part and the
/// short name, each checked.
fn split(name: &str, delimiter: char, kind: &'static str) -> Result<usize, Refused> {
    within(name, MOST_NAME)?;
    let not_its_kind = || Refused::Kind {
        name: name.to_owned(),
        kind,
    };
    let other = if delimiter == '@' { '#' } else { '@' };
    if name.contains(other) || name.matches(delimiter).count() != 1 {
        return Err(not_its_kind());
    }
    let at = name.find(delimiter).ok_or_else(not_its_kind)?;
    path(name, &name[..at])?;
    component(name, &name[at + 1..])?;
    Ok(at)
}

/// A dataset's name, `pool/a/b`: a pool's name and the components below
/// it, joined by slashes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Dataset(String);

impl Dataset {
    /// The dataset `name`.
    ///
    /// # Errors
    ///
    /// [`Refused`] for a name ZFS does not take as a dataset's.
    pub fn new(name: &str) -> Result<Self, Refused> {
        within(name, MOST_NAME)?;
        if name.contains('@') || name.contains('#') {
            return Err(Refused::Kind {
                name: name.to_owned(),
                kind: "dataset",
            });
        }
        path(name, name)?;
        Ok(Self(name.to_owned()))
    }

    /// Its name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Its pool's name: its first component.
    #[must_use]
    pub fn pool(&self) -> &str {
        self.0.split('/').next().unwrap_or(&self.0)
    }

    /// The dataset `component` below it.
    ///
    /// # Errors
    ///
    /// [`Refused`] where the name made is not a dataset's.
    pub fn child(&self, component: &str) -> Result<Self, Refused> {
        Self::new(&format!("{}/{component}", self.0))
    }

    /// Its snapshot `short`, `<dataset>@<short>`.
    ///
    /// # Errors
    ///
    /// [`Refused`] where the name made is not a snapshot's.
    pub fn snapshot(&self, short: &str) -> Result<Snapshot, Refused> {
        Snapshot::new(&format!("{}@{short}", self.0))
    }

    /// Its bookmark `short`, `<dataset>#<short>`.
    ///
    /// # Errors
    ///
    /// [`Refused`] where the name made is not a bookmark's.
    pub fn bookmark(&self, short: &str) -> Result<Bookmark, Refused> {
        Bookmark::new(&format!("{}#{short}", self.0))
    }
}

/// A snapshot's name, `<dataset>@<short>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Snapshot {
    /// The whole name.
    name: String,
    /// Where its `@` is.
    at: usize,
}

impl Snapshot {
    /// The snapshot `name`.
    ///
    /// # Errors
    ///
    /// [`Refused`] for a name ZFS does not take as a snapshot's.
    pub fn new(name: &str) -> Result<Self, Refused> {
        let at = split(name, '@', "snapshot")?;
        Ok(Self {
            name: name.to_owned(),
            at,
        })
    }

    /// Its whole name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.name
    }

    /// The dataset it is of.
    #[must_use]
    pub fn dataset(&self) -> Dataset {
        Dataset(self.name[..self.at].to_owned())
    }

    /// Its name after the `@`.
    #[must_use]
    pub fn short(&self) -> &str {
        &self.name[self.at + 1..]
    }

    /// Its pool's name.
    #[must_use]
    pub fn pool(&self) -> &str {
        pool_of(&self.name[..self.at])
    }
}

/// A bookmark's name, `<dataset>#<short>`: a snapshot's place in its
/// dataset's history, kept without its blocks, that an incremental send
/// starts from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bookmark {
    /// The whole name.
    name: String,
    /// Where its `#` is.
    at: usize,
}

impl Bookmark {
    /// The bookmark `name`.
    ///
    /// # Errors
    ///
    /// [`Refused`] for a name ZFS does not take as a bookmark's.
    pub fn new(name: &str) -> Result<Self, Refused> {
        let at = split(name, '#', "bookmark")?;
        Ok(Self {
            name: name.to_owned(),
            at,
        })
    }

    /// Its whole name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.name
    }

    /// The dataset it is of.
    #[must_use]
    pub fn dataset(&self) -> Dataset {
        Dataset(self.name[..self.at].to_owned())
    }

    /// Its name after the `#`.
    #[must_use]
    pub fn short(&self) -> &str {
        &self.name[self.at + 1..]
    }

    /// Its pool's name.
    #[must_use]
    pub fn pool(&self) -> &str {
        pool_of(&self.name[..self.at])
    }
}

/// The pool's name of the dataset's name `dataset`.
fn pool_of(dataset: &str) -> &str {
    dataset.split('/').next().unwrap_or(dataset)
}

/// A hold's tag: what keeps a snapshot from being destroyed while it
/// stands, by its name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HoldTag(String);

impl HoldTag {
    /// The tag `tag`: of a component's characters, at most [`MOST_TAG`]
    /// bytes.
    ///
    /// # Errors
    ///
    /// [`Refused`] for an empty tag, a longer one, or one with another
    /// character.
    pub fn new(tag: &str) -> Result<Self, Refused> {
        within(tag, MOST_TAG)?;
        if tag.is_empty() {
            return Err(Refused::Empty {
                name: tag.to_owned(),
            });
        }
        match tag.chars().find(|c| !component_character(*c)) {
            Some(character) => Err(Refused::Character {
                name: tag.to_owned(),
                character,
            }),
            None => Ok(Self(tag.to_owned())),
        }
    }

    /// The tag.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A user property's name, `atomos:early-key`: of small letters, digits
/// and `-_.:`, with a `:` in it, which tells it from ZFS's own
/// (`zfs_prop_user()`, `zprop_valid_char()`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UserProperty(String);

impl UserProperty {
    /// The user property `name`.
    ///
    /// # Errors
    ///
    /// [`Refused`] for a name ZFS does not take as a user property's.
    pub fn new(name: &str) -> Result<Self, Refused> {
        within(name, MOST_PROPERTY)?;
        if let Some(character) = name.chars().find(|c| {
            !(c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.' | ':'))
        }) {
            return Err(Refused::Character {
                name: name.to_owned(),
                character,
            });
        }
        if !name.contains(':') {
            return Err(Refused::Kind {
                name: name.to_owned(),
                kind: "user property",
            });
        }
        Ok(Self(name.to_owned()))
    }

    /// Its name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A user property's value: at most [`MOST_VALUE`] bytes.
///
/// # Errors
///
/// [`Refused::Long`] for a longer one.
pub fn value(value: &str) -> Result<&str, Refused> {
    within(value, MOST_VALUE)?;
    Ok(value)
}

impl fmt::Display for Dataset {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl fmt::Display for Snapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.name)
    }
}

impl fmt::Display for Bookmark {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.name)
    }
}

impl fmt::Display for HoldTag {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl fmt::Display for UserProperty {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop, proptest};

    use super::{
        Bookmark, Dataset, HoldTag, MOST_NAME, MOST_NESTING, MOST_TAG, MOST_VALUE, Refused,
        Snapshot, UserProperty, value,
    };

    /// Verifies: REQ-ZFS-12. Technique: partition. Oracle: specification.
    ///
    /// The classes of `entity_namecheck()` (OpenZFS 2.4.5,
    /// `zfs_namecheck.c`): a name of each kind taken, and each reason it
    /// gives refused as that reason.
    #[test]
    fn each_kind_of_name_is_taken_as_zfs_takes_it_and_refused_by_its_reason() {
        let dataset = Dataset::new("data/srv/a b.c:d_e-f").expect("a dataset");
        assert_eq!(dataset.pool(), "data");
        assert_eq!(dataset.to_string(), "data/srv/a b.c:d_e-f");
        let snapshot = Snapshot::new("data/srv@atomos-1").expect("a snapshot");
        assert_eq!(
            (
                snapshot.dataset().as_str(),
                snapshot.short(),
                snapshot.pool()
            ),
            ("data/srv", "atomos-1", "data")
        );
        let bookmark = Bookmark::new("data#mark").expect("a bookmark");
        assert_eq!(
            (
                bookmark.dataset().as_str(),
                bookmark.short(),
                bookmark.pool()
            ),
            ("data", "mark", "data")
        );
        assert_eq!(
            (snapshot.as_str(), bookmark.as_str()),
            ("data/srv@atomos-1", "data#mark")
        );
        assert_eq!(
            dataset.snapshot("s").map(|s| s.to_string()).as_deref(),
            Ok("data/srv/a b.c:d_e-f@s")
        );
        assert_eq!(
            dataset.bookmark("b").map(|b| b.to_string()).as_deref(),
            Ok("data/srv/a b.c:d_e-f#b")
        );
        assert_eq!(
            dataset.child("c").map(|c| c.to_string()).as_deref(),
            Ok("data/srv/a b.c:d_e-f/c")
        );
        for (name, reason) in [
            ("", "empty"),
            ("/data", "empty"),
            ("data/", "empty"),
            ("data//srv", "empty"),
            ("data/./srv", "relative"),
            ("data/..", "relative"),
            ("data/%tmp", "character"),
            ("data/\u{e9}", "character"),
            ("data@s", "kind"),
            ("data#b", "kind"),
        ] {
            let refused = Dataset::new(name).expect_err(name);
            assert_eq!(reason_of(&refused), reason, "{name}");
        }
        for (name, reason) in [
            ("data", "kind"),
            ("data@", "empty"),
            ("@s", "empty"),
            ("data@s@t", "kind"),
            ("data@s#t", "kind"),
            ("data@s/t", "character"),
            ("data@..", "relative"),
        ] {
            let refused = Snapshot::new(name).expect_err(name);
            assert_eq!(reason_of(&refused), reason, "{name}");
        }
        for (name, reason) in [("data", "kind"), ("data#", "empty"), ("data@s#b", "kind")] {
            let refused = Bookmark::new(name).expect_err(name);
            assert_eq!(reason_of(&refused), reason, "{name}");
        }
    }

    /// Verifies: REQ-ZFS-12. Technique: boundary. Oracle: specification.
    ///
    /// `ZFS_MAX_DATASET_NAME_LEN` (256 with its NUL),
    /// `zfs_max_dataset_nesting` (50), `MAXNAMELEN` less a temporary
    /// hold's prefix, and `ZAP_MAXNAMELEN` and `ZAP_MAXVALUELEN`: each at
    /// its most and one beyond.
    #[test]
    fn each_length_and_depth_is_taken_at_its_most_and_refused_beyond() {
        let longest = "a".repeat(MOST_NAME);
        assert!(Dataset::new(&longest).is_ok());
        assert!(matches!(
            Dataset::new(&format!("{longest}a")),
            Err(Refused::Long {
                length: 256,
                most: 255,
                ..
            })
        ));
        let snapshot = format!("{}@s", "a".repeat(MOST_NAME - 2));
        assert!(Snapshot::new(&snapshot).is_ok());
        assert!(Snapshot::new(&format!("a{snapshot}")).is_err());
        let deepest = vec!["a"; MOST_NESTING + 1].join("/");
        assert!(Dataset::new(&deepest).is_ok());
        assert!(matches!(
            Dataset::new(&format!("{deepest}/a")),
            Err(Refused::Deep { .. })
        ));
        assert!(Snapshot::new(&format!("{deepest}/a@s")).is_err());
        assert!(HoldTag::new(&"t".repeat(MOST_TAG)).is_ok());
        assert!(matches!(
            HoldTag::new(&"t".repeat(MOST_TAG + 1)),
            Err(Refused::Long { most: 238, .. })
        ));
        assert!(UserProperty::new(&format!("atomos:{}", "a".repeat(248))).is_ok());
        assert!(UserProperty::new(&format!("atomos:{}", "a".repeat(249))).is_err());
        assert_eq!(value(&"v".repeat(MOST_VALUE)).map(str::len), Ok(8191));
        assert!(value(&"v".repeat(MOST_VALUE + 1)).is_err());
    }

    /// Verifies: REQ-ZFS-12. Technique: partition. Oracle: specification.
    ///
    /// A hold's tag of a component's characters, never empty; a user
    /// property of `zprop_valid_char()`'s characters with a `:`.
    #[test]
    fn a_tag_and_a_user_property_are_taken_of_their_characters_alone() {
        assert_eq!(
            HoldTag::new("atomos-send-7")
                .map(|t| t.to_string())
                .as_deref(),
            Ok("atomos-send-7")
        );
        assert_eq!(
            HoldTag::new("atomos-newest")
                .map(|t| t.as_str().to_owned())
                .as_deref(),
            Ok("atomos-newest")
        );
        assert!(matches!(HoldTag::new(""), Err(Refused::Empty { .. })));
        assert!(matches!(
            HoldTag::new("a/b"),
            Err(Refused::Character { character: '/', .. })
        ));
        let property = UserProperty::new("atomos:generation").expect("a user property");
        assert_eq!(property.as_str(), "atomos:generation");
        assert_eq!(property.to_string(), "atomos:generation");
        assert!(matches!(
            UserProperty::new("generation"),
            Err(Refused::Kind {
                kind: "user property",
                ..
            })
        ));
        assert!(matches!(
            UserProperty::new("atomos:Generation"),
            Err(Refused::Character { character: 'G', .. })
        ));
        assert!(UserProperty::new("atomos:a b").is_err());
    }

    /// The reason `refused` gives, as a word.
    fn reason_of(refused: &Refused) -> &'static str {
        match refused {
            Refused::Long { .. } => "long",
            Refused::Empty { .. } => "empty",
            Refused::Character { .. } => "character",
            Refused::Relative { .. } => "relative",
            Refused::Deep { .. } => "deep",
            Refused::Kind { .. } => "kind",
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-ZFS-12. Technique: property. Oracle: invariant.
        ///
        /// Any text is a dataset's, a snapshot's and a bookmark's name or
        /// refused, never a panic; one taken is said as given, and a
        /// snapshot's and a bookmark's dataset and short name join to it.
        #[test]
        fn any_text_is_taken_as_given_or_refused(name in prop::string::string_regex("[a-z0-9@#/%. :_-]{0,24}").expect("a pattern")) {
            if let Ok(dataset) = Dataset::new(&name) {
                assert_eq!(dataset.as_str(), name);
            }
            if let Ok(snapshot) = Snapshot::new(&name) {
                assert_eq!(format!("{}@{}", snapshot.dataset(), snapshot.short()), name);
            }
            if let Ok(bookmark) = Bookmark::new(&name) {
                assert_eq!(format!("{}#{}", bookmark.dataset(), bookmark.short()), name);
            }
        }
    }
}
