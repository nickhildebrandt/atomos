// SPDX-License-Identifier: Apache-2.0

//! The names of D-Bus and their grammars: a bus name, an interface, a
//! member, an error and an object path, each a type that holds only text
//! its grammar admits ("Message Protocol", "Valid Names", of the D-Bus
//! Specification 0.43).
//!
//! - **A bus name** is at most 255 bytes of two or more elements apart by
//!   `.`, each of ASCII letters, digits, `_` and `-`. A unique name -- the
//!   one the bus gives a connection -- begins with `:`, and its elements may
//!   begin with a digit; a well-known name's may not.
//! - **An interface** and **an error** are at most 255 bytes of two or more
//!   elements apart by `.`, each of ASCII letters, digits and `_`, none
//!   beginning with a digit.
//! - **A member** -- a method's or a signal's name -- is one such element,
//!   at most 255 bytes.
//! - **An object path** begins with `/` and is elements apart by `/`, each of
//!   ASCII letters, digits and `_`; no element is empty, so it has no `//`
//!   and ends with `/` only where it is the root, `/`.
//!
//! The spec's limit of 255 bytes is the whole name's; a path has none of
//! its own beyond a message's. A bus name's grammar, and a namespace's of
//! bus names, is `atomos-namespace`'s, held there once ([`bus`]), which
//! the owned objects read a claimed name by too (CONTRIBUTING.md §5d rule
//! 28); this crate says its refusal as its own [`Error`].

use std::fmt;

use atomos_namespace::{ReverseDomainName, bus};

/// The longest a bus name, an interface, a member or an error is, in bytes:
/// the D-Bus specification's bound, `atomos-namespace`'s.
pub const LONGEST: usize = atomos_namespace::LONGEST;

atomos_error::error! {
    /// Why a text is no name of its kind.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// It has no character.
        #[error("an empty {kind} is none")]
        Empty {
            /// What it was read as.
            kind: Kind,
        },
        /// It is longer than a name of its kind may be.
        #[error("a {kind} of {length} bytes is longer than the 255 a name may have")]
        TooLong {
            /// What it was read as.
            kind: Kind,
            /// How long it is.
            length: usize,
        },
        /// It breaks the grammar of its kind.
        #[error("{text:?} is no {kind}: {why}")]
        Malformed {
            /// What it was read as.
            kind: Kind,
            /// The text.
            text: String,
            /// What of the grammar it breaks.
            why: &'static str,
        },
    }
}

/// The kinds of name, for what an error says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A bus name, unique or well-known.
    Bus,
    /// The namespace of bus names a match rule's `arg0namespace` names.
    Namespace,
    /// An interface.
    Interface,
    /// A method's or a signal's name.
    Member,
    /// An error's name.
    Error,
    /// An object path.
    ObjectPath,
}

impl fmt::Display for Kind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Bus => "bus name",
            Self::Namespace => "namespace of names",
            Self::Interface => "interface name",
            Self::Member => "member name",
            Self::Error => "error name",
            Self::ObjectPath => "object path",
        })
    }
}

/// A name of one kind, its text checked once: the types below.
macro_rules! name {
    ($(#[$meta:meta])* $type:ident, $kind:expr, $check:path) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $type(String);

        impl $type {
            /// The name `text` is.
            ///
            /// # Errors
            ///
            /// [`Error`] where it breaks the grammar.
            pub fn read(text: &str) -> Result<Self, Error> {
                $check($kind, text).map(|()| Self(text.to_owned()))
            }
        }

        impl AsRef<str> for $type {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl std::ops::Deref for $type {
            type Target = str;

            fn deref(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $type {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }

        impl PartialEq<str> for $type {
            fn eq(&self, other: &str) -> bool {
                self.0 == other
            }
        }

        impl PartialEq<&str> for $type {
            fn eq(&self, other: &&str) -> bool {
                self.0 == *other
            }
        }
    };
}

name!(
    /// A bus name: a connection's unique name (`:1.42`) or a well-known one
    /// (`org.freedesktop.NetworkManager`).
    BusName,
    Kind::Bus,
    bus_name
);

name!(
    /// An interface's name (`org.freedesktop.DBus.Properties`).
    InterfaceName,
    Kind::Interface,
    dotted
);

name!(
    /// A method's or a signal's name (`GetNameOwner`).
    MemberName,
    Kind::Member,
    member
);

name!(
    /// An error's name (`org.freedesktop.DBus.Error.UnknownMethod`): an
    /// interface's grammar.
    ErrorName,
    Kind::Error,
    dotted
);

name!(
    /// An object path (`/org/freedesktop/DBus`).
    ObjectPath,
    Kind::ObjectPath,
    path
);

/// The names a program writes -- an interface's, an error's -- are
/// [`ReverseDomainName`]s, made within atomos's namespace or a named
/// standard's (decision 0319): the grammar such a name is checked against
/// as it is made is the D-Bus specification's interface name, which an
/// error's is too, so each is one of these by construction.
macro_rules! written {
    ($($type:ident),+) => {$(
        impl PartialEq<ReverseDomainName> for $type {
            fn eq(&self, other: &ReverseDomainName) -> bool {
                self.0 == other.word()
            }
        }
    )+};
}

written!(InterfaceName, ErrorName);

impl From<ReverseDomainName> for InterfaceName {
    fn from(name: ReverseDomainName) -> Self {
        Self(name.word().to_owned())
    }
}

impl ErrorName {
    /// The error's name a program coins, `name`, as a message carries it:
    /// this crate's alone, so that outside it an [`ErrorName`] is always
    /// one read off the wire -- [`ErrorName::read`], which its owners table
    /// grants, or a message's [`Message::error_name`] -- and a coined name
    /// never passes for a relayed one (decision 0319).
    ///
    /// [`Message::error_name`]: crate::message::Message::error_name
    pub(crate) fn coined(name: ReverseDomainName) -> Self {
        Self(name.word().to_owned())
    }
}

impl BusName {
    /// The message bus's own name, `org.freedesktop.DBus`
    /// ([`crate::specified::BUS`]): the destination of what is said to the
    /// bus, and the sender of what it says.
    #[must_use]
    pub fn message_bus() -> Self {
        Self(crate::specified::BUS.word().to_owned())
    }

    /// Whether it is a connection's unique name, which the bus gives.
    #[must_use]
    pub fn is_unique(&self) -> bool {
        self.0.starts_with(':')
    }
}

impl ObjectPath {
    /// The root, `/`.
    #[must_use]
    pub fn root() -> Self {
        Self("/".to_owned())
    }

    /// Whether `other` is this path or below it: what a match rule's
    /// `path_namespace` matches.
    #[must_use]
    pub fn contains(&self, other: &str) -> bool {
        self.0 == "/"
            || other
                .strip_prefix(self.0.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    }
}

/// The error a malformed `text` of `kind` is.
fn malformed(kind: Kind, text: &str, why: &'static str) -> Error {
    Error::Malformed {
        kind,
        text: text.to_owned(),
        why,
    }
}

/// `text` empty, or longer than [`LONGEST`], refused.
fn bounded(kind: Kind, text: &str) -> Result<(), Error> {
    if text.is_empty() {
        return Err(Error::Empty { kind });
    }
    if text.len() > LONGEST {
        return Err(Error::TooLong {
            kind,
            length: text.len(),
        });
    }
    Ok(())
}

/// Whether `byte` may stand in an element of an interface, an error, a
/// member or a path.
const fn element_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// The elements of the name `text` apart by `.`, at least `fewest` of
/// them, none empty, none beginning with a digit, each of the bytes
/// [`element_byte`] admits: an interface's, an error's and a member's.
fn elements(kind: Kind, text: &str, fewest: usize) -> Result<(), Error> {
    let mut count = 0;
    for element in text.split('.') {
        count += 1;
        let Some(&first) = element.as_bytes().first() else {
            return Err(malformed(kind, text, "it has an empty element"));
        };
        if first.is_ascii_digit() {
            return Err(malformed(kind, text, "an element begins with a digit"));
        }
        if !element.bytes().all(element_byte) {
            return Err(malformed(kind, text, "it holds a character no name may"));
        }
    }
    if count < fewest {
        return Err(malformed(kind, text, "it has fewer than two elements"));
    }
    Ok(())
}

/// The error `refusal` of a bus name's grammar is, for `text` read as
/// `kind`.
fn refused(kind: Kind, text: &str, refusal: bus::Refusal) -> Error {
    match refusal {
        bus::Refusal::Empty => Error::Empty { kind },
        bus::Refusal::Long => Error::TooLong {
            kind,
            length: text.len(),
        },
        bus::Refusal::EmptyElement
        | bus::Refusal::DigitFirst
        | bus::Refusal::Character
        | bus::Refusal::OneElement => malformed(kind, text, refusal.said()),
    }
}

/// A bus name's grammar, unique or well-known: `atomos-namespace`'s
/// ([`bus::name`]).
fn bus_name(kind: Kind, text: &str) -> Result<(), Error> {
    bus::name(text).map_err(|refusal| refused(kind, text, refusal))
}

/// A namespace of bus names: a well-known name's grammar, but of one
/// element or more (`com` matches `com.example.Service`),
/// `atomos-namespace`'s ([`bus::namespace`]).
pub(crate) fn namespace(text: &str) -> Result<(), Error> {
    bus::namespace(text).map_err(|refusal| refused(Kind::Namespace, text, refusal))
}

/// An interface's and an error's grammar.
fn dotted(kind: Kind, text: &str) -> Result<(), Error> {
    bounded(kind, text)?;
    elements(kind, text, 2)
}

/// A member's grammar.
fn member(kind: Kind, text: &str) -> Result<(), Error> {
    bounded(kind, text)?;
    if text.contains('.') {
        return Err(malformed(kind, text, "a member has no `.`"));
    }
    elements(kind, text, 1)
}

/// `text` held to an object path's grammar, nothing allocated unless it
/// breaks it: what a body read in place checks a path by.
pub(crate) fn check_path(text: &str) -> Result<(), Error> {
    path(Kind::ObjectPath, text)
}

/// An object path's grammar.
fn path(kind: Kind, text: &str) -> Result<(), Error> {
    let Some(rest) = text.strip_prefix('/') else {
        return Err(if text.is_empty() {
            Error::Empty { kind }
        } else {
            malformed(kind, text, "it does not begin with `/`")
        });
    };
    if rest.is_empty() {
        return Ok(());
    }
    for element in rest.split('/') {
        if element.is_empty() {
            return Err(malformed(kind, text, "it has an empty element"));
        }
        if !element.bytes().all(element_byte) {
            return Err(malformed(
                kind,
                text,
                "it holds a character no path element may",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "the tests read error names from texts as the wire carries them (decision 0319)"
)]
mod tests {
    use atomos_namespace::ReverseDomainName;
    use proptest::prelude::{prop_assert, proptest};

    use super::{BusName, Error, ErrorName, InterfaceName, Kind, MemberName, ObjectPath};

    /// What the grammar says of `text` as a bus name.
    fn bus(text: &str) -> Result<BusName, Error> {
        BusName::read(text)
    }

    #[test]
    fn bus_names_unique_and_well_known_are_read_by_their_grammar() {
        for good in [
            ":1.42",
            ":1.0",
            "org.freedesktop.DBus",
            "de.ts13.atomos.vault",
            "com.example-service.a_b",
            "_a.b",
        ] {
            assert_eq!(bus(good).map(|name| name.to_string()), Ok(good.to_owned()));
        }
        assert!(bus(":1.42").expect("unique").is_unique());
        assert_eq!(bus("org.freedesktop.DBus"), Ok(BusName::message_bus()));
        assert!(!bus("org.freedesktop.DBus").expect("known").is_unique());
        assert_eq!(bus(""), Err(Error::Empty { kind: Kind::Bus }));
        for (bad, why) in [
            ("org", "it has fewer than two elements"),
            (":1", "it has fewer than two elements"),
            ("org..freedesktop", "it has an empty element"),
            (".org.freedesktop", "it has an empty element"),
            ("org.freedesktop.", "it has an empty element"),
            ("org.1freedesktop", "an element begins with a digit"),
            ("org.free desktop", "it holds a character no name may"),
            ("org.free/desktop", "it holds a character no name may"),
        ] {
            assert_eq!(
                bus(bad),
                Err(Error::Malformed {
                    kind: Kind::Bus,
                    text: bad.to_owned(),
                    why
                }),
                "{bad}"
            );
        }
        let long = format!("a.{}", "b".repeat(254));
        assert_eq!(
            bus(&long),
            Err(Error::TooLong {
                kind: Kind::Bus,
                length: 256
            })
        );
        assert!(bus(&long[..255]).is_ok());
    }

    #[test]
    fn interfaces_and_errors_refuse_a_dash_that_a_bus_name_takes() {
        assert!(InterfaceName::read("org.freedesktop.DBus.Properties").is_ok());
        assert!(ErrorName::read("org.freedesktop.DBus.Error.Failed").is_ok());
        for bad in ["org.free-desktop", "org", ":1.2", "org.2a"] {
            assert!(InterfaceName::read(bad).is_err(), "{bad}");
            assert!(ErrorName::read(bad).is_err(), "{bad}");
        }
        assert_eq!(
            InterfaceName::read("org.free-desktop")
                .expect_err("refused")
                .to_string(),
            "\"org.free-desktop\" is no interface name: it holds a character no name may"
        );
    }

    #[test]
    fn a_member_is_one_element_that_does_not_begin_with_a_digit() {
        assert_eq!(
            MemberName::read("GetNameOwner").expect("good").as_ref(),
            "GetNameOwner"
        );
        assert!(MemberName::read("_private2").is_ok());
        assert_eq!(
            MemberName::read("Get.Name"),
            Err(Error::Malformed {
                kind: Kind::Member,
                text: "Get.Name".to_owned(),
                why: "a member has no `.`"
            })
        );
        assert!(MemberName::read("2Get").is_err());
        assert!(MemberName::read("Get-Name").is_err());
        assert_eq!(
            MemberName::read(""),
            Err(Error::Empty { kind: Kind::Member })
        );
        assert!(MemberName::read(&"a".repeat(256)).is_err());
    }

    #[test]
    fn an_object_path_is_elements_after_a_slash_and_never_ends_in_one() {
        for good in ["/", "/org", "/org/freedesktop/DBus", "/a_1/2b"] {
            let path = ObjectPath::read(good).expect("good");
            assert_eq!(path, good);
            assert_eq!(&*path, good);
        }
        assert_eq!(ObjectPath::root(), "/");
        assert_eq!(
            ObjectPath::read(""),
            Err(Error::Empty {
                kind: Kind::ObjectPath
            })
        );
        for (bad, why) in [
            ("org", "it does not begin with `/`"),
            ("/org/", "it has an empty element"),
            ("//", "it has an empty element"),
            ("/org//a", "it has an empty element"),
            ("/org/a-b", "it holds a character no path element may"),
            ("/org/a.b", "it holds a character no path element may"),
        ] {
            assert_eq!(
                ObjectPath::read(bad),
                Err(Error::Malformed {
                    kind: Kind::ObjectPath,
                    text: bad.to_owned(),
                    why
                }),
                "{bad}"
            );
        }
        // No length of its own: a path is as long as a message lets it be.
        assert!(ObjectPath::read(&format!("/{}", "a".repeat(1000))).is_ok());
    }

    #[test]
    fn a_path_contains_itself_and_what_is_below_it_alone() {
        let namespace = ObjectPath::read("/org/a").expect("good");
        assert!(namespace.contains("/org/a"));
        assert!(namespace.contains("/org/a/b"));
        assert!(!namespace.contains("/org/ab"));
        assert!(!namespace.contains("/org"));
        assert!(ObjectPath::root().contains("/anything"));
    }

    #[test]
    fn a_namespace_may_be_one_element() {
        assert_eq!(super::namespace("com"), Ok(()));
        assert_eq!(super::namespace("com.example-a"), Ok(()));
        assert!(super::namespace("com.").is_err());
        assert!(super::namespace(":1.2").is_err());
        assert!(super::namespace("").is_err());
    }

    /// Technique: partition, both forms of a bus name, a namespace and
    /// every refusal. Oracle: the D-Bus specification's grammar as
    /// `atomos-namespace` holds it once: this reader asks it, and says its
    /// refusal in the words it gives.
    #[test]
    fn a_bus_name_and_a_namespace_are_read_by_the_namespace_crate_s_grammar() {
        let long = "a.".repeat(200);
        for text in [
            ":1.42",
            "org.freedesktop.DBus",
            "com",
            "",
            "org",
            ":1",
            "org..x",
            "org.1x",
            "org.x y",
            ":x",
            long.as_str(),
        ] {
            let read = BusName::read(text);
            let home = atomos_namespace::bus::name(text);
            assert_eq!(read.is_ok(), home.is_ok(), "{text:?}");
            assert_eq!(
                super::namespace(text).is_ok(),
                atomos_namespace::bus::namespace(text).is_ok(),
                "{text:?}"
            );
            if let (Err(Error::Malformed { why, .. }), Err(refusal)) = (read, home) {
                assert_eq!(why, refusal.said(), "{text:?}");
            }
        }
    }

    #[test]
    fn every_kind_says_its_words() {
        let said: Vec<String> = [
            Kind::Bus,
            Kind::Namespace,
            Kind::Interface,
            Kind::Member,
            Kind::Error,
            Kind::ObjectPath,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "bus name",
                "namespace of names",
                "interface name",
                "member name",
                "error name",
                "object path"
            ]
        );
        assert_eq!(
            BusName::read(&"a.".repeat(200))
                .expect_err("long")
                .to_string(),
            "a bus name of 400 bytes is longer than the 255 a name may have"
        );
        assert_eq!(
            ObjectPath::read("").expect_err("empty").to_string(),
            "an empty object path is none"
        );
    }

    /// Verifies: REQ-NAMESPACE-11. Technique: partition, atomos's own
    /// name and one of each standard's. Oracle: specification, the D-Bus
    /// specification's grammar of an interface's and an error's name.
    #[test]
    fn a_name_made_within_a_namespace_is_an_interface_and_an_error_as_written() {
        let mut names = vec![atomos_namespace::name!("Power", "Error", "Failed")];
        // Each standard's namespace, or where it lists its names (GNOME's),
        // the first it lists.
        names.extend(atomos_namespace::Standard::EVERY.map(|standard| {
            let name = standard
                .names()
                .and_then(|listed| listed.first().copied())
                .unwrap_or_else(|| standard.namespace());
            ReverseDomainName::standard(standard, name)
        }));
        for name in names {
            let interface = InterfaceName::from(name);
            let error = ErrorName::coined(name);
            assert_eq!(InterfaceName::read(name.word()), Ok(interface.clone()));
            assert_eq!(ErrorName::read(name.word()), Ok(error.clone()));
            assert!(interface == name && error == name, "{name}");
        }
        let power = InterfaceName::from(atomos_namespace::name!("Power"));
        assert_ne!(power, atomos_namespace::name!("Location"));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-NAMESPACE-11. Technique: property, every name of
        /// the namespace's grammar. Oracle: invariant, a name made within
        /// the namespace reads as the interface and the error it is
        /// written as.
        #[test]
        fn every_name_of_the_namespace_s_grammar_reads_as_written(
            elements in proptest::collection::vec("[A-Za-z_][A-Za-z0-9_]{0,15}", 1..5)
        ) {
            let text = format!("{}.{}", atomos_namespace::REVERSE_DOMAIN, elements.join("."));
            let name = ReverseDomainName::atomos(Box::leak(text.into_boxed_str()));
            prop_assert!(InterfaceName::read(name.word()) == Ok(InterfaceName::from(name)));
            prop_assert!(ErrorName::read(name.word()) == Ok(ErrorName::coined(name)));
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_bus_name_read_is_the_namespace_crate_s_answer(text in "[:a-z0-9._ -]{0,24}") {
            prop_assert!(
                BusName::read(&text).is_ok() == atomos_namespace::bus::name(&text).is_ok()
            );
        }

        #[test]
        fn a_name_read_is_its_text_and_never_a_panic(text in "\\PC{0,40}") {
            for read in [
                BusName::read(&text).map(|name| name.to_string()),
                InterfaceName::read(&text).map(|name| name.to_string()),
                MemberName::read(&text).map(|name| name.to_string()),
                ErrorName::read(&text).map(|name| name.to_string()),
                ObjectPath::read(&text).map(|name| name.to_string()),
            ].into_iter().flatten() {
                prop_assert!(read == text && read.is_ascii());
            }
        }
    }
}
