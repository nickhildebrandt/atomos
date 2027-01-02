// SPDX-License-Identifier: Apache-2.0

//! A handle's path: the object path of one caller's request or session
//! (the XDG Desktop Portal specification, `Request` and `Session`), which
//! the portal makes its object at and the caller computes before it calls,
//! so that it follows the object's signals from the start.
//!
//! **The path** is `<root>/<caller>/<token>`: the root of its kind
//! ([`Kind::root`]), the caller's unique name without its colon and with
//! each dot an underscore (`:1.42` is `1_42`, [`element`]), and the token
//! the caller named in its options ([`Kind::option`]). A token is an
//! element of an object path, `[A-Za-z0-9_]`, at least one character and
//! at most [`TOKEN_LENGTH`] bytes ([`HandleToken::read`]); one that is not
//! is refused. The path names its caller's own unique name, which the bus
//! gives and no client chooses, and no two names make one element: a
//! unique name with an underscore, which a bus may give and atomos's broker
//! and `dbus-daemon` never do, is refused rather than read as another's
//! dot. So [`path`] and [`read`] are one function each way: a path read
//! back names the caller and the token it was made of, and a path made of
//! what was read is the path read.
//!
//! The portal's side -- who holds a handle, how many, and the token it
//! issues a caller that names none ([`HandleToken::numbered`]) -- is
//! `atomos-portal`'s; the client's is [`crate::client`]'s.

use atomos_dbus::names::{self, BusName, ObjectPath};

use crate::{request, session};

/// The longest token, in bytes: the longest name the D-Bus specification
/// allows any of its names, which a token, the name a caller gives its
/// request, is held to too.
pub const TOKEN_LENGTH: usize = 255;

atomos_error::error! {
    /// Why a token, a caller's name or a path makes no handle's path.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The token is empty.
        #[error("the token is empty")]
        Empty,
        /// The token is longer than [`TOKEN_LENGTH`].
        #[error("the token is {length} bytes long, longer than {TOKEN_LENGTH}")]
        Long {
            /// Its length.
            length: usize,
        },
        /// The token holds a character no element of an object path may.
        #[error("the token holds {0:?}, which is no letter, digit or underscore")]
        Character(char),
        /// The caller's unique name makes no element of an object path.
        #[error("the caller's name {0} makes no element of an object path")]
        Unnamed(String),
        /// The path lies below no caller's element of its kind's root.
        #[error("{path} is no path of a caller's handle below {root}")]
        Outside {
            /// The path.
            path: String,
            /// The root it was read below.
            root: &'static str,
        },
        /// The path made is none: the root, the name's element and the token
        /// are elements of a path before, so this names a fault of this
        /// crate's own.
        #[error("the handle's path is none")]
        Path(#[source] names::Error),
    }
}

/// What a handle is: a request's or a session's, each below a root of its
/// own and named by an option of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A request's ([`crate::request`]).
    Request,
    /// A session's ([`crate::session`]).
    Session,
}

impl Kind {
    /// The path every handle of the kind lies below.
    #[must_use]
    pub const fn root(self) -> &'static str {
        match self {
            Self::Request => request::ROOT,
            Self::Session => session::ROOT,
        }
    }

    /// The option of a call's `a{sv}` a caller names its token by.
    #[must_use]
    pub const fn option(self) -> &'static str {
        match self {
            Self::Request => request::TOKEN,
            Self::Session => session::TOKEN,
        }
    }
}

/// A token: an element of an object path that names a caller's handle.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HandleToken(String);

impl HandleToken {
    /// The token `text` is.
    ///
    /// # Errors
    ///
    /// [`Error::Empty`], [`Error::Long`] past [`TOKEN_LENGTH`], and
    /// [`Error::Character`] for a character outside `[A-Za-z0-9_]`.
    pub fn read(text: &str) -> Result<Self, Error> {
        if text.is_empty() {
            return Err(Error::Empty);
        }
        if text.len() > TOKEN_LENGTH {
            return Err(Error::Long { length: text.len() });
        }
        match text
            .chars()
            .find(|character| !(character.is_ascii_alphanumeric() || *character == '_'))
        {
            Some(character) => Err(Error::Character(character)),
            None => Ok(Self(text.to_owned())),
        }
    }

    /// The token counted `number`, `t<number>`: the one form of a token
    /// counted for one caller -- the portal's for a caller that named
    /// none, the client's for each call it makes --, an element of a path
    /// whatever the number.
    #[must_use]
    pub fn numbered(number: u64) -> Self {
        Self(format!("t{number}"))
    }
}

impl std::fmt::Display for HandleToken {
    /// The token as written.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The element of a handle's path that names the caller of the unique
/// name `name`: without its colon, each dot an underscore.
///
/// # Errors
///
/// [`Error::Unnamed`] where it is no unique name as the D-Bus
/// specification's grammar has one, or holds a character but letters,
/// digits and dots: a `-` no element may hold, and an `_` would make the
/// element of another's name, whose dot it stands for.
pub fn element(name: &str) -> Result<String, Error> {
    let unique = BusName::read(name).is_ok_and(|read| read.is_unique());
    match name.strip_prefix(':') {
        Some(rest)
            if unique
                && rest
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || character == '.') =>
        {
            Ok(rest.replace('.', "_"))
        }
        _ => Err(Error::Unnamed(name.to_owned())),
    }
}

/// The path of the handle of `kind` the caller of the unique name `name`
/// names by `token`.
///
/// # Errors
///
/// [`element`]'s for the name.
pub fn path(kind: Kind, name: &str, token: &HandleToken) -> Result<ObjectPath, Error> {
    let element = element(name)?;
    ObjectPath::read(&format!("{}/{element}/{token}", kind.root())).map_err(Error::Path)
}

/// The unique name of the caller and the token `path`, a handle's of
/// `kind`, was made of: [`path`] the other way.
///
/// # Errors
///
/// [`Error::Outside`] for a path that is not two elements below the
/// kind's root, and [`element`]'s and [`HandleToken::read`]'s for what
/// they hold.
pub fn read(kind: Kind, path: &str) -> Result<(String, HandleToken), Error> {
    let outside = || Error::Outside {
        path: path.to_owned(),
        root: kind.root(),
    };
    let (caller, token) = path
        .strip_prefix(kind.root())
        .and_then(|below| below.strip_prefix('/'))
        .and_then(|below| below.split_once('/'))
        .ok_or_else(outside)?;
    let name = format!(":{}", caller.replace('_', "."));
    // The element the name makes is the one read, or the path is none.
    if element(&name)? != caller {
        return Err(outside());
    }
    Ok((name, HandleToken::read(token)?))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, HandleToken, Kind, TOKEN_LENGTH, element, path, read};

    /// Verifies: REQ-PERM-175. Technique: partition, boundary (one byte,
    /// 255 and 256). Oracle: specification -- an element of an object path.
    #[test]
    fn a_token_is_one_to_the_longest_name_s_length_of_letters_digits_and_underscores() {
        for text in ["t", "gtk1", "portal_4711", "A_z0"] {
            assert_eq!(
                HandleToken::read(text).map(|read| read.to_string()),
                Ok(text.to_owned())
            );
        }
        let longest = "x".repeat(TOKEN_LENGTH);
        assert!(HandleToken::read(&longest).is_ok());
        assert_eq!(
            HandleToken::read(&format!("{longest}x")),
            Err(Error::Long {
                length: TOKEN_LENGTH + 1
            })
        );
        assert_eq!(HandleToken::read(""), Err(Error::Empty));
        for (text, character) in [
            ("a-b", '-'),
            ("a.b", '.'),
            ("a/b", '/'),
            ("a b", ' '),
            ("\u{e4}", '\u{e4}'),
        ] {
            assert_eq!(
                HandleToken::read(text),
                Err(Error::Character(character)),
                "{text}"
            );
        }
    }

    /// Verifies: REQ-PERM-174. Technique: boundary (the first count and the
    /// largest). Oracle: specification -- `t<n>`, an element of a path.
    #[test]
    fn a_counted_token_is_t_and_its_number_and_reads_back_as_itself() {
        for number in [1, 42, u64::MAX] {
            let token = HandleToken::numbered(number);
            assert_eq!(token.to_string(), format!("t{number}"));
            assert_eq!(HandleToken::read(&token.to_string()), Ok(token));
        }
    }

    /// Verifies: REQ-PERM-174, REQ-PERM-175. Technique: partition (names
    /// of one and of several dots; a well-known name, a colon alone, an
    /// empty name, one element, an empty element, a dash, an underscore).
    /// Oracle: specification.
    #[test]
    fn a_caller_s_element_is_its_unique_name_without_the_colon_its_dots_underscores() {
        assert_eq!(element(":1.42"), Ok("1_42".to_owned()));
        assert_eq!(element(":1.2.3"), Ok("1_2_3".to_owned()));
        // A dash no element holds; an underscore, whose element would be
        // that of the name with a dot in its place.
        for name in [
            "org.freedesktop.portal.Desktop",
            ":",
            "",
            ":1",
            ":1..2",
            ":1-2.3",
            ":1_2.3",
        ] {
            assert_eq!(
                element(name),
                Err(Error::Unnamed(name.to_owned())),
                "{name}"
            );
        }
    }

    /// Verifies: REQ-PERM-174. Technique: partition (each kind). Oracle:
    /// specification -- `<root>/<caller>/<token>`.
    #[test]
    fn a_handle_s_path_is_its_kind_s_root_its_caller_s_element_and_its_token() {
        let token = HandleToken::read("gtk1").expect("a token");
        assert_eq!(
            path(Kind::Request, ":1.7", &token).map(|path| path.to_string()),
            Ok("/org/freedesktop/portal/desktop/request/1_7/gtk1".to_owned())
        );
        assert_eq!(
            path(Kind::Session, ":1.7", &token).map(|path| path.to_string()),
            Ok("/org/freedesktop/portal/desktop/session/1_7/gtk1".to_owned())
        );
        assert_eq!(
            path(Kind::Request, ":1_7", &token),
            Err(Error::Unnamed(":1_7".to_owned()))
        );
        assert_eq!(Kind::Request.option(), "handle_token");
        assert_eq!(Kind::Session.option(), "session_handle_token");
    }

    /// Verifies: REQ-PERM-174. Technique: partition (another kind's root, a
    /// root alone, one element, three elements, an element no name makes, a
    /// name's dots unescaped, a token no token is). Oracle: specification.
    #[test]
    fn a_path_that_no_caller_s_name_and_token_make_is_read_as_none() {
        let request = "/org/freedesktop/portal/desktop/request";
        for path in [
            "/org/freedesktop/portal/desktop/session/1_7/t1".to_owned(),
            request.to_owned(),
            format!("{request}/"),
            format!("{request}/1_7"),
            format!("{request}x/1_7/t1"),
            format!("{request}/1_7/t1/t2"),
            // A name's dots written as they are: no element a name makes.
            format!("{request}/1.7/t1"),
        ] {
            let refused = read(Kind::Request, &path);
            assert!(
                matches!(refused, Err(Error::Outside { .. } | Error::Character('/'))),
                "{path}: {refused:?}"
            );
        }
        assert_eq!(
            read(Kind::Request, &format!("{request}//t1")),
            Err(Error::Unnamed(":".to_owned()))
        );
        assert_eq!(
            read(Kind::Request, &format!("{request}/1-7/t1")),
            Err(Error::Unnamed(":1-7".to_owned()))
        );
        assert_eq!(
            read(Kind::Request, &format!("{request}/1__7/t1")),
            Err(Error::Unnamed(":1..7".to_owned()))
        );
        assert_eq!(
            read(Kind::Request, &format!("{request}/1_7/")),
            Err(Error::Empty)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-PERM-175. Technique: property over the unique
        /// name's grammar, its boundary of 255 bytes among them. Oracle:
        /// specification -- the D-Bus specification's unique name, a colon
        /// and two or more elements, 255 bytes at most, makes a path's
        /// element where its elements hold letters and digits alone (an
        /// underscore or a hyphen would make two names one element); every
        /// other name is refused.
        #[test]
        fn a_name_makes_an_element_exactly_where_it_is_a_unique_name_of_letters_and_digits(
            name in prop_oneof![
                ":[A-Za-z0-9._-]{0,16}",
                "[A-Za-z0-9.:_-]{0,16}",
                ":[0-9]{1,3}\\.[0-9a-z]{248,254}",
            ],
        ) {
            let plain = |part: &str| {
                !part.is_empty() && part.chars().all(|character| character.is_ascii_alphanumeric())
            };
            let unique = name.len() <= 255
                && name
                    .strip_prefix(':')
                    .is_some_and(|rest| rest.split('.').count() >= 2 && rest.split('.').all(plain));
            prop_assert_eq!(element(&name).is_ok(), unique, "{}", name);
            if let Ok(made) = element(&name) {
                prop_assert_eq!(made, name[1..].replace('.', "_"));
            }
        }

        /// Verifies: REQ-PERM-175. Technique: property over any text.
        /// Oracle: specification -- an element of a path, read back as
        /// itself, or refused.
        #[test]
        fn a_token_read_makes_an_element_of_a_path_and_reads_back_as_itself(
            text in prop_oneof!["[A-Za-z0-9_]{0,300}", "[A-Za-z0-9_.-]{1,20}", "\\PC{0,300}"]
        ) {
            if let Ok(token) = HandleToken::read(&text) {
                let path = format!("/{token}");
                prop_assert!(atomos_dbus::names::ObjectPath::read(&path).is_ok());
                prop_assert_eq!(token.to_string(), text);
            } else {
                let fits = !text.is_empty()
                    && text.len() <= TOKEN_LENGTH
                    && text.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
                prop_assert!(!fits);
            }
        }

        /// Verifies: REQ-PERM-174, REQ-PERM-175. Technique: property, the
        /// partitions of the unique name's and the token's grammars. Oracle:
        /// specification -- the path made and read back is one function
        /// each way, and whatever is refused one way is refused the other.
        #[test]
        fn a_path_made_of_a_name_and_a_token_reads_back_as_them(
            name in prop_oneof![":[0-9]{1,4}(\\.[0-9]{1,6}){1,3}", ":[A-Za-z0-9._-]{0,12}", "[A-Za-z0-9.:_]{0,12}"],
            token in prop_oneof!["[A-Za-z0-9_]{1,20}", "[A-Za-z0-9_/.-]{0,6}"],
            session in any::<bool>(),
        ) {
            let kind = if session { Kind::Session } else { Kind::Request };
            let made = HandleToken::read(&token).and_then(|token| path(kind, &name, &token));
            if let Ok(made) = made {
                let (read_name, read_token) = read(kind, &made).expect("read back");
                prop_assert_eq!(&read_name, &name);
                prop_assert_eq!(read_token.to_string(), token.clone());
                let again = path(kind, &read_name, &read_token).expect("made again");
                prop_assert_eq!(again, made);
            } else {
                let text = format!("{}/{}/{token}", kind.root(), name.trim_start_matches(':').replace('.', "_"));
                prop_assert!(!read(kind, &text).is_ok_and(|(read_name, _)| read_name == name));
            }
        }
    }
}
