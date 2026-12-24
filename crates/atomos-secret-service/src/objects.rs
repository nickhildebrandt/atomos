// SPDX-License-Identifier: Apache-2.0

//! The objects the provider serves, by their paths: the service, its
//! collections -- by id or by an alias -- their items, the transfer
//! sessions, and the Secret portal's back end. The paths are the ones
//! gnome-keyring serves, which clients have been written against
//! (libsecret stores into `/org/freedesktop/secrets/aliases/default`
//! without asking which collection it names).

use crate::store::path_name;

/// The service's path.
pub const SERVICE: &str = "/org/freedesktop/secrets";

/// Where the collections are.
const COLLECTIONS: &str = "/org/freedesktop/secrets/collection/";

/// Where the aliases are.
const ALIASES: &str = "/org/freedesktop/secrets/aliases/";

/// Where the sessions are.
const SESSIONS: &str = "/org/freedesktop/secrets/session/";

/// The path every portal back end serves.
pub const PORTAL: &str = "/org/freedesktop/portal/desktop";

/// The path that names no object: a prompt that is not needed, an alias
/// that names nothing.
pub const NOTHING: &str = "/";

/// One object, by its path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Object {
    /// The service.
    Service,
    /// A collection, by its id.
    Collection(String),
    /// A collection, by an alias.
    Alias(String),
    /// An item of a collection, by its number.
    Item {
        /// The collection's id.
        collection: String,
        /// The item's number.
        number: u32,
    },
    /// A transfer session.
    Session(u32),
    /// The Secret portal's back end.
    Portal,
}

impl Object {
    /// The object `path` names, where it names one of the kinds the
    /// provider serves: whether it is there is the store's to say.
    #[must_use]
    pub fn read(path: &str) -> Option<Self> {
        match path {
            SERVICE => return Some(Self::Service),
            PORTAL => return Some(Self::Portal),
            _ => {}
        }
        if let Some(rest) = path.strip_prefix(COLLECTIONS) {
            return match rest.split_once('/') {
                None => path_name(rest).then(|| Self::Collection(rest.to_owned())),
                Some((collection, number)) => {
                    let number = item_number(number)?;
                    path_name(collection).then(|| Self::Item {
                        collection: collection.to_owned(),
                        number,
                    })
                }
            };
        }
        if let Some(alias) = path.strip_prefix(ALIASES) {
            return path_name(alias).then(|| Self::Alias(alias.to_owned()));
        }
        path.strip_prefix(SESSIONS)
            .and_then(item_number)
            .map(Self::Session)
    }

    /// Its path.
    #[must_use]
    pub fn path(&self) -> String {
        match self {
            Self::Service => SERVICE.to_owned(),
            Self::Portal => PORTAL.to_owned(),
            Self::Collection(id) => format!("{COLLECTIONS}{id}"),
            Self::Alias(alias) => format!("{ALIASES}{alias}"),
            Self::Item { collection, number } => format!("{COLLECTIONS}{collection}/{number}"),
            Self::Session(number) => format!("{SESSIONS}{number}"),
        }
    }
}

/// A number as a path writes it: decimal, from 1, with no leading zero.
fn item_number(text: &str) -> Option<u32> {
    let number: u32 = text.parse().ok()?;
    (number > 0 && number.to_string() == text).then_some(number)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert_eq, proptest};

    use super::Object;

    #[test]
    fn every_kind_of_object_is_read_from_its_path_and_written_back() {
        for (path, object) in [
            ("/org/freedesktop/secrets", Object::Service),
            ("/org/freedesktop/portal/desktop", Object::Portal),
            (
                "/org/freedesktop/secrets/collection/login",
                Object::Collection("login".to_owned()),
            ),
            (
                "/org/freedesktop/secrets/aliases/default",
                Object::Alias("default".to_owned()),
            ),
            (
                "/org/freedesktop/secrets/collection/login/12",
                Object::Item {
                    collection: "login".to_owned(),
                    number: 12,
                },
            ),
            ("/org/freedesktop/secrets/session/3", Object::Session(3)),
        ] {
            assert_eq!(Object::read(path), Some(object.clone()), "{path}");
            assert_eq!(object.path(), path);
        }
    }

    #[test]
    fn a_path_of_no_object_the_provider_serves_names_none() {
        for path in [
            "/",
            "/org/freedesktop",
            "/org/freedesktop/secrets/",
            "/org/freedesktop/secrets/collection/",
            "/org/freedesktop/secrets/collection/a-b",
            "/org/freedesktop/secrets/collection/login/0",
            "/org/freedesktop/secrets/collection/login/01",
            "/org/freedesktop/secrets/collection/login/x",
            "/org/freedesktop/secrets/collection/login/1/2",
            "/org/freedesktop/secrets/collection/a-b/1",
            "/org/freedesktop/secrets/aliases/",
            "/org/freedesktop/secrets/aliases/a/b",
            "/org/freedesktop/secrets/session/s1",
            "/org/freedesktop/secrets/session/0",
            "/org/freedesktop/secrets/session/4294967296",
        ] {
            assert_eq!(Object::read(path), None, "{path}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever a path says, what is read of it is written as that
        /// very path, or it names nothing.
        #[test]
        fn any_path_reads_as_itself_or_as_nothing(path in "/org/freedesktop/(secrets|portal)(/(collection|aliases|session|desktop)(/[a-z0-9_]{0,4}(/[0-9]{0,3})?)?)?") {
            if let Some(object) = Object::read(&path) {
                prop_assert_eq!(object.path(), path);
            }
        }
    }
}
