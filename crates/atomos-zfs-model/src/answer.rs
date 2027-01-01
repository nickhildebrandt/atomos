// SPDX-License-Identifier: Apache-2.0

//! What every reader of a list ZFS answers shares: why an answer was not
//! read, the form a property's value comes in, and the list of failures a
//! batch call answers beside its error.
//!
//! A reader of an answer refuses what is not of the form OpenZFS 2.4.5
//! answers in, naming what it lacked, and never panics (held by the fuzz
//! targets `read_zfs_answers` and `read_nvlist`, which hands it every list
//! it reads).

use crate::nvlist::{NvList, Value};

/// `ZPROP_VALUE`, `<sys/fs/zfs.h>`: the name a property's value is under
/// in the list ZFS answers for it.
pub const VALUE: &str = "value";

atomos_error::error! {
    /// Why an answer of ZFS's was not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unread {
        /// It lacks what an answer of its kind holds.
        #[error("{what} lacks {name}")]
        Missing {
            /// What was read.
            what: &'static str,
            /// What it lacks.
            name: String,
        },
        /// It holds a pair of another kind than ZFS answers it as.
        #[error("{what} holds {name} as another kind than ZFS answers it")]
        Kind {
            /// What was read.
            what: &'static str,
            /// The pair.
            name: String,
        },
    }
}

/// The number under `name` in `list`, of `what`, where ZFS answers a
/// property as a list of its value: `{name: {value: <uint64>}}`
/// (`dsl_prop_nvlist_add_uint64()`, `module/zfs/dsl_prop.c`).
///
/// # Errors
///
/// [`Unread`] where it is missing or not such a number.
pub(crate) fn property(list: &NvList, name: &str, what: &'static str) -> Result<u64, Unread> {
    match list.get(name) {
        None => Err(Unread::Missing {
            what,
            name: name.to_owned(),
        }),
        Some(Value::NvList(property)) => match property.get(VALUE) {
            Some(Value::Uint64(value)) => Ok(*value),
            None => Err(Unread::Missing {
                what,
                name: format!("{name}'s {VALUE}"),
            }),
            Some(_) => Err(Unread::Kind {
                what,
                name: format!("{name}'s {VALUE}"),
            }),
        },
        Some(_) => Err(Unread::Kind {
            what,
            name: name.to_owned(),
        }),
    }
}

/// A part of a batch call that failed: the name it was asked for, and the
/// error number the kernel answered for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// What was asked: a snapshot's or a bookmark's name.
    pub name: String,
    /// The kernel's error number for it.
    pub code: i32,
}

/// The failures of a batch call, as `lzc_snapshot()`, `lzc_hold()` and
/// their kin answer them in their `errlist` (`<libzfs_core.h>`): each
/// name that failed, with its error number as a 32-bit integer.
///
/// # Errors
///
/// [`Unread::Kind`] for a pair that is no such number.
pub fn failures(answer: &NvList) -> Result<Vec<Failure>, Unread> {
    answer
        .pairs()
        .iter()
        .map(|(name, value)| match value {
            Value::Int32(code) => Ok(Failure {
                name: name.clone(),
                code: *code,
            }),
            _ => Err(Unread::Kind {
                what: "a list of failures",
                name: name.clone(),
            }),
        })
        .collect()
}

/// The user properties `answer` holds, as `zfs_get_user_props()`
/// (`<libzfs.h>`) answers them -- a list by each property's name of its
/// `value`, a string, beside where it comes from -- each with its value,
/// sorted by name.
///
/// # Errors
///
/// [`Unread`] for a property that is no list, or whose value is missing or
/// no string.
pub fn user_properties(answer: &NvList) -> Result<Vec<(String, String)>, Unread> {
    const WHAT: &str = "a dataset's user properties";
    let unread = |name: &str| Unread::Kind {
        what: WHAT,
        name: name.to_owned(),
    };
    let mut read = answer
        .pairs()
        .iter()
        .map(|(name, property)| match property {
            Value::NvList(property) => match property.get(VALUE) {
                Some(Value::String(value)) => Ok((name.clone(), value.clone())),
                None => Err(Unread::Missing {
                    what: WHAT,
                    name: format!("{name}'s {VALUE}"),
                }),
                Some(_) => Err(unread(name)),
            },
            _ => Err(unread(name)),
        })
        .collect::<Result<Vec<_>, _>>()?;
    read.sort();
    Ok(read)
}

/// The names of the properties `answer` holds, as `zfs_get_recvd_props()`
/// (`<libzfs.h>`) answers what a dataset received -- a list by each
/// property's name, native or a user's, of its value beside where it
/// comes from -- sorted.
///
/// # Errors
///
/// [`Unread`] for a property that is no list.
pub fn received(answer: &NvList) -> Result<Vec<String>, Unread> {
    let mut read = answer
        .pairs()
        .iter()
        .map(|(name, property)| match property {
            Value::NvList(_) => Ok(name.clone()),
            _ => Err(Unread::Kind {
                what: "a dataset's received properties",
                name: name.clone(),
            }),
        })
        .collect::<Result<Vec<_>, _>>()?;
    read.sort();
    Ok(read)
}

#[cfg(test)]
mod tests {
    use super::{Failure, Unread, failures, property, received, user_properties};
    use crate::nvlist::{NvList, Value};

    /// Verifies: REQ-ZFS-13. Technique: partition. Oracle: specification.
    ///
    /// A property's value as `dsl_prop_nvlist_add_uint64()` answers it, and
    /// each way it is not: missing, its value missing, either of another
    /// kind.
    #[test]
    fn a_property_is_read_as_its_value_or_refused_by_what_it_lacks() {
        let answer = NvList::new()
            .with(
                "guid",
                Value::NvList(NvList::new().with("value", Value::Uint64(7))),
            )
            .with("bare", Value::Uint64(7))
            .with("empty", Value::NvList(NvList::new()))
            .with(
                "text",
                Value::NvList(NvList::new().with("value", Value::String("7".to_owned()))),
            );
        assert_eq!(property(&answer, "guid", "a bookmark"), Ok(7));
        assert_eq!(
            property(&answer, "none", "a bookmark"),
            Err(Unread::Missing {
                what: "a bookmark",
                name: "none".to_owned()
            })
        );
        assert_eq!(
            property(&answer, "bare", "a bookmark"),
            Err(Unread::Kind {
                what: "a bookmark",
                name: "bare".to_owned()
            })
        );
        assert!(
            matches!(property(&answer, "empty", "a bookmark"), Err(Unread::Missing { name, .. }) if name == "empty's value")
        );
        assert!(
            matches!(property(&answer, "text", "a bookmark"), Err(Unread::Kind { name, .. }) if name == "text's value")
        );
    }

    /// Verifies: REQ-ZFS-13. Technique: partition. Oracle: specification.
    ///
    /// An `errlist` as `<libzfs_core.h>` documents it: a name and its
    /// error number; none is no failure; another kind is refused.
    #[test]
    fn a_batch_s_failures_are_read_by_name_and_error_number() {
        assert_eq!(failures(&NvList::new()), Ok(Vec::new()));
        assert_eq!(
            failures(&NvList::new().with("data/srv@s", Value::Int32(16))),
            Ok(vec![Failure {
                name: "data/srv@s".to_owned(),
                code: 16
            }])
        );
        assert!(failures(&NvList::new().with("data/srv@s", Value::Uint64(16))).is_err());
        assert_eq!(
            Unread::Kind {
                what: "a list of failures",
                name: "x".to_owned()
            }
            .to_string(),
            "a list of failures holds x as another kind than ZFS answers it"
        );
    }

    /// Verifies: REQ-ZFS-13. Technique: partition. Oracle:
    /// specification.
    ///
    /// `zfs_get_recvd_props()`'s answer, as `dsl_prop_get_all_impl()`
    /// (`module/zfs/dsl_prop.c`) writes it: none; each property's name,
    /// native and a user's alike, sorted, whatever its value's kind; a
    /// property that is no list refused by its name.
    #[test]
    fn received_properties_are_read_by_name_whatever_their_values() {
        let property = |value: Value| {
            Value::NvList(
                NvList::new()
                    .with("value", value)
                    .with("source", Value::String("$recvd".to_owned())),
            )
        };
        assert_eq!(received(&NvList::new()), Ok(Vec::new()));
        let answer = NvList::new()
            .with("volmode", property(Value::Uint64(1)))
            .with("atomos:moment", property(Value::String("m".to_owned())))
            .with("encryption", property(Value::Uint64(8)));
        assert_eq!(
            received(&answer),
            Ok(vec![
                "atomos:moment".to_owned(),
                "encryption".to_owned(),
                "volmode".to_owned()
            ])
        );
        assert!(matches!(
            received(&NvList::new().with("mountpoint", Value::String("/".to_owned()))),
            Err(Unread::Kind { name, what }) if name == "mountpoint" && what == "a dataset's received properties"
        ));
    }

    /// Verifies: REQ-ZFS-20, REQ-ZFS-13. Technique: partition. Oracle:
    /// specification.
    ///
    /// `zfs_get_user_props()`'s answer: none; each property's value, sorted
    /// by name, its source beside it ignored; a property that is no list, a
    /// value missing and a value of another kind refused by the property.
    #[test]
    fn user_properties_are_read_by_name_with_their_values() {
        let property = |value: Value| {
            Value::NvList(
                NvList::new()
                    .with("value", value)
                    .with("source", Value::String("data/srv".to_owned())),
            )
        };
        assert_eq!(user_properties(&NvList::new()), Ok(Vec::new()));
        let answer = NvList::new()
            .with(
                "atomos:generation",
                property(Value::String("0.2".to_owned())),
            )
            .with("atomos:early-key", property(Value::String("k".to_owned())));
        assert_eq!(
            user_properties(&answer),
            Ok(vec![
                ("atomos:early-key".to_owned(), "k".to_owned()),
                ("atomos:generation".to_owned(), "0.2".to_owned())
            ])
        );
        assert!(matches!(
            user_properties(&NvList::new().with("a:b", Value::Uint64(1))),
            Err(Unread::Kind { name, .. }) if name == "a:b"
        ));
        assert!(matches!(
            user_properties(&NvList::new().with("a:b", Value::NvList(NvList::new()))),
            Err(Unread::Missing { name, .. }) if name == "a:b's value"
        ));
        assert!(matches!(
            user_properties(&NvList::new().with("a:b", property(Value::Uint64(1)))),
            Err(Unread::Kind { name, .. }) if name == "a:b"
        ));
        assert_eq!(
            Unread::Missing {
                what: "a dataset's user properties",
                name: "a:b's value".to_owned()
            }
            .to_string(),
            "a dataset's user properties lacks a:b's value"
        );
    }
}
