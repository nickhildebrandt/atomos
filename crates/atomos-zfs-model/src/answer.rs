// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! What every reader of a list ZFS answers shares: why an answer was not
//! read, and the form a property's value comes in -- here a dataset's user
//! properties, as `zfs_get_user_props()` answers them.
//!
//! A reader of an answer refuses what is not of the form OpenZFS 2.4.5
//! answers in, naming what it lacked, and never panics (held by the fuzz
//! target `read_nvlist`, which hands it every list it reads).

use crate::nvlist::{NvList, Value};

/// `ZPROP_VALUE`, `<sys/fs/zfs.h>`: the name a property's value is under
/// in the list ZFS answers for it.
pub const VALUE: &str = "value";

/// Why an answer of ZFS's was not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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

#[cfg(test)]
mod tests {
    use super::{Unread, user_properties};
    use crate::nvlist::{NvList, Value};

    /// Verifies: REQ-ZFS-20. Technique: partition. Oracle: specification.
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
