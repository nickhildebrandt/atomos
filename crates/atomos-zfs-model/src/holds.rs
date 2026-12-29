// SPDX-License-Identifier: Apache-2.0

//! Follows `zfs`: `include/libzfs_core.h`; read and written anew, no line
//! translated: the answer read as a typed list.
//!
//! A snapshot's holds, as `lzc_get_holds()` (`<libzfs_core.h>`, OpenZFS
//! 2.4.5) answers them: a list by each hold's tag of when it was put, in
//! seconds since the epoch.
//!
//! A hold keeps a snapshot from being destroyed while it stands: the hub
//! holds the newest of each dataset it received, so that its thinning
//! never takes what the next incremental starts from, and a sender holds
//! what it sends while it sends it.

use crate::answer::Unread;
use crate::nvlist::{NvList, Value};

/// A hold on a snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hold {
    /// Its tag.
    pub tag: String,
    /// When it was put, in seconds since the epoch.
    pub since: u64,
}

/// The holds `answer` holds, by their tags.
///
/// # Errors
///
/// [`Unread::Kind`] for a hold whose time is not a number.
pub fn read(answer: &NvList) -> Result<Vec<Hold>, Unread> {
    let mut holds = answer
        .pairs()
        .iter()
        .map(|(tag, since)| match since {
            Value::Uint64(since) => Ok(Hold {
                tag: tag.clone(),
                since: *since,
            }),
            _ => Err(Unread::Kind {
                what: "a snapshot's holds",
                name: tag.clone(),
            }),
        })
        .collect::<Result<Vec<_>, _>>()?;
    holds.sort_by(|a, b| a.tag.cmp(&b.tag));
    Ok(holds)
}

#[cfg(test)]
mod tests {
    use super::{Hold, read};
    use crate::answer::Unread;
    use crate::nvlist::{NvList, Value};

    /// Verifies: REQ-ZFS-14. Technique: partition. Oracle: specification.
    ///
    /// `lzc_get_holds()`'s answer as its header documents it: none, some by
    /// their tags, and a time of another kind refused.
    #[test]
    fn holds_are_read_by_their_tags_with_when_each_was_put() {
        assert_eq!(read(&NvList::new()), Ok(Vec::new()));
        let answer = NvList::new()
            .with("atomos-send-9", Value::Uint64(20))
            .with("atomos-newest", Value::Uint64(10));
        assert_eq!(
            read(&answer),
            Ok(vec![
                Hold {
                    tag: "atomos-newest".to_owned(),
                    since: 10
                },
                Hold {
                    tag: "atomos-send-9".to_owned(),
                    since: 20
                },
            ])
        );
        assert_eq!(
            read(&NvList::new().with("t", Value::Int32(1))),
            Err(Unread::Kind {
                what: "a snapshot's holds",
                name: "t".to_owned()
            })
        );
    }
}
