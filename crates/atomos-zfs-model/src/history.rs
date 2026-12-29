// SPDX-License-Identifier: Apache-2.0

//! Follows `zfs`: `include/libzfs.h`, `include/sys/fs/zfs.h`; read and
//! written anew, no line translated: the history read as typed records.
//!
//! A pool's history, as `zpool_get_history()` (`<libzfs.h>`, OpenZFS
//! 2.4.5) answers it: a list holding the array `history record`, each
//! record a list of what was done to the pool -- a command, an event of
//! ZFS's own, or an ioctl -- with when, where and by whom. Read here as
//! typed records, so that whatever shows a pool's history reads it from
//! the library, never from the text `zpool history` prints.

use crate::nvlist::NvList;

/// `ZPOOL_HIST_RECORD`, `<sys/fs/zfs.h>`.
pub const RECORD: &str = "history record";

/// `ZPOOL_HIST_TIME`: seconds since the epoch.
pub const TIME: &str = "history time";

/// `ZPOOL_HIST_CMD`: the command line of a command logged by `zpool` or
/// `zfs`.
pub const COMMAND: &str = "history command";

/// `ZPOOL_HIST_WHO`: the user ID it ran as.
pub const WHO: &str = "history who";

/// `ZPOOL_HIST_HOST`: the host it ran on.
pub const HOST: &str = "history hostname";

/// `ZPOOL_HIST_TXG`: the transaction group of an event of ZFS's own.
pub const TXG: &str = "history txg";

/// `ZPOOL_HIST_INT_STR`: what an event of ZFS's own says.
pub const INTERNAL_TEXT: &str = "history internal str";

/// `ZPOOL_HIST_INT_NAME`: an event of ZFS's own, by its name.
pub const INTERNAL_NAME: &str = "internal_name";

/// `ZPOOL_HIST_IOCTL`: the ioctl a record logs.
pub const IOCTL: &str = "ioctl";

/// `ZPOOL_HIST_DSNAME`: the dataset an event concerns.
pub const DATASET: &str = "dsname";

/// A record of a pool's history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// When, in seconds since the epoch, where the record says it.
    pub time: Option<u64>,
    /// What was done.
    pub what: Done,
    /// The host it was done on, where the record says it.
    pub host: Option<String>,
    /// The user ID it was done as, where the record says it.
    pub who: Option<u64>,
}

/// What a record says was done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Done {
    /// A command, by its command line.
    Command(String),
    /// An event of ZFS's own: its name, the dataset it concerns, what it
    /// says, in its transaction group.
    Internal {
        /// Its name: `create`, `snapshot`, `set`, ...
        name: String,
        /// The dataset it concerns, where it concerns one.
        dataset: Option<String>,
        /// What it says.
        text: String,
        /// Its transaction group.
        txg: Option<u64>,
    },
    /// An ioctl, by its name.
    Ioctl(String),
    /// A record of none of these kinds: what it holds, by name.
    Other(Vec<String>),
}

/// The records `history` holds, as `zpool_get_history()` answers them, in
/// their order; none where it holds no array of records.
#[must_use]
pub fn records(history: &NvList) -> Vec<Record> {
    history
        .nvlists(RECORD)
        .unwrap_or_default()
        .iter()
        .map(record)
        .collect()
}

/// The record `list` is.
fn record(list: &NvList) -> Record {
    let what = if let Some(command) = list.string(COMMAND) {
        Done::Command(command.to_owned())
    } else if let Some(name) = list.string(INTERNAL_NAME) {
        Done::Internal {
            name: name.to_owned(),
            dataset: list.string(DATASET).map(str::to_owned),
            text: list.string(INTERNAL_TEXT).unwrap_or_default().to_owned(),
            txg: list.uint64(TXG),
        }
    } else if let Some(ioctl) = list.string(IOCTL) {
        Done::Ioctl(ioctl.to_owned())
    } else {
        Done::Other(list.pairs().iter().map(|(name, _)| name.clone()).collect())
    };
    Record {
        time: list.uint64(TIME),
        what,
        host: list.string(HOST).map(str::to_owned),
        who: list.uint64(WHO),
    }
}

#[cfg(test)]
mod tests {
    use super::{Done, Record, records};
    use crate::nvlist::{NvList, Value};

    /// Verifies: REQ-ZFS-4. Technique: equivalence partitioning of the
    /// four kinds of record. Oracle: specification (`zpool_get_history`
    /// and the `ZPOOL_HIST_*` names of `<sys/fs/zfs.h>`, OpenZFS 2.4.5).
    #[test]
    fn each_kind_of_record_is_read_with_when_where_and_by_whom() {
        let text = |text: &str| Value::String(text.to_owned());
        let history = NvList::new().with(
            "history record",
            Value::NvListArray(vec![
                NvList::new()
                    .with("history time", Value::Uint64(10))
                    .with("history command", text("zpool create data /dev/vdb1"))
                    .with("history who", Value::Uint64(0))
                    .with("history hostname", text("node")),
                NvList::new()
                    .with("internal_name", text("snapshot"))
                    .with("dsname", text("data/home@a"))
                    .with("history internal str", text(""))
                    .with("history txg", Value::Uint64(7)),
                NvList::new().with("ioctl", text("load-key")),
                NvList::new().with("history time", Value::Uint64(11)),
            ]),
        );
        assert_eq!(
            records(&history),
            vec![
                Record {
                    time: Some(10),
                    what: Done::Command("zpool create data /dev/vdb1".to_owned()),
                    host: Some("node".to_owned()),
                    who: Some(0),
                },
                Record {
                    time: None,
                    what: Done::Internal {
                        name: "snapshot".to_owned(),
                        dataset: Some("data/home@a".to_owned()),
                        text: String::new(),
                        txg: Some(7),
                    },
                    host: None,
                    who: None,
                },
                Record {
                    time: None,
                    what: Done::Ioctl("load-key".to_owned()),
                    host: None,
                    who: None,
                },
                Record {
                    time: Some(11),
                    what: Done::Other(vec!["history time".to_owned()]),
                    host: None,
                    who: None,
                },
            ]
        );
        assert_eq!(records(&NvList::new()), Vec::new());
    }
}
