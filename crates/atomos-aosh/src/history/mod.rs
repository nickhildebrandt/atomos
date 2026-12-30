// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29: the module is
// split by what it holds (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/history/mod.rs`; the history module split into a
//! store, an item and a search, and the module documented.
//!
//! The history of commands, shared by every session of one person:
//!
//! 1. Its file is only appended to: what is written is never changed.
//! 2. The file is rewritten ("vacuumed") now and then: read, the oldest
//!    items dropped down to the most that are kept, each command kept once,
//!    and the new file moved into place by `rename`.
//! 3. The file is read whole into memory, and an item decoded from it only
//!    where it is asked for, by its offset.
//! 4. A session reads and writes the file under a lock (`crate::fs`):
//!    `flock`, or where that is missing a check for races that tries again.
//!
//! The modules: `store`, a history and its operations; `item`, one item;
//! `search`, a search through a history; `file`, the file loaded; and
//! `yaml_backend`, the format of an item in it.

mod file;
mod item;
mod search;
mod store;
mod yaml_backend;

pub use item::{HistoryItem, PersistenceMode};
pub use search::{HistorySearch, SearchDirection, SearchFlags, SearchType};
pub use store::{
    History, HistoryId, MemoryHistoryId, VACUUM_FREQUENCY, all_paths_are_valid,
    expand_and_detect_paths, history_id, history_id_from_var, in_private_mode, save_all,
    start_private_mode,
};
