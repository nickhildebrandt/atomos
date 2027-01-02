// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/history/history.rs`; the item's types in a module
//! of their own and its items documented.
//!
//! One item of the history: a command's text, when it was first and last
//! added, the paths it named, and whether it is written to the file. A
//! module of its own because the store, the search and the file's format
//! all hold items.

use std::borrow::Cow;
use std::time::SystemTime;

use atomos_aosh_wcstringutil::subsequence_in_string;
use atomos_aosh_widestring::{ANY_STRING, subslice_position};

use super::search::SearchType;
use crate::parse_util::unescape_wildcards;
use crate::prelude::*;
use crate::wildcard::wildcard_match;

/// Where a history item is kept: what decides whether it reaches the file.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PersistenceMode {
    /// Kept, and written to the file.
    Disk,
    /// Kept in this session's memory alone, never written.
    Memory,
    /// Kept until the next item is added, never written: a command that
    /// begins with a space (fish's `fish_should_add_to_history`).
    Ephemeral,
}

/// When an item was added: first, and most recently.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Timestamps {
    /// When the command was last added.
    pub(super) last_added: SystemTime,
    /// When the command was first added.
    pub(super) first_added: SystemTime,
}

impl Timestamps {
    /// Takes `newer`'s last addition where it is later than this one's.
    pub(super) fn update_last_added(&mut self, newer: &Timestamps) {
        self.last_added = self.last_added.max(newer.last_added);
    }
}

/// One command of the history, as the history search, `$history` and the
/// autosuggestion read it.
#[derive(Debug, Clone)]
pub struct HistoryItem {
    /// The command's text.
    pub(super) contents: WString,
    /// When it was added.
    pub(super) timestamps: Timestamps,
    /// The arguments that named an existing file when it was added: the
    /// command is suggested only while they still do.
    pub(super) required_paths: Vec<WString>,
    /// Where it is kept.
    pub(super) persist_mode: PersistenceMode,
}

impl HistoryItem {
    /// An item of the command `contents`, added at `timestamps`, kept as
    /// `persist_mode` says.
    pub(super) fn new(
        contents: WString,
        timestamps: Timestamps,
        persist_mode: PersistenceMode,
    ) -> Self {
        Self {
            contents,
            timestamps,
            required_paths: vec![],
            persist_mode,
        }
    }

    /// The command's text.
    #[must_use]
    pub fn str(&self) -> &wstr {
        &self.contents
    }

    /// Whether the command's text is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.contents.is_empty()
    }

    /// Whether the command matches `term` by `search_type`; `term` is
    /// lower case already where the search ignores case.
    pub(super) fn matches_search(
        &self,
        term: &wstr,
        search_type: SearchType,
        case_sensitive: bool,
    ) -> bool {
        let content = if case_sensitive {
            Cow::Borrowed(&self.contents)
        } else {
            Cow::Owned(self.contents.to_lowercase())
        };
        match search_type {
            SearchType::Exact => term == *content,
            SearchType::Contains => {
                subslice_position(content.as_slice(), term.as_slice()).is_some()
            }
            SearchType::Prefix => content.as_slice().starts_with(term.as_slice()),
            SearchType::LinePrefix => content
                .as_char_slice()
                .split(|&character| character == '\n')
                .any(|line| line.starts_with(term.as_char_slice())),
            SearchType::ContainsGlob => {
                let mut pattern = unescape_wildcards(term);
                if !pattern.starts_with(ANY_STRING) {
                    pattern.insert(0, ANY_STRING);
                }
                if !pattern.ends_with(ANY_STRING) {
                    pattern.push(ANY_STRING);
                }
                wildcard_match(content.as_ref(), &pattern, false)
            }
            SearchType::PrefixGlob => {
                let mut pattern = unescape_wildcards(term);
                if !pattern.ends_with(ANY_STRING) {
                    pattern.push(ANY_STRING);
                }
                wildcard_match(content.as_ref(), &pattern, false)
            }
            SearchType::ContainsSubsequence => subsequence_in_string(term, &content),
        }
    }

    /// When the command was last added.
    #[must_use]
    pub fn last_added_timestamp(&self) -> SystemTime {
        self.timestamps.last_added
    }

    /// When the command was first added.
    #[must_use]
    pub fn first_added_timestamp(&self) -> SystemTime {
        self.timestamps.first_added
    }

    /// Whether the item is written to the file.
    #[must_use]
    pub fn should_write_to_disk(&self) -> bool {
        self.persist_mode == PersistenceMode::Disk
    }

    /// The arguments that named an existing file when the command was
    /// added, which the autosuggestion checks before it suggests it.
    #[must_use]
    pub fn get_required_paths(&self) -> &[WString] {
        &self.required_paths
    }

    /// Sets the arguments that named an existing file.
    pub(super) fn set_required_paths(&mut self, paths: Vec<WString>) {
        self.required_paths = paths;
    }

    /// Merges `item` into this one where both are one command kept alike:
    /// the later last addition and the longer list of paths stay. Hands
    /// `item` back where they differ.
    pub(super) fn merge(&mut self, item: HistoryItem) -> Result<(), HistoryItem> {
        if self.contents != item.contents || self.persist_mode != item.persist_mode {
            return Err(item);
        }
        self.timestamps.update_last_added(&item.timestamps);
        if self.required_paths.len() < item.required_paths.len() {
            self.required_paths = item.required_paths;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::{HistoryItem, PersistenceMode, Timestamps};
    use crate::prelude::*;

    /// The moment `second` seconds after the epoch.
    fn at(second: u64) -> std::time::SystemTime {
        UNIX_EPOCH + Duration::from_secs(second)
    }

    /// An item of `text`, added at `second` after the epoch.
    fn item(text: &str, second: u64, mode: PersistenceMode) -> HistoryItem {
        HistoryItem::new(
            WString::from(text),
            Timestamps {
                last_added: at(second),
                first_added: at(second),
            },
            mode,
        )
    }

    mod matching {
        use super::{PersistenceMode, item};
        use crate::history::SearchType;
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-307. Technique: decision-table. Oracle: fish 4.10.0's
        /// `doc_src/cmds/history.rst` (`--exact`, `--contains`, `--prefix`) and, for the line
        /// editor's types, fish 4.10.0's own test `test_history`.
        #[test]
        fn each_search_type_matches_as_history_rst_describes_it() {
            let command = item("git commit\nls -la", 1, PersistenceMode::Disk);
            for (term, search_type, matches) in [
                ("git commit\nls -la", SearchType::Exact, true),
                ("git commit", SearchType::Exact, false),
                ("commit", SearchType::Contains, true),
                ("absent", SearchType::Contains, false),
                ("git", SearchType::Prefix, true),
                ("commit", SearchType::Prefix, false),
                ("ls", SearchType::LinePrefix, true),
                ("la", SearchType::LinePrefix, false),
                ("c*t", SearchType::ContainsGlob, true),
                ("*commit*", SearchType::ContainsGlob, true),
                ("x*y", SearchType::ContainsGlob, false),
                ("gi*", SearchType::PrefixGlob, true),
                ("c*t", SearchType::PrefixGlob, false),
                ("gtcmt", SearchType::ContainsSubsequence, true),
                ("zz", SearchType::ContainsSubsequence, false),
            ] {
                assert_eq!(
                    command.matches_search(&WString::from(term), search_type, true),
                    matches,
                    "{term:?} by {search_type:?}"
                );
            }
        }

        /// Verifies: REQ-SHELL-432. Technique: partition. Oracle: fish 4.10.0's
        /// `doc_src/cmds/history.rst` (`--case-sensitive`; the default ignores case).
        #[test]
        fn a_search_that_ignores_case_compares_the_lower_case_command() {
            let command = item("Git Commit", 1, PersistenceMode::Disk);
            assert!(command.matches_search(L!("git commit"), SearchType::Exact, false));
            assert!(!command.matches_search(L!("git commit"), SearchType::Exact, true));
        }
    }

    mod merging {
        use super::{PersistenceMode, at, item};
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-305. Technique: partition. Oracle: an invariant: a merged item keeps
        /// the earliest first addition, the latest last addition and the longer list of paths.
        #[test]
        fn one_command_kept_alike_merges_with_the_later_time_and_more_paths() {
            let mut older = item("make", 1, PersistenceMode::Disk);
            let mut newer = item("make", 5, PersistenceMode::Disk);
            newer.set_required_paths(vec![WString::from("Makefile")]);
            assert!(older.merge(newer).is_ok());
            assert_eq!(older.last_added_timestamp(), at(5));
            assert_eq!(older.first_added_timestamp(), at(1));
            assert_eq!(older.get_required_paths(), [WString::from("Makefile")]);

            // An earlier addition and fewer paths change nothing.
            let earlier = item("make", 0, PersistenceMode::Disk);
            assert!(older.merge(earlier).is_ok());
            assert_eq!(older.last_added_timestamp(), at(5));
            assert_eq!(older.get_required_paths(), [WString::from("Makefile")]);
        }

        /// Verifies: REQ-SHELL-305. Technique: partition. Oracle: an invariant: only items of one
        /// command kept alike merge.
        #[test]
        fn other_commands_or_other_keeping_do_not_merge() {
            let mut kept = item("make", 1, PersistenceMode::Disk);
            let other = kept.merge(item("make all", 2, PersistenceMode::Disk));
            assert_eq!(other.unwrap_err().str(), "make all");
            let memory = kept.merge(item("make", 2, PersistenceMode::Memory));
            assert!(!memory.unwrap_err().should_write_to_disk());
            assert_eq!(kept.last_added_timestamp(), at(1));
        }

        /// Verifies: REQ-SHELL-309. Technique: partition. Oracle: fish 4.10.0's
        /// `doc_src/cmds/fish_should_add_to_history.rst` and an invariant: an ephemeral item or one
        /// kept in memory alone is never written.
        #[test]
        fn only_an_item_kept_on_disk_is_written() {
            assert!(item("a", 1, PersistenceMode::Disk).should_write_to_disk());
            assert!(!item("a", 1, PersistenceMode::Memory).should_write_to_disk());
            assert!(!item("a", 1, PersistenceMode::Ephemeral).should_write_to_disk());
            assert!(item("", 1, PersistenceMode::Disk).is_empty());
        }
    }
}
