// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/kill.rs`; a poisoned lock taken over, its items
//! documented and its tests named by what they show.
//!
//! The killring.
//!
//! Works like the killring in emacs and readline. The killring is cut and paste with a memory of
//! previous cuts.

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};

use crate::prelude::*;

/// The cut texts, the most recent first.
struct KillRing(VecDeque<WString>);

/// The one killring the shell's line editor cuts into and pastes from.
static KILL_RING: Mutex<KillRing> = Mutex::new(KillRing::new());

impl KillRing {
    /// Create a new killring.
    const fn new() -> Self {
        Self(VecDeque::new())
    }

    /// Return whether this killring is empty.
    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Add a string to the top of the killring.
    fn add(&mut self, new_entry: WString) {
        if !new_entry.is_empty() {
            self.0.push_front(new_entry);
        }
    }

    /// Replace the specified string in the killring.
    fn replace(&mut self, old_entry: &wstr, new_entry: WString) {
        if let Some(old_entry_index) = self.0.iter().position(|entry| entry == old_entry) {
            self.0.remove(old_entry_index);
        }
        if !new_entry.is_empty() {
            self.add(new_entry);
        }
    }

    /// Paste from the killring.
    fn yank(&mut self) -> WString {
        self.0.front().cloned().unwrap_or_default()
    }

    /// Rotate the killring.
    fn yank_rotate(&mut self) -> WString {
        self.0.rotate_left(1);
        self.yank()
    }

    /// Return a copy of the list of entries.
    fn entries(&self) -> Vec<WString> {
        self.0.iter().cloned().collect()
    }
}

/// Add a string to the top of the killring, so that a later yank pastes it; an empty string is
/// not added.
pub fn kill_add(new_entry: WString) {
    KILL_RING
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .add(new_entry);
}

/// Replace the specified string in the killring by a new one, which goes to the top, so that a
/// cut that grows an earlier cut keeps one entry.
pub fn kill_replace(old_entry: &wstr, new_entry: WString) {
    KILL_RING
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .replace(old_entry, new_entry);
}

/// Rotate the killring by one entry and return the new top entry, which a repeated yank pastes
/// in place of the previous one.
pub fn kill_yank_rotate() -> WString {
    KILL_RING
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .yank_rotate()
}

/// Return the top entry of the killring, the text a yank pastes, or an empty string when the
/// killring is empty.
pub fn kill_yank() -> WString {
    KILL_RING
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .yank()
}

/// Return a copy of the killring's entries, the most recent first, so that a caller can show
/// them (the `fish_killring` variable reads them).
pub fn kill_entries() -> Vec<WString> {
    KILL_RING
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entries()
}

#[cfg(test)]
mod tests {
    use super::{KillRing, kill_add, kill_entries, kill_replace, kill_yank, kill_yank_rotate};
    use crate::prelude::*;
    use crate::tests::prelude::serial;

    /// A killring holding `entries`, the first one the newest.
    fn ring_of(entries: &[&str]) -> KillRing {
        let mut ring = KillRing::new();
        for entry in entries.iter().rev() {
            ring.add(WString::from_str(entry));
        }
        ring
    }

    /// Verifies: REQ-SHELL-267. Technique: state-transition. Oracle: specification.
    ///
    /// Kills go on top of the killring, newest first, and each `yank-pop` rotation brings the
    /// next older entry to the top while the newest moves to the end.
    #[test]
    fn adding_and_rotating_keep_the_killring_in_order() {
        let mut ring = KillRing::new();

        assert!(ring.is_empty());

        ring.add(L!("a").to_owned());
        ring.add(L!("b").to_owned());
        ring.add(L!("c").to_owned());

        assert_eq!(ring.entries(), [L!("c"), L!("b"), L!("a")]);

        assert_eq!(ring.yank_rotate(), "b");
        assert_eq!(ring.entries(), [L!("b"), L!("a"), L!("c")]);

        assert_eq!(ring.yank_rotate(), "a");
        assert_eq!(ring.entries(), [L!("a"), L!("c"), L!("b")]);

        ring.add(L!("d").to_owned());

        assert_eq!(ring.entries(), [L!("d"), L!("a"), L!("c"), L!("b")]);

        assert_eq!(ring.yank_rotate(), "a");
        assert_eq!(ring.entries(), [L!("a"), L!("c"), L!("b"), L!("d")]);
    }

    /// Verifies: REQ-SHELL-267. Technique: boundary. Oracle: invariant.
    ///
    /// The docs are silent on empty kills: the killring never holds an empty entry, and a yank
    /// from an empty killring pastes nothing.
    #[test]
    fn an_empty_kill_leaves_the_killring_unchanged() {
        let mut ring = KillRing::new();
        assert_eq!(ring.yank(), "");
        ring.add(WString::new());
        assert!(ring.is_empty());
        assert_eq!(ring.yank(), "");

        let mut ring = ring_of(&["b", "a"]);
        ring.add(WString::new());
        assert_eq!(ring.entries(), [L!("b"), L!("a")]);
        assert_eq!(ring.yank(), "b");
    }

    /// Verifies: REQ-SHELL-271, REQ-SHELL-267. Technique: decision-table. Oracle: specification.
    ///
    /// A kill that joins the previous one replaces that entry by the joined text, which goes to
    /// the top, so consecutive kills keep one entry; a replaced entry the killring lacks is just
    /// added, and an empty replacement only removes the old entry.
    #[test]
    fn a_joined_kill_replaces_its_entry_and_moves_it_to_the_top() {
        // (entries before, old entry, new entry, entries after)
        let cases: &[(&[&str], &str, &str, &[&str])] = &[
            (&["c", "b", "a"], "c", "cd", &["cd", "b", "a"]),
            (&["c", "b", "a"], "b", "xb", &["xb", "c", "a"]),
            (&["c", "b", "a"], "a", "ab", &["ab", "c", "b"]),
            (&["c", "b", "a"], "z", "zz", &["zz", "c", "b", "a"]),
            (&["c", "b", "a"], "b", "", &["c", "a"]),
            (&["c", "b", "a"], "z", "", &["c", "b", "a"]),
            (&[], "z", "y", &["y"]),
            (&["b", "a", "b"], "b", "bb", &["bb", "a", "b"]),
        ];
        for &(before, old_entry, new_entry, after) in cases {
            let mut ring = ring_of(before);
            ring.replace(&WString::from_str(old_entry), WString::from_str(new_entry));
            let expected: Vec<WString> = after.iter().copied().map(WString::from_str).collect();
            assert_eq!(
                ring.entries(),
                expected,
                "replacing {old_entry:?} by {new_entry:?} in {before:?}"
            );
        }
    }

    /// Verifies: REQ-SHELL-267, REQ-SHELL-271. Technique: scenario. Oracle: specification.
    ///
    /// The shell's one killring, through its functions: kills go on top, a yank pastes the
    /// newest, a joined kill keeps one entry, and each rotation pastes the next older entry.
    #[test]
    fn the_shell_killring_yanks_the_newest_kill_and_rotates_to_older_ones() {
        let _serial = serial();
        // Other tests leave entries behind; these names are this test's own.
        let first = L!("killring-scenario-first").to_owned();
        let second = L!("killring-scenario-second").to_owned();
        let third = L!("killring-scenario-third").to_owned();
        let third_joined = L!("killring-scenario-third-joined").to_owned();

        kill_add(first.clone());
        kill_add(second.clone());
        kill_add(WString::new());
        kill_add(third.clone());
        assert_eq!(kill_yank(), third);
        assert_eq!(
            kill_entries()[..3],
            [third.clone(), second.clone(), first.clone()]
        );

        kill_replace(&third, third_joined.clone());
        assert_eq!(kill_yank(), third_joined);
        let entries = kill_entries();
        assert_eq!(
            entries[..3],
            [third_joined.clone(), second.clone(), first.clone()]
        );
        assert!(!entries.contains(&third));

        assert_eq!(kill_yank_rotate(), second);
        assert_eq!(kill_yank_rotate(), first);
        assert_eq!(kill_entries().last(), Some(&second));

        // Leave no entry of this test on top, so that the next test's yank reads its own.
        kill_replace(&first, WString::new());
        kill_replace(&second, WString::new());
        kill_replace(&third_joined, WString::new());
        let entries = kill_entries();
        for entry in [&first, &second, &third, &third_joined] {
            assert!(!entries.contains(entry), "{entry:?} is left");
        }
    }
}
