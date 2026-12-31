// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/vteunistr.cc), by Behdad Esfahbod, under the
// LGPL-3.0-or-later, conveyed under the GPL-3.0-or-later as section 2 of the
// LGPL lets; the notice is in this crate's ATTRIBUTION.md; changed for atomos
// as docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/vteunistr.cc`; a table each terminal in place of
//! VTE's one for the process, and the clusters of mode 2027 added.
//!
//! The characters of a cell that holds more than one: a base and the marks
//! (or, in mode 2027, the rest of a grapheme cluster) after it.
//!
//! A cell holds one 32-bit value. A single character is itself; a longer
//! cluster is an index from [`CLUSTER_START`], each standing for a shorter
//! cluster (or a character) and the one character appended to it. VTE
//! keeps one such table for the whole process and never frees it; here
//! each terminal has its own, freed with it. Its limits are VTE's: a
//! cluster of more than [`CLUSTER_LENGTH_MAX`] characters takes no more,
//! and past [`CLUSTERS_MAX`] clusters no new one is made, the character
//! then being dropped.

use std::collections::HashMap;

/// The first value that stands for a cluster rather than a character
/// (VTE's `VTE_UNISTR_START`).
pub const CLUSTER_START: u32 = 0x8000_0000;

/// The most characters a cluster takes beyond its first, VTE's bound.
pub const CLUSTER_LENGTH_MAX: usize = 10;

/// The most clusters a terminal makes, VTE's bound.
pub const CLUSTERS_MAX: usize = 100_000;

/// A terminal's clusters (VTE's `vteunistr` table).
#[derive(Debug, Clone, Default)]
pub struct Clusters {
    /// Each cluster: the value it extends and the character appended.
    decompositions: Vec<(u32, char)>,
    /// The cluster of each extension made.
    compositions: HashMap<(u32, char), u32>,
}

impl Clusters {
    /// An empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// How many clusters the table holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.decompositions.len()
    }

    /// Whether the table holds no cluster.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.decompositions.is_empty()
    }

    /// The decomposition of the cluster `value`, if it is one of the table.
    fn decomposition(&self, value: u32) -> Option<(u32, char)> {
        let index = usize::try_from(value.checked_sub(CLUSTER_START)?).ok()?;
        self.decompositions.get(index).copied()
    }

    /// `value` with `character` appended; `value` itself where the cluster
    /// is at its length or the table at its bound.
    pub fn append(&mut self, value: u32, character: char) -> u32 {
        if let Some(&made) = self.compositions.get(&(value, character)) {
            return made;
        }
        // The new cluster's value; none past a bound. The table's bound
        // keeps the value within u32, so the bounds are VTE's alone.
        let made = u32::try_from(self.decompositions.len())
            .ok()
            .and_then(|index| index.checked_add(CLUSTER_START));
        let within =
            self.length(value) <= CLUSTER_LENGTH_MAX && self.decompositions.len() < CLUSTERS_MAX;
        let Some(made) = made.filter(|_| within) else {
            return value;
        };
        self.decompositions.push((value, character));
        self.compositions.insert((value, character), made);
        made
    }

    /// The value `value` with the cluster `other`'s characters appended.
    pub fn append_value(&mut self, value: u32, other: u32) -> u32 {
        let mut characters = Vec::new();
        self.characters(other, &mut characters);
        characters
            .into_iter()
            .fold(value, |value, character| self.append(value, character))
    }

    /// The first character of `value`, its base; U+FFFD for a value that
    /// is neither a character nor a cluster of the table.
    #[must_use]
    pub fn base(&self, value: u32) -> char {
        let mut value = value;
        while let Some((prefix, _)) = self.decomposition(value) {
            value = prefix;
        }
        char::from_u32(value).unwrap_or(char::REPLACEMENT_CHARACTER)
    }

    /// How many characters `value` holds.
    #[must_use]
    pub fn length(&self, value: u32) -> usize {
        let mut value = value;
        let mut length = 1;
        while let Some((prefix, _)) = self.decomposition(value) {
            value = prefix;
            length += 1;
        }
        length
    }

    /// Appends the characters of `value` to `out`.
    pub fn characters(&self, value: u32, out: &mut Vec<char>) {
        let start = out.len();
        let mut value = value;
        while let Some((prefix, suffix)) = self.decomposition(value) {
            out.push(suffix);
            value = prefix;
        }
        out.push(char::from_u32(value).unwrap_or(char::REPLACEMENT_CHARACTER));
        // The characters added, at least the one just pushed.
        out.get_mut(start..).unwrap_or_default().reverse();
    }

    /// Appends the characters of `value` to `out` as text.
    pub fn push_str(&self, value: u32, out: &mut String) {
        let mut characters = Vec::new();
        self.characters(value, &mut characters);
        out.extend(characters);
    }

    /// `value` with its base replaced by `base`.
    pub fn replace_base(&mut self, value: u32, base: char) -> u32 {
        if self.base(value) == base {
            return value;
        }
        let mut characters = Vec::new();
        self.characters(value, &mut characters);
        characters
            .into_iter()
            .skip(1)
            .fold(u32::from(base), |value, character| {
                self.append(value, character)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::{CLUSTER_LENGTH_MAX, CLUSTER_START, Clusters};

    /// Verifies: REQ-TERMINAL-4. Technique: specification. Oracle: VTE 0.80.1's
    /// vteunistr.cc.
    #[test]
    fn a_cluster_is_made_once_and_reads_back_its_characters() {
        let mut clusters = Clusters::new();
        assert!(clusters.is_empty());
        let base = u32::from('e');
        let accented = clusters.append(base, '\u{301}');
        assert_eq!(accented, CLUSTER_START);
        assert_eq!(clusters.len(), 1);
        assert!(!clusters.is_empty());
        assert_eq!(clusters.append(base, '\u{301}'), accented);
        let twice = clusters.append(accented, '\u{323}');
        assert_eq!(clusters.base(twice), 'e');
        assert_eq!(clusters.length(twice), 3);
        let mut text = String::new();
        clusters.push_str(twice, &mut text);
        assert_eq!(text, "e\u{301}\u{323}");
        let replaced = clusters.replace_base(twice, 'a');
        let mut text = String::new();
        clusters.push_str(replaced, &mut text);
        assert_eq!(text, "a\u{301}\u{323}");
        assert_eq!(clusters.replace_base(replaced, 'a'), replaced);
        let appended = clusters.append_value(u32::from('o'), twice);
        let mut text = String::new();
        clusters.push_str(appended, &mut text);
        assert_eq!(text, "oe\u{301}\u{323}");
        assert_eq!(
            clusters.base(CLUSTER_START + 1000),
            char::REPLACEMENT_CHARACTER
        );
    }

    /// Verifies: REQ-TERMINAL-4. Technique: boundary. Oracle: VTE 0.80.1's
    /// vteunistr.cc (`_vte_unistr_strlen (s) > 10`).
    #[test]
    fn a_cluster_takes_no_more_characters_than_vte_s_bound() {
        let mut clusters = Clusters::new();
        let mut value = u32::from('x');
        for _ in 0..20 {
            value = clusters.append(value, '\u{300}');
        }
        assert_eq!(clusters.length(value), CLUSTER_LENGTH_MAX + 1);
    }
}
