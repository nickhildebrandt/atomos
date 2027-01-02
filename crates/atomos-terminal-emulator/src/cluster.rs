// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/vteunistr.cc), by Behdad Esfahbod, under the
// LGPL-3.0-or-later, conveyed under the GPL-3.0-or-later as section 2 of the
// LGPL lets; the notice is in this crate's ATTRIBUTION.md; changed for atomos
// as docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/vteunistr.cc`; a table each terminal in place of
//! VTE's one for the process, the clusters no cell names collected.
//!
//! The characters of a cell that holds more than one: a base and the
//! combining marks after it.
//!
//! A cell holds one 32-bit value. A single character is itself; a longer
//! cluster is an index from [`CLUSTER_START`], each standing for a shorter
//! cluster (or a character) and the one mark appended to it. VTE keeps one
//! such table for the whole process and never frees it; here each terminal
//! has its own, freed with it, and the clusters no cell names any more are
//! collected once the table is full ([`Clusters::collection_due`]). Its
//! limits are VTE's: a cluster of more than [`CLUSTER_LENGTH_MAX`] marks
//! takes no more, and past [`CLUSTERS_MAX`] clusters no new one is made,
//! the mark then being dropped and counted ([`Clusters::refused`]).

use atomos_lookup::Lookup;

/// The first value that stands for a cluster rather than a character
/// (VTE's `VTE_UNISTR_START`).
pub const CLUSTER_START: u32 = 0x8000_0000;

/// The most characters a cluster takes beyond its first, VTE's bound.
pub const CLUSTER_LENGTH_MAX: usize = 10;

/// The most clusters a terminal holds at once, VTE's bound.
pub const CLUSTERS_MAX: usize = 100_000;

/// A terminal's clusters (VTE's `vteunistr` table).
#[derive(Debug, Clone, Default)]
pub struct Clusters {
    /// Each cluster by its index: the value it extends and the mark
    /// appended; `None` for an index free since a collection.
    decompositions: Vec<Option<(u32, char)>>,
    /// The cluster of each extension made.
    compositions: Lookup<(u32, char), u32>,
    /// The free indices below the highest held.
    free: Vec<u32>,
    /// The clusters asked for and not found since the last collection,
    /// made or refused.
    asked: u64,
    /// The cells the last collection swept.
    swept: u64,
    /// The marks dropped because the table was full.
    refused: u64,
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
        self.compositions.len()
    }

    /// Whether the table holds no cluster.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.compositions.is_empty()
    }

    /// Empties the table and gives its memory back, as RIS leaves no cell
    /// that names a cluster; the count of marks refused stays.
    pub fn clear(&mut self) {
        *self = Self {
            refused: self.refused,
            ..Self::default()
        };
    }

    /// How many marks were dropped because the table was full.
    #[must_use]
    pub const fn refused(&self) -> u64 {
        self.refused
    }

    /// The bytes the table holds: its decompositions, its compositions'
    /// table and its free indices.
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        let decompositions = self
            .decompositions
            .capacity()
            .saturating_mul(size_of::<Option<(u32, char)>>());
        let free = self.free.capacity().saturating_mul(size_of::<u32>());
        decompositions
            .saturating_add(self.compositions.held_bytes())
            .saturating_add(free)
    }

    /// The decomposition of the cluster `value`, if it is one of the table.
    fn decomposition(&self, value: u32) -> Option<(u32, char)> {
        let index = usize::try_from(value.checked_sub(CLUSTER_START)?).ok()?;
        self.decompositions.get(index).copied().flatten()
    }

    /// `value` with the mark `character` appended; `value` itself where the
    /// cluster is at its length or the table at its bound, the mark then
    /// counted as refused.
    pub fn append(&mut self, value: u32, character: char) -> u32 {
        if let Some(&made) = self.compositions.get(&(value, character)) {
            return made;
        }
        if self.length(value) > CLUSTER_LENGTH_MAX {
            return value;
        }
        self.asked = self.asked.saturating_add(1);
        let index = match self.free.pop() {
            Some(index) => Some(index),
            // The table's bound keeps the value within u32, so the bound is
            // VTE's alone.
            None if self.decompositions.len() < CLUSTERS_MAX => {
                u32::try_from(self.decompositions.len()).ok()
            }
            None => None,
        };
        let Some((slot, made)) = index.and_then(|index| {
            Some((
                usize::try_from(index).ok()?,
                index.checked_add(CLUSTER_START)?,
            ))
        }) else {
            self.refused = self.refused.saturating_add(1);
            return value;
        };
        match self.decompositions.get_mut(slot) {
            Some(free) => *free = Some((value, character)),
            None => self.decompositions.push(Some((value, character))),
        }
        self.compositions.insert((value, character), made);
        made
    }

    /// Whether the table is to be collected before the next mark: it is
    /// full, and the clusters asked for since the last collection reach
    /// the cells that collection swept, so that a sweep costs at most a
    /// cell for each mark read since the last one (REQ-TERMINAL-2).
    #[must_use]
    pub fn collection_due(&self) -> bool {
        self.free.is_empty()
            && self.decompositions.len() >= CLUSTERS_MAX
            && self.asked >= self.swept.max(1)
    }

    /// Collects the table: every cluster that no value of `named` is or
    /// passes through on its way to its base is freed, its index given to
    /// the next new cluster. `named` is the value of every cell, a cell's
    /// value once.
    pub fn collect(&mut self, named: impl IntoIterator<Item = u32>) {
        let mut marked = vec![false; self.decompositions.len()];
        let mut cells = 0_u64;
        for value in named {
            cells = cells.saturating_add(1);
            let mut value = value;
            while let Some(index) = value
                .checked_sub(CLUSTER_START)
                .and_then(|index| usize::try_from(index).ok())
            {
                match marked.get_mut(index) {
                    // Marked before, with the chain below it.
                    Some(true) | None => break,
                    Some(mark) => *mark = true,
                }
                match self.decomposition(value) {
                    Some((prefix, _)) => value = prefix,
                    None => break,
                }
            }
        }
        for (slot, kept) in self.decompositions.iter_mut().zip(marked) {
            if !kept && let Some(extension) = slot.take() {
                self.compositions.remove(&extension);
            }
        }
        while self.decompositions.last() == Some(&None) {
            self.decompositions.pop();
        }
        // Highest first, so that the lowest is popped first.
        self.free = self
            .decompositions
            .iter()
            .zip(0_u32..)
            .filter_map(|(slot, index)| slot.is_none().then_some(index))
            .collect();
        self.free.reverse();
        let held = self.decompositions.len();
        if self.decompositions.capacity() > held.saturating_mul(2) {
            self.decompositions.shrink_to(held);
            self.compositions.shrink_to(held);
        }
        self.asked = 0;
        self.swept = cells;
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
    use super::{CLUSTER_LENGTH_MAX, CLUSTER_START, CLUSTERS_MAX, Clusters};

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
        assert_eq!(clusters.refused(), 0, "a long cluster is no full table");
    }

    /// A table filled to its bound: a base from U+20000 on and one mark
    /// each, every one a cluster of its own.
    fn full() -> Clusters {
        let mut clusters = Clusters::new();
        for base in (0x2_0000..).take(CLUSTERS_MAX) {
            clusters.append(base, '\u{301}');
        }
        clusters
    }

    /// Verifies: REQ-TERMINAL-21, REQ-TERMINAL-6. Technique: boundary.
    /// Oracle: VTE 0.80.1's vteunistr.cc (no new cluster past 100,000) and
    /// departure 54 of the
    /// port's page: a full table refuses a new mark and counts it; a
    /// collection once enough marks were asked frees what no cell names,
    /// keeps every cluster a named one passes through, and gives the
    /// lowest freed index to the next new cluster.
    #[test]
    fn a_full_table_refuses_then_collects_what_no_cell_names() {
        let mut clusters = full();
        assert_eq!(clusters.len(), CLUSTERS_MAX);
        let kept_base = clusters.append(0x2_0000, '\u{301}');
        assert_eq!(kept_base, CLUSTER_START, "a known cluster is found");
        assert!(
            clusters.collection_due(),
            "full, and more asked than none swept"
        );
        assert_eq!(clusters.append(u32::from('q'), '\u{301}'), u32::from('q'));
        assert_eq!(clusters.refused(), 1);
        // One cluster named: the rest is freed and the table cut after it.
        clusters.collect([kept_base]);
        assert_eq!(clusters.len(), 1);
        assert!(!clusters.collection_due(), "room again");
        let second = clusters.append(kept_base, '\u{323}');
        let third = clusters.append(second, '\u{324}');
        let between = clusters.append(u32::from('b'), '\u{301}');
        let top = clusters.append(u32::from('c'), '\u{301}');
        assert_eq!(
            [second, third, between, top],
            [1, 2, 3, 4].map(|index| CLUSTER_START + index)
        );
        // A chain of three named by its top: its two below are kept too;
        // the cluster between two kept ones is freed.
        clusters.collect([third, top, u32::from('a')]);
        assert_eq!(clusters.len(), 4);
        let mut text = String::new();
        clusters.push_str(third, &mut text);
        assert_eq!(text, "\u{20000}\u{301}\u{323}\u{324}");
        assert_eq!(clusters.base(between), char::REPLACEMENT_CHARACTER, "freed");
        // A value naming a freed cluster marks its slot and stops there.
        clusters.collect([between, third, top]);
        assert_eq!(clusters.len(), 4);
        assert_eq!(
            clusters.append(u32::from('d'), '\u{301}'),
            between,
            "the lowest free index first"
        );
        // Nothing named: the table empties and gives its memory back.
        let before = clusters.held_bytes();
        clusters.collect([]);
        assert!(clusters.is_empty());
        assert!(clusters.held_bytes() < before);
        assert_eq!(clusters.append(u32::from('o'), '\u{308}'), CLUSTER_START);
    }

    /// Verifies: REQ-TERMINAL-2. Technique: boundary. Oracle: specification
    /// -- each byte's time is bounded: a full table whose every cluster a
    /// cell names is collected again only once as many marks were asked as
    /// that collection swept cells.
    #[test]
    fn a_table_full_of_named_clusters_is_swept_once_for_as_many_marks_as_cells() {
        let mut clusters = full();
        clusters.collect((CLUSTER_START..).take(CLUSTERS_MAX));
        assert_eq!(clusters.len(), CLUSTERS_MAX, "every cluster named");
        for asked in 0..CLUSTERS_MAX {
            assert!(!clusters.collection_due(), "{asked} asked");
            clusters.append(u32::from('z'), '\u{301}');
        }
        assert!(clusters.collection_due());
        assert_eq!(clusters.refused(), u64::try_from(CLUSTERS_MAX).unwrap());
    }
}
