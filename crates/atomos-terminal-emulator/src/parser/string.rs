// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/parser-string.hh), by Christian Persch, under the
// LGPL-3.0-or-later, conveyed under the GPL-3.0-or-later as section 2 of the
// LGPL lets; the notice is in this crate's ATTRIBUTION.md; changed for atomos
// as docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/parser-string.hh`; translated into Rust, bounded as
//! VTE bounds it.
//!
//! The string of an OSC or DCS sequence, bounded as VTE bounds it.

/// The most characters the string of one OSC or DCS sequence holds: VTE's
/// `VTE_SEQ_STRING_MAX_CAPACITY`. A longer string is not dispatched: the
/// parser ignores the sequence to its end.
pub const STRING_MAX: usize = 1 << 12;

/// The characters a string holds room for at first, VTE's default
/// capacity; it grows by doubling up to [`STRING_MAX`].
const STRING_START: usize = 1 << 7;

/// The string of a control string (VTE's `vte_seq_string_t`).
#[derive(Debug, Clone, Default)]
pub(crate) struct ControlString {
    /// The characters collected.
    characters: Vec<char>,
}

impl ControlString {
    /// An empty string with VTE's first capacity.
    pub(crate) fn new() -> Self {
        Self {
            characters: Vec::with_capacity(STRING_START),
        }
    }

    /// Appends `character`, unless the string holds [`STRING_MAX`]
    /// already; says whether it was appended.
    pub(crate) fn push(&mut self, character: char) -> bool {
        if self.characters.len() >= STRING_MAX {
            return false;
        }
        self.characters.push(character);
        true
    }

    /// Empties the string, keeping its room.
    pub(crate) fn reset(&mut self) {
        self.characters.clear();
    }

    /// The characters collected.
    pub(crate) fn characters(&self) -> &[char] {
        &self.characters
    }

    /// The bytes the string's room takes.
    pub(crate) fn held_bytes(&self) -> usize {
        self.characters.capacity().saturating_mul(size_of::<char>())
    }
}

#[cfg(test)]
mod tests {
    use super::{ControlString, STRING_MAX};

    /// Verifies: REQ-TERMINAL-1. Technique: boundary. Oracle: VTE 0.80.1's
    /// parser-test (`test_seq_string`).
    #[test]
    fn a_string_takes_characters_up_to_its_limit_and_no_more() {
        let mut string = ControlString::new();
        for _ in 0..STRING_MAX {
            assert!(string.push('a'));
        }
        assert!(!string.push('b'));
        assert_eq!(string.characters().len(), STRING_MAX);
        assert_eq!(string.held_bytes(), STRING_MAX * 4);
        string.reset();
        assert_eq!(string.characters().len(), 0);
        assert!(string.push('c'));
        assert_eq!(string.characters(), ['c']);
    }
}
