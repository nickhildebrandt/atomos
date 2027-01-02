// SPDX-License-Identifier: Apache-2.0

//! Cursive joining: the form a character of a joining script takes --
//! isolated, initial, medial or final -- by its `Joining_Type` and its
//! neighbours' (the Unicode Standard, section 9.2 "Arabic", Cursive
//! Joining, rules R1 to R7), of the tree's one version of Unicode
//! (decision 0205), from ICU4X's compiled data, which the crate's tests
//! hold to the tree's database for every code point (decision 0397).
//!
//! The types are read in the characters' logical order, whatever the
//! direction they are shown in, as the standard defines them and as a
//! shaper reads them: a right-joining character joins the one before it,
//! a left-joining one the one after it -- so that Mongolian and Phags-pa,
//! set left to right, join as Arabic does. Two characters join only within
//! one embedding level: a run of another level between them is shown
//! apart from them. A letter an override sets against its script's
//! direction -- Arabic at an even level, Mongolian at an odd one -- is
//! shown in the order its script would not join it in, and takes no form.
//!
//! ```
//! use atomos_text::joining::{Form, forms};
//!
//! // ARABIC LETTER SEEN, LAM, ALEF and MEEM ("salam"), each at level 1:
//! // alef joins only the letter before it, so meem stands alone.
//! let word: Vec<(char, u8)> = "\u{633}\u{644}\u{627}\u{645}".chars().map(|c| (c, 1)).collect();
//! assert_eq!(
//!     forms(&word),
//!     [Some(Form::Initial), Some(Form::Medial), Some(Form::Final), Some(Form::Isolated)]
//! );
//! ```

use icu_properties::CodePointMapData;
use icu_properties::props::JoiningType;

use crate::bidirectional::{Direction, strong};

/// The form a joining character takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Form {
    /// Joined on neither side.
    Isolated,
    /// Joined to the character after it alone: a word's first.
    Initial,
    /// Joined on both sides.
    Medial,
    /// Joined to the character before it alone: a word's last.
    Final,
}

/// Which sides a character that is not transparent joins on (UAX #44's
/// `Joining_Type`, rules R1 to R4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Sides {
    /// Whether it joins the character before it (R, D, C).
    before: bool,
    /// Whether it joins the character after it (L, D, C).
    after: bool,
    /// Whether it takes a form of its own (R, L, D): a join-causing
    /// character (C) joins its neighbours and is shown as itself.
    shaped: bool,
}

/// The sides `character`, at the embedding level `level`, joins on: none
/// where the level's direction is not its script's; no sides at all for a
/// transparent character (T), which is skipped as if it were not there.
fn sides(character: char, level: u8) -> Option<Sides> {
    let against = strong(character)
        .is_some_and(|direction| (direction == Direction::RightToLeft) != (level % 2 == 1));
    let kind = if against {
        JoiningType::NonJoining
    } else {
        CodePointMapData::<JoiningType>::new().get(character)
    };
    let (before, after, shaped) = match kind {
        JoiningType::DualJoining => (true, true, true),
        JoiningType::RightJoining => (true, false, true),
        JoiningType::LeftJoining => (false, true, true),
        JoiningType::JoinCausing => (true, true, false),
        // Non_Joining, Transparent, and any value ICU4X may add: the
        // tests' comparison over every code point says which.
        _ => (false, false, false),
    };
    (kind != JoiningType::Transparent).then_some(Sides {
        before,
        after,
        shaped,
    })
}

/// The form of each of `characters`, given in logical order, each with the
/// embedding level it is resolved to: a form for every right-, left- and
/// dual-joining character, none for a non-joining, a transparent or a
/// join-causing one, which is shown as itself.
///
/// A character joins the nearest one before it that is not transparent
/// when it joins on that side and that one on the other (rules R5 to R7),
/// both of one level, with no character of another level between them; a
/// letter at a level of the other direction than its script's joins
/// nothing.
#[must_use]
pub fn forms(characters: &[(char, u8)]) -> Vec<Option<Form>> {
    let mut joined_before = vec![false; characters.len()];
    let mut joined_after = vec![false; characters.len()];
    let mut shaped = vec![false; characters.len()];
    // The last character that is not transparent, its level, and whether
    // it joins the one after it.
    let mut last: Option<(usize, u8, bool)> = None;
    for (index, &(character, level)) in characters.iter().enumerate() {
        if last.is_some_and(|(_, at, _)| at != level) {
            last = None;
        }
        let Some(kind) = sides(character, level) else {
            continue;
        };
        shaped[index] = kind.shaped;
        if kind.before
            && let Some((before, _, true)) = last
        {
            joined_before[index] = true;
            joined_after[before] = true;
        }
        last = Some((index, level, kind.after));
    }
    (0..characters.len())
        .map(|index| {
            shaped[index].then_some(match (joined_before[index], joined_after[index]) {
                (false, false) => Form::Isolated,
                (false, true) => Form::Initial,
                (true, true) => Form::Medial,
                (true, false) => Form::Final,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Form, forms};

    /// `text` at one level.
    fn at(text: &str, level: u8) -> Vec<(char, u8)> {
        text.chars().map(|character| (character, level)).collect()
    }

    /// Verifies: REQ-TEXT-7. Technique: decision-table (each joining type
    /// before and after each other). Oracle: specification (the Unicode
    /// Standard, section 9.2, rules R1 to R7).
    #[test]
    fn each_joining_type_joins_as_the_rules_say() {
        // BEH (D), ALEF (R), TATWEEL (C), a space (U).
        assert_eq!(
            forms(&at("\u{628}\u{628}\u{628}", 1)),
            [Some(Form::Initial), Some(Form::Medial), Some(Form::Final)]
        );
        // ALEF joins the letter before it, never the one after it.
        assert_eq!(
            forms(&at("\u{627}\u{628}", 1)),
            [Some(Form::Isolated), Some(Form::Isolated)]
        );
        assert_eq!(
            forms(&at("\u{628}\u{627}", 1)),
            [Some(Form::Initial), Some(Form::Final)]
        );
        // Join-causing: BEH TATWEEL BEH, the tatweel shown as itself.
        assert_eq!(
            forms(&at("\u{628}\u{640}\u{628}", 1)),
            [Some(Form::Initial), None, Some(Form::Final)]
        );
        // Non-joining: a space parts two letters.
        assert_eq!(
            forms(&at("\u{628} \u{628}", 1)),
            [Some(Form::Isolated), None, Some(Form::Isolated)]
        );
        // Left-joining: PHAGS-PA SUPERFIXED LETTER RA joins the one after.
        assert_eq!(
            forms(&at("\u{a872}\u{a840}", 0)),
            [Some(Form::Initial), Some(Form::Final)]
        );
    }

    /// Verifies: REQ-TEXT-7. Technique: partition (a transparent mark, a
    /// zero width non-joiner, a change of level with and without a mark of
    /// the other level). Oracle: specification (rule R1: a transparent
    /// character is skipped; ZWNJ is non-joining; UAX #9: a run of another
    /// level is shown apart).
    #[test]
    fn marks_are_skipped_and_levels_and_non_joiners_part() {
        // BEH, FATHA (T), BEH.
        assert_eq!(
            forms(&at("\u{628}\u{64e}\u{628}", 1)),
            [Some(Form::Initial), None, Some(Form::Final)]
        );
        assert_eq!(
            forms(&at("\u{628}\u{200c}\u{628}", 1)),
            [Some(Form::Isolated), None, Some(Form::Isolated)]
        );
        assert_eq!(
            forms(&[('\u{628}', 1), ('\u{628}', 3)]),
            [Some(Form::Isolated), Some(Form::Isolated)]
        );
        assert_eq!(
            forms(&[('\u{628}', 1), ('\u{64e}', 2), ('\u{628}', 1)]),
            [Some(Form::Isolated), None, Some(Form::Isolated)]
        );
        assert_eq!(forms(&[]), Vec::<Option<Form>>::new());
    }

    /// Verifies: REQ-TEXT-7. Technique: partition (Arabic and Mongolian,
    /// each at a level of its own direction and of the other). Oracle:
    /// specification (a letter an override shows against its script's
    /// direction is not joined; Mongolian joins left to right as Arabic
    /// does right to left).
    #[test]
    fn a_letter_joins_only_at_a_level_of_its_script_s_direction() {
        // MONGOLIAN LETTER MA, O and NGA, all dual-joining.
        let mongolian = "\u{182e}\u{1823}\u{1829}";
        assert_eq!(
            forms(&at(mongolian, 0)),
            [Some(Form::Initial), Some(Form::Medial), Some(Form::Final)]
        );
        assert_eq!(forms(&at(mongolian, 1)), [None, None, None]);
        assert_eq!(forms(&at("\u{628}\u{628}", 2)), [None, None]);
    }
}
