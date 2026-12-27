// SPDX-License-Identifier: Apache-2.0

//! The label colours and the desktop's palette name libadwaita's accents
//! alike.

use atomos_label_colour::Colour;

/// One palette of libadwaita's accents (decision 0267's label
/// colours are its accent colours): the label colours are
/// `atomos_palette::ACCENTS`, word for word and in its order. Technique:
/// model equality. Oracle: the palette's table, which the compositor draws
/// and the portal serves by.
///
/// Verifies: R23.16.
#[test]
fn the_label_colours_are_the_palette_s_accents_word_for_word_in_its_order() {
    let words: Vec<&str> = Colour::ALL.into_iter().map(Colour::word).collect();
    let accents: Vec<&str> = atomos_palette::ACCENTS
        .iter()
        .map(|(name, _)| *name)
        .collect();
    assert_eq!(words, accents);
}
