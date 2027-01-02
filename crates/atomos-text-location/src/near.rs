// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a name that is not one was probably meant to be: the one function
//! every suggestion of atomos is made by (D-20261223-0309, one way) -- a key
//! of a block, a name the project gives, a package, a protocol, a word of a
//! choice, a command or a long option of a command line.
//!
//! A refusal that says what does exist near the name is one a person acts on
//! at once (§6): `vimm` is not a package, and `vim` is. The measure is the
//! optimal string alignment distance -- the restricted Damerau-Levenshtein
//! distance: the fewest characters substituted, inserted or deleted, or two
//! neighbours swapped, no character edited twice -- counted in characters,
//! never in bytes, so that an accented letter is one letter as `e` is. Two
//! edits at most, because further than that a suggestion is a guess.

/// How many of the nearest names are said.
pub const SUGGESTED: usize = 3;

/// How many edits apart a name may be from the one it was probably meant to
/// be: one letter wrong, missing, extra or swapped with its neighbour, twice.
pub const NEAR: usize = 2;

/// How many single-character edits turn one name into the other, if it is
/// [`NEAR`] or fewer -- a swap of two neighbours counting as one: the optimal
/// string alignment distance, its table three rows at a time.
fn edits(wanted: &[char], candidate: &str) -> Option<usize> {
    let candidate: Vec<char> = candidate.chars().collect();
    let width = candidate.len() + 1;
    // Three rows of the table -- two back, one back, this one -- turned at the
    // start of each letter, so that the one before the first is the last.
    let mut rows = [vec![0; width], vec![0; width], (0..width).collect()];
    for (i, &letter) in wanted.iter().enumerate() {
        rows.rotate_left(1);
        rows[2][0] = i + 1;
        for j in 1..width {
            let substituted = rows[1][j - 1] + usize::from(letter != candidate[j - 1]);
            let mut best = substituted.min(rows[1][j] + 1).min(rows[2][j - 1] + 1);
            if i > 0 && j > 1 && letter == candidate[j - 2] && wanted[i - 1] == candidate[j - 1] {
                best = best.min(rows[0][j - 2] + 1);
            }
            rows[2][j] = best;
        }
        if rows[2].iter().min().is_some_and(|&least| least > NEAR) {
            return None;
        }
    }
    let distance = rows[2][width - 1];
    (distance <= NEAR).then_some(distance)
}

/// The candidates nearest `name`, if any is [`NEAR`] edits or fewer away: a
/// few rather than one, because which of two names one letter away was meant
/// is not something a count of letters can say. A candidate whose length in
/// characters differs from the name's by more than [`NEAR`] is passed over
/// unmeasured: no fewer edits can make up the difference.
#[must_use]
pub fn nearest<'a>(name: &str, candidates: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
    let wanted: Vec<char> = name.chars().collect();
    let mut near: Vec<(usize, &str)> = candidates
        .into_iter()
        .filter(|candidate| candidate.chars().count().abs_diff(wanted.len()) <= NEAR)
        .filter_map(|candidate| Some((edits(&wanted, candidate)?, candidate)))
        .collect();
    near.sort_unstable();
    near.dedup();
    let least = near.first().map(|(distance, _)| *distance);
    near.into_iter()
        .take_while(|(distance, _)| Some(*distance) == least)
        .take(SUGGESTED)
        .map(|(_, candidate)| candidate)
        .collect()
}

/// Names as a sentence lists them: `` `a` ``, `` `a` and `b` ``,
/// `` `a`, `b` and `c` ``.
#[must_use]
pub fn listed<Name: AsRef<str>>(names: &[Name]) -> String {
    joined(names, "and")
}

/// Names as a sentence offers them: `` `a`, `b` or `c` ``.
#[must_use]
pub fn either<Name: AsRef<str>>(names: &[Name]) -> String {
    joined(names, "or")
}

fn joined<Name: AsRef<str>>(names: &[Name], word: &str) -> String {
    match names {
        [] => String::new(),
        [one] => format!("`{}`", one.as_ref()),
        [first @ .., last] => format!(
            "`{}` {word} `{}`",
            first
                .iter()
                .map(AsRef::as_ref)
                .collect::<Vec<_>>()
                .join("`, `"),
            last.as_ref()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::{edits, either, listed, nearest};

    /// Verifies: REQ-CONFIG-705, REQ-ARG-2. Technique: boundary (none,
    /// one, two and three edits; each kind of edit). Oracle: reference (the
    /// optimal string alignment distance as the textbook counts it).
    #[test]
    fn a_name_two_edits_away_is_near_and_three_is_not() {
        let near = |wanted: &str, candidate| edits(&wanted.chars().collect::<Vec<_>>(), candidate);
        assert_eq!(near("vim", "vim"), Some(0));
        assert_eq!(near("vimm", "vim"), Some(1), "one extra");
        assert_eq!(near("vimm", "neovim"), None);
        assert_eq!(
            near("tcpdmup", "tcpdump"),
            Some(1),
            "two neighbours swapped"
        );
        assert_eq!(near("ngnix", "nginx"), Some(1));
        assert_eq!(near("postgress", "postgresql"), Some(2));
        assert_eq!(near("emacs", "vim"), None);
        assert_eq!(near("", "ab"), Some(2));
        assert_eq!(near("", "abc"), None);
    }

    /// The whole table, the way a textbook writes it: what the three rows
    /// above have to agree with.
    fn by_the_book(wanted: &[char], candidate: &[char]) -> usize {
        let (rows, columns) = (wanted.len() + 1, candidate.len() + 1);
        let mut table = vec![vec![0; columns]; rows];
        for (i, row) in table.iter_mut().enumerate() {
            row[0] = i;
        }
        for (j, cell) in table[0].iter_mut().enumerate() {
            *cell = j;
        }
        for i in 1..rows {
            for j in 1..columns {
                let cost = usize::from(wanted[i - 1] != candidate[j - 1]);
                let mut best = (table[i - 1][j - 1] + cost)
                    .min(table[i - 1][j] + 1)
                    .min(table[i][j - 1] + 1);
                if i > 1
                    && j > 1
                    && wanted[i - 1] == candidate[j - 2]
                    && wanted[i - 2] == candidate[j - 1]
                {
                    best = best.min(table[i - 2][j - 2] + 1);
                }
                table[i][j] = best;
            }
        }
        table[rows - 1][columns - 1]
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CONFIG-705, REQ-ARG-2. Technique: property.
        /// Oracle: reference (the textbook's whole table, `by_the_book`).
        #[test]
        fn the_distance_is_the_textbooks_wherever_it_is_near(
            wanted in "[abc]{0,7}",
            candidate in "[abc]{0,7}",
        ) {
            let wanted: Vec<char> = wanted.chars().collect();
            let expected = by_the_book(&wanted, &candidate.chars().collect::<Vec<_>>());
            proptest::prop_assert_eq!(
                edits(&wanted, &candidate),
                (expected <= super::NEAR).then_some(expected)
            );
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CONFIG-705, REQ-ARG-2. Technique: property.
        /// Oracle: reference.
        ///
        /// Names of one-byte, two-byte and four-byte characters mixed,
        /// held to the textbook's whole table over characters. The filter
        /// before the table passes over no candidate the table finds near
        /// (archreview-r19: `a` against `a\u{e9}\u{e9}`, two edits, was passed
        /// over when lengths were counted in bytes).
        #[test]
        fn a_name_of_any_characters_is_near_by_characters_not_bytes(
            wanted in "[a\u{e9}\u{1F600}]{0,5}",
            candidate in "[a\u{e9}\u{1F600}]{0,5}",
        ) {
            let expected = by_the_book(
                &wanted.chars().collect::<Vec<_>>(),
                &candidate.chars().collect::<Vec<_>>(),
            );
            let found = nearest(&wanted, [candidate.as_str()]);
            proptest::prop_assert_eq!(
                found,
                if expected <= super::NEAR { vec![candidate.as_str()] } else { Vec::new() }
            );
        }
    }

    /// Verifies: REQ-CONFIG-705, REQ-ARG-2. Technique: boundary (two
    /// characters of two bytes each away, and three). Oracle: specification
    /// (counted in characters, never in bytes).
    #[test]
    fn a_name_two_characters_away_is_near_whatever_their_bytes() {
        assert_eq!(nearest("a", ["a\u{e9}\u{e9}"]), ["a\u{e9}\u{e9}"]);
        assert_eq!(nearest("\u{e9}t\u{e9}", ["ete"]), ["ete"]);
        assert_eq!(nearest("a", ["a\u{e9}\u{e9}\u{e9}"]), Vec::<&str>::new());
    }

    /// Verifies: REQ-CONFIG-705, REQ-ARG-2. Technique: partition (several
    /// equally near, past three; one; none) and syntax (the lists of one,
    /// two and three names, and of none). Oracle: specification
    /// ([`SUGGESTED`](super::SUGGESTED) names at the most, the nearest
    /// first, in the order of their characters among equals).
    #[test]
    fn the_nearest_are_all_those_equally_near_and_no_more_than_three() {
        let names = ["vim", "vifm", "vimb", "vimc", "nvi", "emacs"];
        assert_eq!(nearest("vimm", names), ["vifm", "vim", "vimb"]);
        assert_eq!(nearest("emac", names), ["emacs"]);
        assert_eq!(nearest("nano", names), Vec::<&str>::new());
        assert_eq!(listed(&["a"]), "`a`");
        assert_eq!(listed(&["a", "b"]), "`a` and `b`");
        assert_eq!(listed(&["a", "b", "c"]), "`a`, `b` and `c`");
        assert_eq!(listed::<&str>(&[]), "");
        assert_eq!(either(&["a", "b", "c"]), "`a`, `b` or `c`");
    }
}
