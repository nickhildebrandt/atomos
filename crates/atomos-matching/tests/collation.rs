// SPDX-License-Identifier: Apache-2.0

//! The one order of names (decision 0205, amended 2026-12-25; the desktop
//! rulebook's R23.4): numbers by their value, a dot before any other
//! character, the letters by the one folding, and accents, case and
//! leading zeros weighed one after another only where every level before
//! found two names alike -- held to GLib's documented examples, to the
//! order of the code points where names are plain lower-case letters, and
//! to the laws of a total order. And the order of a list of files, which
//! puts a name that begins with `.` or `#` last; and the one key of a
//! name, whose bytes order as the names do, over names written every way
//! the order reads alike.

use std::cmp::Ordering;

use atomos_matching::{
    collation_key, compare_file_names, compare_names, file_collation_key, folded,
};
use proptest::prelude::*;

/// `names` in the one order of names.
fn sorted<'a>(names: &[&'a str]) -> Vec<&'a str> {
    let mut sorted = names.to_vec();
    sorted.sort_by(|one, other| compare_names(one, other));
    sorted
}

/// `names` in the order of a list of files, compared by their names and,
/// held to agree, by their keys made once.
fn sorted_files<'a>(names: &[&'a str]) -> Vec<&'a str> {
    let mut sorted = names.to_vec();
    sorted.sort_by(|one, other| compare_file_names(one, other));
    let mut keyed = names.to_vec();
    keyed.sort_by_cached_key(|name| file_collation_key(name));
    assert_eq!(keyed, sorted, "the keys' order departs from the names'");
    sorted
}

/// The levels of `name`'s collation key before the name itself: what
/// orders it before its bytes do, after the last level's end, U+0001.
fn levels(name: &str) -> String {
    let key = collation_key(name);
    key.rsplit_once('\u{1}')
        .map_or_else(String::new, |(levels, _)| levels.to_owned())
}

/// Verifies: R23.4. Technique: partition. Oracle: specification (GLib's
/// documentation of `g_utf8_collate_key_for_filename`).
#[test]
fn numbers_sort_by_their_value() {
    assert_eq!(
        sorted(&["file10", "file5", "file1", "file20b", "file3"]),
        ["file1", "file3", "file5", "file10", "file20b"]
    );
    assert_eq!(sorted(&["a100", "a99", "a0100"]), ["a99", "a100", "a0100"]);
    // A value longer than any machine number is still a value.
    assert_eq!(
        sorted(&["n100000000000000000000000", "n99999999999999999999999"]),
        ["n99999999999999999999999", "n100000000000000000000000"]
    );
}

/// Verifies: R23.4. Technique: boundary. Oracle: specification.
#[test]
fn leading_zeros_weigh_only_where_all_else_is_alike() {
    assert_eq!(
        sorted(&["file001", "file01", "file1", "file2"]),
        ["file1", "file01", "file001", "file2"]
    );
    assert_eq!(sorted(&["a00", "a0", "a1"]), ["a0", "a00", "a1"]);
    // Case decides before the zeros do.
    assert_eq!(sorted(&["File1", "file01"]), ["file01", "File1"]);
}

/// Verifies: R23.4. Technique: partition. Oracle: specification (GLib's
/// documentation: "event.c" "event.h" "eventgenerator.c").
#[test]
fn a_dot_sorts_before_any_other_character() {
    assert_eq!(
        sorted(&["eventgenerator.c", "event.h", "event.c"]),
        ["event.c", "event.h", "eventgenerator.c"]
    );
    // A name that ends first, then a dot, then a number, then text.
    assert_eq!(sorted(&["a1", "a.1", "ab", "a"]), ["a", "a.1", "a1", "ab"]);
}

/// Verifies: R23.4. Technique: partition. Oracle: specification (UTS #10
/// §1.1: the levels).
#[test]
fn accents_then_case_count_only_between_names_of_the_same_letters() {
    assert_eq!(
        sorted(&["c", "B", "a", "\u{E9}", "f", "e", "E", "\u{C9}"]),
        ["a", "B", "c", "e", "E", "\u{E9}", "\u{C9}", "f"]
    );
    // An accent in the first part does not outweigh the letters of a
    // later one, as GLib's part-by-part keys let it.
    assert_eq!(sorted(&["e.b", "\u{E9}.a"]), ["\u{E9}.a", "e.b"]);
    assert_eq!(sorted(&["\u{E9}2", "e10"]), ["\u{E9}2", "e10"]);
    // Decision 0205 item 5's example: the numbers of the whole name decide
    // before the accents of its first part.
    assert_eq!(
        sorted(&["Resume 10", "R\u{E9}sum\u{E9} 2"]),
        ["R\u{E9}sum\u{E9} 2", "Resume 10"]
    );
    // The accents are weighed letter by letter, whatever their code
    // points: Greek pote with the accent on its last letter before the
    // one with it on its second.
    assert_eq!(
        sorted(&[
            "\u{3C0}\u{3CC}\u{3C4}\u{3B5}",
            "\u{3C0}\u{3BF}\u{3C4}\u{3AD}"
        ]),
        [
            "\u{3C0}\u{3BF}\u{3C4}\u{3AD}",
            "\u{3C0}\u{3CC}\u{3C4}\u{3B5}"
        ]
    );
}

/// Verifies: R23.4. Technique: partition. Oracle: specification (decision
/// 0205's folding).
#[test]
fn the_letters_are_those_the_one_folding_makes() {
    // A compatibility form, the sharp s and the soft hyphen sort with the
    // letters they fold to.
    assert_eq!(
        sorted(&["\u{FB01}x", "fj", "fia"]),
        ["fia", "\u{FB01}x", "fj"]
    );
    assert_eq!(
        sorted(&["strasse", "Stra\u{DF}e", "strasse1", "strassd"]),
        ["strassd", "strasse", "Stra\u{DF}e", "strasse1"]
    );
    assert_eq!(
        sorted(&["Bildschirm2", "Bild\u{AD}schirm1"]),
        ["Bild\u{AD}schirm1", "Bildschirm2"]
    );
    // A full-width number is a number, by its value; an ellipsis is three
    // full stops, and a vulgar fraction its digits about a fraction slash.
    assert_eq!(
        sorted(&["file10", "file\u{FF12}"]),
        ["file\u{FF12}", "file10"]
    );
    assert_eq!(
        sorted(&["Notes...", "Notes.a", "Notes\u{2026}", "Notes..a"]),
        ["Notes...", "Notes\u{2026}", "Notes..a", "Notes.a"]
    );
    assert_eq!(
        sorted(&["Track \u{BD}", "Track 2", "Track 1\u{2044}2"]),
        ["Track 1\u{2044}2", "Track \u{BD}", "Track 2"]
    );
    // Hindi kitab and katib differ by their vowel signs, which the folding
    // keeps: in their letters, before the numbers after them.
    let book = "\u{915}\u{93F}\u{924}\u{93E}\u{92C}";
    let scribe = "\u{915}\u{93E}\u{924}\u{93F}\u{92C}";
    let (book1, scribe2) = (format!("{book}1"), format!("{scribe}2"));
    assert_eq!(
        sorted(&[book1.as_str(), scribe2.as_str()]),
        [scribe2.as_str(), book1.as_str()]
    );
}

/// Verifies: R23.4. Technique: partition. Oracle: specification (Unicode's
/// canonical equivalence, The Unicode Standard D70).
#[test]
fn canonically_equivalent_names_have_one_key_and_their_bytes_decide() {
    let composed = "\u{E9}";
    let decomposed = "e\u{301}";
    assert_eq!(levels(composed), levels(decomposed));
    assert_eq!(
        compare_names(composed, decomposed),
        composed.as_bytes().cmp(decomposed.as_bytes())
    );
    // The iota subscript, which the folding makes a letter, and a nukta,
    // which it keeps, each with a mark of another class in either order.
    assert_eq!(
        levels("\u{3B1}\u{301}\u{345}"),
        levels("\u{3B1}\u{345}\u{301}")
    );
    assert_eq!(
        levels("\u{915}\u{951}\u{93C}"),
        levels("\u{915}\u{93C}\u{951}")
    );
    // Two marks of different classes, written in either order.
    assert_eq!(levels("e\u{316}\u{300}"), levels("e\u{300}\u{316}"));
    assert_eq!(compare_names("x", "x"), Ordering::Equal);
}

/// Verifies: R23.4, M22.23, M22.27. Technique: partition. Oracle:
/// specification (GNOME Files' `SORT_LAST_CHAR1` and `2` in
/// `nautilus_file_compare_for_sort`: a name that begins with `.` or `#`
/// last).
#[test]
fn a_file_name_that_begins_with_a_dot_or_a_hash_comes_last() {
    assert_eq!(
        sorted_files(&[".config", "zebra", "#draft#", "Apple"]),
        ["Apple", "zebra", ".config", "#draft#"]
    );
    // Among themselves, and anywhere else in a name, the one order of
    // names: a full stop before any other character.
    assert_eq!(
        sorted_files(&["#b", ".b", ".a10", ".a9", "a#", "a."]),
        ["a.", "a#", ".a9", ".a10", ".b", "#b"]
    );
    // A list of files is otherwise the one order of names.
    assert_eq!(
        sorted_files(&["file10", "Event.c", "\u{E9}.a", "file2", "e.b", "event.h"]),
        ["\u{E9}.a", "e.b", "Event.c", "event.h", "file2", "file10"]
    );
    assert_eq!(compare_file_names(".x", ".x"), Ordering::Equal);
}

/// Verifies: R23.4. Technique: partition, each level and each character
/// the key escapes. Oracle: specification (a collation key compares as
/// bytes as `compare_names` compares the names).
#[test]
fn collation_keys_compare_as_the_names_do() {
    let names = [
        "",
        "a",
        "A",
        "\u{C0}",
        "a\u{301}\u{316}",
        "\u{301}a",
        "a.b",
        "a1",
        "a01",
        "a10",
        "a2b",
        "a2.",
        "ab",
        "\u{FB01}",
        "fi",
        "\u{1}",
        "\u{5}x",
        "\u{6}",
        "a\u{0}",
        "a\u{2}",
        "a\u{3}",
        "a\u{4}",
        "x 007 y 02",
        "x 7 y 2",
        "\u{3B1}\u{345}",
        "n100000000000000000000000",
    ];
    for one in names {
        let key = collation_key(one);
        assert!(!key.contains('\0'), "{one:?}'s key holds a NUL");
        for other in names {
            assert_eq!(
                key.as_bytes().cmp(collation_key(other).as_bytes()),
                compare_names(one, other),
                "{one:?} against {other:?}"
            );
        }
    }
}

/// A name of the characters that matter to the order.
fn a_name() -> impl Strategy<Value = String> {
    proptest::collection::vec(
        prop::sample::select(vec![
            "a", "A", "b", "0", "1", "9", "00", ".", "#", " ", "\u{E9}", "e", "e\u{301}",
            "\u{301}", "\u{FB01}", "\u{DF}", "ss", "\u{AD}", "\u{FF11}", "~", "-", "\u{93F}",
            "\u{2026}", "\u{BD}", "\u{FF0E}", "\u{2025}", "c", "2", "\u{1}", "\u{3}", "\u{4}",
            "\u{5}", "\u{6}",
        ]),
        0..8,
    )
    .prop_map(|parts| parts.concat())
}

/// A name of plain lower-case letters and spaces, whose order is its code
/// points'.
fn plain() -> impl Strategy<Value = String> {
    "[a-z ]{0,8}"
}

/// `plain` written another way that folds alike: each letter upper case
/// or not, an accent after it or not, a soft hyphen before it or not, by
/// the bits of `choices`.
fn decorated(plain: &str, choices: &[u8]) -> String {
    let mut written = String::new();
    for (index, letter) in plain.chars().enumerate() {
        let choice = choices.get(index).copied().unwrap_or(0);
        if choice & 4 != 0 {
            written.push('\u{AD}');
        }
        written.push(if choice & 1 == 0 {
            letter
        } else {
            letter.to_ascii_uppercase()
        });
        if choice & 2 != 0 && letter != ' ' {
            written.push('\u{301}');
        }
    }
    written
}

/// A folded name of letters, digits, full stops and spaces.
fn foldable() -> impl Strategy<Value = String> {
    "[a-c0-2. ]{0,10}"
}

/// `folded`, written another way that folds alike, by the bits of
/// `choices`: a letter upper case or accented, a digit or a full stop
/// full width, three full stops an ellipsis, a soft hyphen before any.
fn written(folded: &str, choices: &[u8]) -> String {
    let characters: Vec<char> = folded.chars().collect();
    let mut written = String::new();
    let mut index = 0;
    while let Some(&character) = characters.get(index) {
        let choice = choices.get(index).copied().unwrap_or(0);
        if choice & 4 != 0 {
            written.push('\u{AD}');
        }
        if character == '.'
            && choice & 1 != 0
            && characters.get(index..index + 3) == Some(&['.'; 3])
        {
            written.push('\u{2026}');
            index += 3;
            continue;
        }
        match character {
            '.' | '0'..='9' if choice & 2 != 0 => {
                written.extend(char::from_u32(u32::from(character) + 0xFEE0));
            }
            'a'..='z' => {
                written.push(if choice & 1 == 0 {
                    character
                } else {
                    character.to_ascii_uppercase()
                });
                if choice & 2 != 0 {
                    written.push('\u{301}');
                }
            }
            _ => written.push(character),
        }
        index += 1;
    }
    written
}

/// `folded` with each number's leading zeros taken away: the letters and
/// numbers the first level weighs.
fn without_leading_zeros(folded: &str) -> String {
    let mut kept = String::new();
    let mut digits = String::new();
    for character in folded.chars().chain(['\n']) {
        if character.is_ascii_digit() {
            digits.push(character);
            continue;
        }
        let value = digits.trim_start_matches('0');
        kept.push_str(if value.is_empty() && !digits.is_empty() {
            "0"
        } else {
            value
        });
        digits.clear();
        kept.push(character);
    }
    kept
}

/// A folded name of the pieces the five departures from Files' former
/// order touch: letters a person writes with accents, in upper case or
/// as the sharp s and the final sigma fold to, full stops, spaces, and
/// numbers of any length with leading zeros among them.
fn a_folded_name() -> impl Strategy<Value = String> {
    proptest::collection::vec(
        prop_oneof!["[abs\u{3C3} .]{1,4}", "0{0,3}[0-9]{1,60}",],
        0..5,
    )
    .prop_map(|pieces| pieces.concat())
}

/// `folded`, written another way that folds alike, by the bits of
/// `choices`, one for each character: a letter upper case (1) or accented
/// (2), and `ss` the sharp s and a sigma the final sigma (8); a digit or a
/// full stop full width (2), a digit from 1 to 9 circled (16), and three
/// full stops an ellipsis (1); a soft hyphen before any (4).
fn rewritten(folded: &str, choices: &[u8]) -> String {
    let characters: Vec<char> = folded.chars().collect();
    let mut written = String::new();
    let mut index = 0;
    while let Some(&character) = characters.get(index) {
        let choice = choices.get(index).copied().unwrap_or(0);
        if choice & 4 != 0 {
            written.push('\u{AD}');
        }
        let next = characters.get(index + 1).copied();
        let mut taken = 1;
        match character {
            '.' if choice & 1 != 0 && characters.get(index..index + 3) == Some(&['.'; 3]) => {
                written.push('\u{2026}');
                taken = 3;
            }
            's' if choice & 8 != 0 && next == Some('s') => {
                written.push('\u{DF}');
                taken = 2;
            }
            '\u{3C3}' if choice & 8 != 0 => written.push('\u{3C2}'),
            '\u{3C3}' if choice & 1 != 0 => written.push('\u{3A3}'),
            '1'..='9' if choice & 16 != 0 => {
                written.extend(char::from_u32(
                    u32::from(character) - u32::from('1') + 0x2460,
                ));
            }
            '.' | '0'..='9' if choice & 2 != 0 => {
                written.extend(char::from_u32(u32::from(character) + 0xFEE0));
            }
            'a'..='z' => {
                written.push(if choice & 1 == 0 {
                    character
                } else {
                    character.to_ascii_uppercase()
                });
                if choice & 2 != 0 {
                    written.push('\u{301}');
                }
            }
            _ => written.push(character),
        }
        index += taken;
    }
    written
}

/// A part of a folded name's first level, as decision 0205's item 5
/// specifies it, ordered as the kinds and then as their contents: its
/// kind -- 0 a full stop, 1 a number, 2 a text --, a number's count of
/// digits without leading zeros, and those digits or the text's letters,
/// in the order of their code points.
type Part = (u8, usize, String);

/// The parts of a folded name, read by the specification.
fn parts_of(folded: &str) -> Vec<Part> {
    let mut parts = Vec::new();
    let mut rest = folded;
    while let Some(first) = rest.chars().next() {
        let end = if first == '.' {
            parts.push((0, 0, String::new()));
            1
        } else if first.is_ascii_digit() {
            let end = rest
                .find(|character: char| !character.is_ascii_digit())
                .unwrap_or(rest.len());
            let value = match rest[..end].trim_start_matches('0') {
                "" => "0",
                value => value,
            };
            parts.push((1, value.len(), value.to_owned()));
            end
        } else {
            let end = rest
                .find(|character: char| character == '.' || character.is_ascii_digit())
                .unwrap_or(rest.len());
            parts.push((2, 0, rest[..end].to_owned()));
            end
        };
        rest = &rest[end..];
    }
    parts
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: R23.4, M22.23, M22.27. Technique: property, over names
    /// written with each of the five departures from Files' former order
    /// -- accents and case across parts, the full case folding (the sharp
    /// s, the final sigma), the soft hyphen, compatibility digits
    /// (full-width, circled) and the ellipsis -- and numbers of any length
    /// with leading zeros. Oracle: invariant (two names' keys compare as
    /// bytes as the names compare, in a list of files too) and
    /// specification (where their letters and numbers differ, those alone
    /// decide: the parts by decision 0205's item 5).
    #[test]
    fn a_key_orders_as_the_names_compare_whatever_they_are_written_with(
        one in a_folded_name(),
        other in a_folded_name(),
        one_choices in proptest::collection::vec(any::<u8>(), 256),
        other_choices in proptest::collection::vec(any::<u8>(), 256),
    ) {
        let (first, second) = (rewritten(&one, &one_choices), rewritten(&other, &other_choices));
        prop_assert_eq!(folded(&first), one.clone());
        prop_assert_eq!(folded(&second), other.clone());
        prop_assert_eq!(
            collation_key(&first).cmp(&collation_key(&second)),
            compare_names(&first, &second)
        );
        prop_assert_eq!(
            file_collation_key(&first).cmp(&file_collation_key(&second)),
            compare_file_names(&first, &second)
        );
        let (parts, other_parts) = (parts_of(&one), parts_of(&other));
        if parts != other_parts {
            prop_assert_eq!(compare_names(&first, &second), parts.cmp(&other_parts));
        }
    }

    /// Verifies: R23.4. Technique: property. Oracle: invariant (a total
    /// order: antisymmetric, equal only for equal names, transitive).
    #[test]
    fn names_are_in_a_total_order(one in a_name(), two in a_name(), three in a_name()) {
        prop_assert_eq!(compare_names(&one, &two), compare_names(&two, &one).reverse());
        prop_assert_eq!(compare_names(&one, &two) == Ordering::Equal, one == two);
        let mut names = [one, two, three];
        names.sort_by(|a, b| compare_names(a, b));
        prop_assert_ne!(compare_names(&names[0], &names[2]), Ordering::Greater);
    }

    /// Verifies: R23.4, M22.23, M22.27. Technique: property. Oracle:
    /// invariant (the order of a list of files is a total order, a name
    /// that begins with `.` or `#` after every other, and its keys' bytes
    /// the same order).
    #[test]
    fn file_names_are_in_a_total_order(one in a_name(), two in a_name(), three in a_name()) {
        let last = |name: &str| name.starts_with(['.', '#']);
        prop_assert_eq!(compare_file_names(&one, &two), compare_file_names(&two, &one).reverse());
        prop_assert_eq!(compare_file_names(&one, &two) == Ordering::Equal, one == two);
        if last(&one) == last(&two) {
            prop_assert_eq!(compare_file_names(&one, &two), compare_names(&one, &two));
        } else {
            prop_assert_eq!(compare_file_names(&one, &two), last(&one).cmp(&last(&two)));
        }
        prop_assert_eq!(
            file_collation_key(&one).cmp(&file_collation_key(&two)),
            compare_file_names(&one, &two)
        );
        let mut names = [one, two, three];
        names.sort_by(|a, b| compare_file_names(a, b));
        prop_assert_ne!(compare_file_names(&names[0], &names[2]), Ordering::Greater);
    }

    /// Verifies: R23.4. Technique: property. Oracle: invariant (two
    /// names' collation keys compare as bytes as the names compare).
    #[test]
    fn a_collation_key_orders_as_the_names_do(one in a_name(), two in a_name()) {
        let (key, other_key) = (collation_key(&one), collation_key(&two));
        prop_assert_eq!(key.as_bytes().cmp(other_key.as_bytes()), compare_names(&one, &two));
        prop_assert!(!key.contains('\0'));
    }

    /// Verifies: R23.4. Technique: property. Oracle: specification (the
    /// first level decides alone: plain letters in the order of their
    /// code points, whatever accents, case and ignorable code points they
    /// are written with).
    #[test]
    fn accents_case_and_ignorables_never_outweigh_the_letters(
        one in plain(),
        other in plain(),
        one_choices in proptest::collection::vec(any::<u8>(), 8),
        other_choices in proptest::collection::vec(any::<u8>(), 8),
    ) {
        prop_assume!(one != other);
        prop_assert_eq!(
            compare_names(&decorated(&one, &one_choices), &decorated(&other, &other_choices)),
            one.cmp(&other)
        );
    }

    /// Verifies: R23.4. Technique: property. Oracle: specification (a
    /// number by its value, whatever text stands before and after it).
    #[test]
    fn a_number_sorts_by_its_value(
        before in "[a-z]{0,4}",
        after in "[a-z]{0,4}",
        smaller in any::<u64>(),
        larger in any::<u64>(),
    ) {
        prop_assume!(smaller < larger);
        prop_assert_eq!(
            compare_names(&format!("{before}{smaller}{after}"), &format!("{before}{larger}{after}")),
            Ordering::Less
        );
    }

    /// Verifies: R23.4. Technique: property. Oracle: invariant (two
    /// names that fold alike stand together: a name between them has the
    /// same letters and numbers, their leading zeros aside).
    #[test]
    fn names_that_fold_alike_stand_together(
        folded_name in foldable(),
        one_choices in proptest::collection::vec(any::<u8>(), 10),
        other_choices in proptest::collection::vec(any::<u8>(), 10),
        between in a_name(),
    ) {
        let (one, other) = (written(&folded_name, &one_choices), written(&folded_name, &other_choices));
        prop_assert_eq!(folded(&one), folded_name.clone());
        prop_assert_eq!(folded(&other), folded_name.clone());
        let (low, high) = if compare_names(&one, &other) == Ordering::Greater {
            (other, one)
        } else {
            (one, other)
        };
        if compare_names(&low, &between) == Ordering::Less
            && compare_names(&between, &high) == Ordering::Less
        {
            prop_assert_eq!(
                without_leading_zeros(&folded(&between)),
                without_leading_zeros(&folded_name)
            );
        }
    }
}
