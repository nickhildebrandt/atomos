// SPDX-License-Identifier: GPL-3.0-or-later

//! The weight the large-file policy reads of a text (measurement 0483): its
//! characters and its longest line's, counted slice by slice as a read
//! moves the text in, lines ended as GTK's text buffer ends them; and the
//! one bound on a line shown, past which a line is broken to be shown
//! (the desktop's rule R12.7).

use atomos_text_editor_model::weight::{
    BREAK, LINE_BOUND, Place, Weight, Wrapped, Wrapping, end_of_lines,
};
use proptest::prelude::*;

/// The lines of `text` as GTK's buffer parts them, Pango's paragraphs -- at
/// `\r\n`, `\r`, `\n` and U+2029 -- written independently of the module:
/// character by character, a carriage return looking at the character
/// after it.
fn pango_paragraphs(text: &str) -> Vec<String> {
    let mut lines = vec![String::new()];
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '\r' => {
                if characters.peek() == Some(&'\n') {
                    characters.next();
                }
                lines.push(String::new());
            }
            '\n' | '\u{2029}' => lines.push(String::new()),
            other => lines
                .last_mut()
                .into_iter()
                .for_each(|line| line.push(other)),
        }
    }
    lines
}

/// The oracle's weight of `text`: its characters, and its longest line's.
fn weighed(text: &str) -> (u64, u64) {
    let count = |text: &str| u64::try_from(text.chars().count()).unwrap_or(u64::MAX);
    let longest = pango_paragraphs(text)
        .iter()
        .map(|line| count(line))
        .max()
        .unwrap_or(0);
    (count(text), longest)
}

/// Verifies: R12.6. Technique: partition, boundary. Oracle: specification.
///
/// A text's weight counts its characters and its longest line's as GTK's
/// buffer ends lines -- `\n`, `\r`, `\r\n` as one end, U+2029 --, the end
/// not counted, the last line though it has none: each line end a
/// partition, and the empty text, one line end alone, a longest line
/// first, last and between; the counts worked out by hand.
#[test]
fn a_text_weighs_its_characters_and_its_longest_line_as_gtk_ends_lines() {
    let cases: [(&str, u64, u64); 11] = [
        ("", 0, 0),
        ("\n", 1, 0),
        ("abc", 3, 3),
        ("abcd\nab", 7, 4),
        ("ab\nabcd", 7, 4),
        ("ab\nabcde\nab", 11, 5),
        ("ab\r\nabc", 7, 3),
        ("abc\rab", 6, 3),
        ("ab\u{2029}abcd", 7, 4),
        // U+2028 LINE SEPARATOR ends no line in GTK's buffer.
        ("ab\u{2028}abcd", 7, 7),
        // Characters, not bytes: four of two bytes each.
        ("\u{e4}\u{f6}\u{fc}\u{df}\nab", 7, 4),
    ];
    for (text, characters, longest) in cases {
        let weight = Weight::of(text);
        assert_eq!(
            (weight.characters(), weight.longest_line()),
            (characters, longest),
            "{text:?}"
        );
    }
}

/// Verifies: R12.6. Technique: boundary. Oracle: relation.
///
/// The weight a read counts slice by slice is the whole text's, wherever
/// its slices end -- a line's characters carried from one slice into the
/// next, `\r\n` parted between two: every place one cut can part a text
/// holding each line end, held to the weight of the whole counted at once.
#[test]
fn a_text_weighs_the_same_cut_anywhere() {
    let text = "first line\r\nsecond, the longest of all\rthird\u{2029}\u{e4}\nlast";
    let whole = Weight::of(text);
    for (at, _) in text.char_indices().skip(1) {
        let (before, after) = text.split_at(at);
        let mut weight = Weight::default();
        weight.add(before);
        weight.add(after);
        assert_eq!(weight, whole, "cut at {at}");
    }
}

/// Verifies: R12.6. Technique: partition, boundary. Oracle: specification.
///
/// A read's step of lines ends after the line ends it counts, each of
/// `\r\n` taken whole, and a text with fewer has none: each line end a
/// partition, and no lines asked for, as many as the text has, one more;
/// the places counted by hand.
#[test]
fn a_step_of_lines_ends_after_their_line_ends() {
    let text = "ab\r\ncd\ref\u{2029}gh\nij";
    let cases: [(usize, Option<usize>); 6] = [
        (0, Some(0)),
        (1, Some(4)),
        (2, Some(7)),
        (3, Some(12)),
        (4, Some(15)),
        (5, None),
    ];
    for (count, end) in cases {
        assert_eq!(end_of_lines(text, count), end, "{count} lines");
    }
}

/// The bound on a line shown as a count of characters to build texts of.
fn bound() -> usize {
    usize::try_from(LINE_BOUND).unwrap_or(usize::MAX)
}

/// `text` wrapped in the slices `places` part it into, in bytes: the text
/// shown, and where its breaks stand.
fn wrapped_in_slices(text: &str, places: &[usize]) -> (String, Option<Wrapped>) {
    let mut wrapping = Wrapping::default();
    let mut shown = String::new();
    let mut from = 0;
    for place in places.iter().copied().chain(std::iter::once(text.len())) {
        shown.push_str(&wrapping.wrap(&text[from..place]));
        from = place;
    }
    (shown, wrapping.ended(Weight::of(text)))
}

/// Verifies: R12.7. Technique: boundary. Oracle: specification.
///
/// The one bound on a line shown, in C-DEPTH-1's form: a line of
/// [`LINE_BOUND`] characters is shown as it is, and no text is wrapped;
/// one of a character more is shown broken once, before its last
/// character, and the text is wrapped, its longest line named; a line of
/// the bound ended by each line end, and followed by more, is not broken
/// at its end.
#[test]
fn a_line_of_the_bound_is_shown_whole_and_one_past_it_is_broken_once() {
    let at = "x".repeat(bound());
    let mut wrapping = Wrapping::default();
    assert_eq!(wrapping.wrap(&at), at.as_str());
    assert_eq!(wrapping.ended(Weight::of(&at)), None);
    for end in ["\n", "\r", "\r\n", "\u{2029}"] {
        let text = format!("{at}{end}{at}");
        let (shown, wrapped) = wrapped_in_slices(&text, &[]);
        assert_eq!((shown.as_str(), wrapped), (text.as_str(), None), "{end:?}");
    }
    let past = format!("{at}y");
    let (shown, wrapped) = wrapped_in_slices(&past, &[]);
    assert_eq!(shown, format!("{at}{BREAK}y"));
    let wrapped = wrapped.unwrap_or_else(|| panic!("a line past the bound was not wrapped"));
    assert_eq!(wrapped.longest(), LINE_BOUND + 1);
    assert_eq!(wrapped.breaks(), 1);
    assert!(wrapped.breaks_at(LINE_BOUND));
    assert!(!wrapped.breaks_at(LINE_BOUND - 1));
    assert!(!wrapped.breaks_at(LINE_BOUND + 1));
    assert_eq!(wrapped.unwrapped(&shown, 0), past.as_str());
}

/// Verifies: R12.7. Technique: boundary. Oracle: specification.
///
/// A break falls where the characters of the line shown reach the bound,
/// wherever the read's slices end: a slice that ends with the bound's last
/// character puts no break at its end, and the next slice puts it before
/// its first character -- but where that character ends the line --; a
/// line of many times the bound is broken after every [`LINE_BOUND`]
/// characters, of several bytes as of one.
#[test]
fn a_line_is_broken_every_bound_characters_wherever_its_slices_end() {
    let at = "\u{e4}".repeat(bound());
    let mut wrapping = Wrapping::default();
    assert_eq!(wrapping.wrap(&at), at.as_str());
    assert_eq!(wrapping.wrap("\n"), "\n");
    assert_eq!(wrapping.wrap(&at), at.as_str());
    assert_eq!(wrapping.wrap("\u{1f600}"), format!("{BREAK}\u{1f600}"));
    let thrice = "z".repeat(3 * bound() + 2);
    let (shown, wrapped) = wrapped_in_slices(&thrice, &[bound() / 2, 2 * bound()]);
    let lines: Vec<usize> = shown
        .split(BREAK)
        .map(|line| line.chars().count())
        .collect();
    assert_eq!(lines, vec![bound(), bound(), bound(), 2]);
    let wrapped = wrapped.unwrap_or_else(|| panic!("a line past the bound was not wrapped"));
    assert_eq!(wrapped.breaks(), 3);
    assert_eq!(wrapped.unwrapped(&shown, 0), thrice.as_str());
}

/// Verifies: R12.7. Technique: partition. Oracle: specification.
///
/// What a wrapped text is saved as is read from its text shown a part at a
/// time, each part from where it begins: a part without a break is itself,
/// a part of the break alone is nothing, and the parts laid together --
/// cut before, at and after a break -- are the text as it was read.
#[test]
fn a_wrapped_text_is_read_back_part_by_part_without_its_breaks() {
    let text = format!("ab\n{}\ncd", "q".repeat(2 * bound() + 1));
    let (shown, wrapped) = wrapped_in_slices(&text, &[]);
    let wrapped = wrapped.unwrap_or_else(|| panic!("a line past the bound was not wrapped"));
    let first = 3 + bound();
    let characters: Vec<char> = shown.chars().collect();
    let part = |from: usize, to: usize| characters[from..to].iter().collect::<String>();
    let at = |offset: usize| u64::try_from(offset).unwrap_or(u64::MAX);
    assert_eq!(wrapped.unwrapped(&part(0, first), 0), part(0, first));
    assert_eq!(wrapped.unwrapped(&part(first, first + 1), at(first)), "");
    let mut read = String::new();
    let cuts = [0, 1, first, first + 1, first + 2, characters.len()];
    for pair in cuts.windows(2) {
        read.push_str(&wrapped.unwrapped(&part(pair[0], pair[1]), at(pair[0])));
    }
    assert_eq!(read, text);
}

/// Verifies: R12.7. Technique: boundary. Oracle: specification.
///
/// A place in a wrapped text is the same character read and shown: the
/// line read is its line shown less the breaks before it, and its column
/// counts the characters of its line before its breaks -- the character
/// before a break, the one after it, a line's end past two breaks, and
/// the line after, each taken to where it is shown and back.
#[test]
fn a_place_in_a_wrapped_text_is_the_same_character_read_and_shown() {
    let text = format!("ab\n{}\ncd", "q".repeat(2 * bound() + 1));
    let (_, wrapped) = wrapped_in_slices(&text, &[]);
    let wrapped = wrapped.unwrap_or_else(|| panic!("a line past the bound was not wrapped"));
    let place = |line: u64, column: u64| Place { line, column };
    // Read, shown, and the shown place's character offset.
    let cases = [
        (place(0, 1), place(0, 1), 1),
        (
            place(1, LINE_BOUND - 1),
            place(1, LINE_BOUND - 1),
            2 + LINE_BOUND,
        ),
        (place(1, LINE_BOUND), place(2, 0), 4 + LINE_BOUND),
        (place(1, 2 * LINE_BOUND), place(3, 0), 5 + 2 * LINE_BOUND),
        (
            place(1, 2 * LINE_BOUND + 1),
            place(3, 1),
            6 + 2 * LINE_BOUND,
        ),
        (place(2, 1), place(4, 1), 8 + 2 * LINE_BOUND),
    ];
    for (read, shown, at) in cases {
        assert_eq!(wrapped.shown_place(read), shown, "{read:?}");
        assert_eq!(wrapped.read_place(at, shown), read, "{shown:?}");
    }
    // A column past its line's end stays past the end of its last part.
    assert_eq!(
        wrapped.shown_place(place(1, 3 * LINE_BOUND)),
        place(3, LINE_BOUND)
    );
}

/// The place of each character of `text`, as GTK's buffer parts its lines
/// ([`pango_paragraphs`]), and whether it belongs to a line's end.
fn places_of(text: &str) -> Vec<(Place, bool)> {
    let mut places = Vec::new();
    let mut place = Place::default();
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        let ends = matches!(character, '\r' | '\n' | '\u{2029}');
        places.push((place, ends));
        if character == '\r' && characters.peek() == Some(&'\n') {
            characters.next();
            places.push((
                Place {
                    column: place.column + 1,
                    ..place
                },
                true,
            ));
        }
        if ends {
            place = Place {
                line: place.line + 1,
                column: 0,
            };
        } else {
            place.column += 1;
        }
    }
    places
}

/// The places of `text`, in bytes, that `cuts` pick among its character
/// boundaries, in ascending order.
fn char_places(text: &str, cuts: &[prop::sample::Index]) -> Vec<usize> {
    let mut places: Vec<usize> = cuts
        .iter()
        .map(|cut| cut.index(text.len() + 1))
        .filter(|place| text.is_char_boundary(*place))
        .collect();
    places.sort_unstable();
    places
}

/// Text of a few lines, each a run of one character of one to four bytes,
/// from empty to three times the bound long, ended by every kind of line
/// end or by none -- U+2028 ending no line --: lines below, at and past
/// the bound and twice the bound, and ends a slice may part.
fn long_lines() -> impl Strategy<Value = String> {
    let bound = bound();
    let length = prop_oneof![
        0..=3 * bound,
        Just(bound),
        Just(bound + 1),
        Just(2 * bound),
        Just(2 * bound + 1),
    ];
    let line = (
        length,
        prop::sample::select(vec!['a', '\u{e4}', '\u{20ac}', '\u{1f600}']),
        prop::sample::select(vec!["\n", "\r", "\r\n", "\u{2029}", "\u{2028}", ""]),
    )
        .prop_map(|(length, character, end)| {
            let mut line: String = std::iter::repeat_n(character, length).collect();
            line.push_str(end);
            line
        });
    proptest::collection::vec(line, 0..5).prop_map(|lines| lines.concat())
}

/// Text of every kind of line end and of characters one to four bytes
/// long, short lines and long.
fn texts() -> impl Strategy<Value = String> {
    "([a-z\u{e4}\u{20ac}\u{1f600}]{0,40}(\r\n|\r|\n|\u{2029}|\u{2028})){0,12}[a-z]{0,20}"
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: R12.6. Technique: property. Oracle: specification.
    ///
    /// A text's weight, counted in any slices, is its characters and its
    /// longest line's as GTK ends lines: texts of every line end and their
    /// cuts into slices, held to an independent count of the whole text,
    /// character by character ([`weighed`]).
    #[test]
    fn a_text_weighs_as_its_lines_counted_one_by_one_in_any_slices(
        text in texts(),
        cuts in proptest::collection::vec(any::<prop::sample::Index>(), 0..6),
    ) {
        let mut places: Vec<usize> = cuts
            .iter()
            .map(|cut| cut.index(text.len() + 1))
            .filter(|place| text.is_char_boundary(*place))
            .collect();
        places.sort_unstable();
        let mut weight = Weight::default();
        let mut from = 0;
        for place in places.into_iter().chain(std::iter::once(text.len())) {
            weight.add(&text[from..place]);
            from = place;
        }
        prop_assert_eq!((weight.characters(), weight.longest_line()), weighed(&text));
    }

    /// Verifies: R12.7. Technique: property. Oracle: specification.
    ///
    /// Wrapped in any slices, a text is shown the same however it is
    /// sliced, with no line longer than the bound, broken only where a line
    /// passes it -- as many breaks as its lines, counted one by one
    /// ([`pango_paragraphs`]), pass the bound --, and wrapped exactly where
    /// its longest line passes the bound, which it names; taken back without
    /// its breaks, in any parts, it is the text as it was read.
    #[test]
    fn a_wrapped_text_shows_no_line_past_the_bound_and_reads_back_as_it_was(
        text in long_lines(),
        cuts in proptest::collection::vec(any::<prop::sample::Index>(), 0..6),
        parts in proptest::collection::vec(any::<prop::sample::Index>(), 0..6),
    ) {
        let (shown, wrapped) = wrapped_in_slices(&text, &char_places(&text, &cuts));
        prop_assert_eq!(&wrapped_in_slices(&text, &[]).0, &shown);
        let bound = bound();
        prop_assert!(pango_paragraphs(&shown).iter().all(|line| line.chars().count() <= bound));
        let breaks: usize = pango_paragraphs(&text)
            .iter()
            .map(|line| line.chars().count().saturating_sub(1) / bound)
            .sum();
        prop_assert_eq!(wrapped.as_ref().map_or(0, Wrapped::breaks), breaks);
        let longest = weighed(&text).1;
        prop_assert_eq!(wrapped.as_ref().map(Wrapped::longest), (longest > LINE_BOUND).then_some(longest));
        let Some(wrapped) = wrapped else {
            prop_assert_eq!(shown, text);
            return Ok(());
        };
        let mut read = String::new();
        let mut from = 0;
        let mut offset = 0_u64;
        for place in char_places(&shown, &parts).into_iter().chain(std::iter::once(shown.len())) {
            let part = &shown[from..place];
            read.push_str(&wrapped.unwrapped(part, offset));
            offset += u64::try_from(part.chars().count()).unwrap_or(u64::MAX);
            from = place;
        }
        prop_assert_eq!(read, text);
    }

    /// Verifies: R12.7. Technique: property. Oracle: specification.
    ///
    /// Every character of a wrapped text that is no line end stands at the
    /// same place read and shown: its place in the text read, taken to the
    /// text shown, is where the same character stands there, and taken back
    /// from there, with its offset shown, is its place read -- the places
    /// counted character by character, independently ([`places_of`]).
    #[test]
    fn a_wrapped_text_s_characters_are_at_the_same_places_read_and_shown(
        text in long_lines(),
    ) {
        let (shown, wrapped) = wrapped_in_slices(&text, &[]);
        let Some(wrapped) = wrapped else {
            return Ok(());
        };
        let read = places_of(&text);
        let shown_places = places_of(&shown);
        let mut read_places = read.iter();
        for (offset, (shown_place, _)) in shown_places.iter().enumerate() {
            let at = u64::try_from(offset).unwrap_or(u64::MAX);
            if wrapped.breaks_at(at) {
                continue;
            }
            let Some((read_place, ends)) = read_places.next() else {
                return Err(TestCaseError::fail("more characters shown than read"));
            };
            if *ends {
                continue;
            }
            prop_assert_eq!(wrapped.shown_place(*read_place), *shown_place);
            prop_assert_eq!(wrapped.read_place(at, *shown_place), *read_place);
        }
        prop_assert!(read_places.next().is_none());
    }

    /// Verifies: R12.6. Technique: property. Oracle: specification.
    ///
    /// The first `count` lines of a text end where the text before holds
    /// `count` line ends and the text after begins a line, wherever they
    /// are, and nowhere where it holds fewer: texts of every line end and
    /// counts of lines, held to the lines counted one by one
    /// ([`pango_paragraphs`]).
    #[test]
    fn a_step_of_lines_ends_where_its_lines_do(text in texts(), count in 0_usize..16) {
        let ends = pango_paragraphs(&text).len() - 1;
        match end_of_lines(&text, count) {
            Some(end) => {
                prop_assert!(count <= ends);
                let (before, after) = text.split_at(end);
                prop_assert_eq!(pango_paragraphs(before).len() - 1, count);
                prop_assert_eq!(pango_paragraphs(before).len() + pango_paragraphs(after).len() - 1, ends + 1);
            }
            None => prop_assert!(count > ends),
        }
    }
}
