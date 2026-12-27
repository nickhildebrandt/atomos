// SPDX-License-Identifier: Apache-2.0

//! The grammar, read through `events::read` and `read`: each text the
//! subset holds with its exact events and the bytes each covers, and each
//! refusal with the place and the words it is said in.

use atomos_error::said;
use atomos_yaml::events::{self, Event, Notation, Style};
use atomos_yaml::{Construct, Kind, LONGEST_KEY, MOST_BYTES, MOST_DEPTH, MOST_VALUES};

/// The events of `text`, each as its bytes and what it is: `+map`, `-map`,
/// `+seq`, `-seq` (`[]` or `{}` after a start in brackets), a scalar's
/// style and text, or a comment's text after `#`.
fn described(text: &str) -> Vec<String> {
    let read = events::read(text).unwrap_or_else(|error| panic!("{text:?}: {}", said(&error)));
    read.into_iter()
        .map(|(event, span)| {
            let what = match event {
                Event::Scalar { text, style } => {
                    let style = match style {
                        Style::Plain => "plain",
                        Style::SingleQuoted => "single",
                        Style::DoubleQuoted => "double",
                        Style::Literal => "literal",
                    };
                    format!("{style} {text:?}")
                }
                Event::SequenceStart(Notation::Block) => "+seq".to_owned(),
                Event::SequenceStart(Notation::Flow) => "+seq[]".to_owned(),
                Event::SequenceEnd => "-seq".to_owned(),
                Event::MappingStart(Notation::Block) => "+map".to_owned(),
                Event::MappingStart(Notation::Flow) => "+map{}".to_owned(),
                Event::MappingEnd => "-map".to_owned(),
                Event::Comment(comment) => format!("#{comment}"),
            };
            format!("{}..{} {what}", span.start, span.end)
        })
        .collect()
}

/// That each text reads as its events, as [`described`] says them.
fn assert_events(cases: &[(&str, &[&str])]) {
    for (text, expected) in cases {
        assert_eq!(described(text), *expected, "{text:?}");
    }
}

#[test]
fn a_scalar_alone_is_one_event_of_its_text() {
    assert_events(&[
        ("", &[]),
        ("\n\n", &[]),
        ("# only\n", &["0..6 # only"]),
        ("~", &["0..1 plain \"~\""]),
        ("'it''s'\n", &["0..7 single \"it's\""]),
        ("\u{feff}x\n", &["3..4 plain \"x\""]),
    ]);
}

#[test]
fn a_table_in_a_block_starts_at_its_first_key_and_ends_after_its_last_value() {
    assert_events(&[
        (
            "a: 1\n",
            &[
                "0..0 +map",
                "0..1 plain \"a\"",
                "3..4 plain \"1\"",
                "4..4 -map",
            ],
        ),
        // A null written as nothing is empty, right after its `:`.
        (
            "a:\nb: ~\n",
            &[
                "0..0 +map",
                "0..1 plain \"a\"",
                "2..2 plain \"\"",
                "3..4 plain \"b\"",
                "6..7 plain \"~\"",
                "7..7 -map",
            ],
        ),
        // A plain scalar holds a `:` and a `#` that no space separates.
        (
            "url: http://x:80/a#b  # c\n",
            &[
                "0..0 +map",
                "0..3 plain \"url\"",
                "5..20 plain \"http://x:80/a#b\"",
                "20..20 -map",
                "22..25 # c",
            ],
        ),
        (
            "a:\t1\t# c\n",
            &[
                "0..0 +map",
                "0..1 plain \"a\"",
                "3..4 plain \"1\"",
                "4..4 -map",
                "5..8 # c",
            ],
        ),
        (
            "\u{e9}: \u{fc}\n",
            &[
                "0..0 +map",
                "0..2 plain \"\u{e9}\"",
                "4..6 plain \"\u{fc}\"",
                "6..6 -map",
            ],
        ),
    ]);
}

#[test]
fn a_list_in_a_block_starts_at_its_first_dash() {
    assert_events(&[
        // A null written as nothing is empty, right after its `-`.
        (
            "- a\n-\n- 'b'\n",
            &[
                "0..0 +seq",
                "2..3 plain \"a\"",
                "5..5 plain \"\"",
                "8..11 single \"b\"",
                "11..11 -seq",
            ],
        ),
        (
            "a:\n  - x\n  - y\n",
            &[
                "0..0 +map",
                "0..1 plain \"a\"",
                "5..5 +seq",
                "7..8 plain \"x\"",
                "13..14 plain \"y\"",
                "14..14 -seq",
                "14..14 -map",
            ],
        ),
        // A list may stand as deep as the key it belongs to.
        (
            "a:\n- x\nb: 1\n",
            &[
                "0..0 +map",
                "0..1 plain \"a\"",
                "3..3 +seq",
                "5..6 plain \"x\"",
                "6..6 -seq",
                "7..8 plain \"b\"",
                "10..11 plain \"1\"",
                "11..11 -map",
            ],
        ),
        (
            "- a: 1\n  b: 2\n- - c\n  - d\n",
            &[
                "0..0 +seq",
                "2..2 +map",
                "2..3 plain \"a\"",
                "5..6 plain \"1\"",
                "9..10 plain \"b\"",
                "12..13 plain \"2\"",
                "13..13 -map",
                "16..16 +seq",
                "18..19 plain \"c\"",
                "24..25 plain \"d\"",
                "25..25 -seq",
                "25..25 -seq",
            ],
        ),
        (
            "-\n  a: 1\n",
            &[
                "0..0 +seq",
                "4..4 +map",
                "4..5 plain \"a\"",
                "7..8 plain \"1\"",
                "8..8 -map",
                "8..8 -seq",
            ],
        ),
    ]);
}

#[test]
fn a_collection_in_brackets_starts_and_ends_at_its_brackets() {
    assert_events(&[
        (
            "[a, 'b', \"c\\n\", [], {}]",
            &[
                "0..1 +seq[]",
                "1..2 plain \"a\"",
                "4..7 single \"b\"",
                "9..14 double \"c\\n\"",
                "16..17 +seq[]",
                "17..18 -seq",
                "20..21 +map{}",
                "21..22 -map",
                "22..23 -seq",
            ],
        ),
        (
            "{a: 1, b: , \"c\":2}",
            &[
                "0..1 +map{}",
                "1..2 plain \"a\"",
                "4..5 plain \"1\"",
                "7..8 plain \"b\"",
                "9..9 plain \"\"",
                "12..15 double \"c\"",
                "16..17 plain \"2\"",
                "17..18 -map",
            ],
        ),
        (
            "{\"a\": [1, 2.5, true, null]}",
            &[
                "0..1 +map{}",
                "1..4 double \"a\"",
                "6..7 +seq[]",
                "7..8 plain \"1\"",
                "10..13 plain \"2.5\"",
                "15..19 plain \"true\"",
                "21..25 plain \"null\"",
                "25..26 -seq",
                "26..27 -map",
            ],
        ),
    ]);
}

#[test]
fn a_literal_block_runs_from_its_bar_to_its_last_line_of_text() {
    assert_events(&[
        (
            "a: |\n  x\n   y\n\nb: |-\n  z\n",
            &[
                "0..0 +map",
                "0..1 plain \"a\"",
                "3..13 literal \"x\\n y\\n\"",
                "15..16 plain \"b\"",
                "18..24 literal \"z\"",
                "24..24 -map",
            ],
        ),
        // Kept, to the end of its last line, of white space too.
        (
            "- |+\n  x\n\n",
            &["0..0 +seq", "2..9 literal \"x\\n\\n\"", "9..9 -seq"],
        ),
        (
            "a: |2\n    x\n",
            &[
                "0..0 +map",
                "0..1 plain \"a\"",
                "3..11 literal \"  x\\n\"",
                "11..11 -map",
            ],
        ),
        // Its header's comment comes right after it, before the end of the
        // table it is the last value of.
        (
            "a: | # c\n  x\n",
            &[
                "0..0 +map",
                "0..1 plain \"a\"",
                "3..12 literal \"x\\n\"",
                "5..8 # c",
                "12..12 -map",
            ],
        ),
    ]);
}

#[test]
fn a_comment_comes_before_the_next_node_and_after_the_ends_before_it() {
    assert_events(&[(
        "# top\na: 1 # one\n# between\nb: [x, # in\n  y]\n# end\n",
        &[
            "0..5 # top",
            "6..6 +map",
            "6..7 plain \"a\"",
            "9..10 plain \"1\"",
            "11..16 # one",
            "17..26 # between",
            "27..28 plain \"b\"",
            "30..31 +seq[]",
            "31..32 plain \"x\"",
            "34..38 # in",
            "41..42 plain \"y\"",
            "42..43 -seq",
            "43..43 -map",
            "44..49 # end",
        ],
    )]);
}

#[test]
fn a_scalar_borrows_its_text_where_it_is_written_as_it_is() {
    let read = events::read("[a, 'b', 'c''d', \"e\", \"f\\tg\"]").expect("reads");
    let borrowed: Vec<bool> = read
        .iter()
        .filter_map(|(event, _)| match event {
            Event::Scalar { text, .. } => Some(matches!(text, std::borrow::Cow::Borrowed(_))),
            _ => None,
        })
        .collect();
    assert_eq!(borrowed, [true, true, false, true, false]);
}

/// The messages of the constructs left out, after the place.
const ANCHOR: &str =
    "an anchor (`&`): atomos's YAML has no anchors and aliases -- write the value where it is used";
const ALIAS: &str =
    "an alias (`*`): atomos's YAML has no anchors and aliases -- write the value where it is used";
const TAG: &str = "a tag (`!`): atomos's YAML has no tags -- the field says what its value is";
const DIRECTIVE: &str =
    "a directive (`%`): atomos reads one version of YAML, and a file says nothing of it";
const MARKER: &str = "a document marker (`---` or `...`): a file is one document, with nothing \
                      before or after it";
const EXPLICIT_KEY: &str = "an explicit key (`? `): write the key on its line -- `key: value`";
const FOLDED: &str = "a folded block scalar (`>`): write text over several lines as a literal one \
                      (`|`), which keeps every line as written";
const PLAIN_OVER_LINES: &str = "a value continued on the next line: write it on one line, in \
                                quotes where it holds `: ` or ` #`, or as a literal block (`|`) \
                                over several";
const QUOTED_OVER_LINES: &str = "a quoted value over several lines: close the quote on its line, \
                                 or write the text as a literal block (`|`)";
const KEY_OVER_LINES: &str = "a key over several lines: a key is written on its line";
const COLLECTION_KEY: &str = "a list or a table as a key: a key is one word or one quoted text";
const PAIR_IN_LIST: &str =
    "a `key: value` inside a list's brackets: write it in braces -- `[{key: value}]`";
const KEY_WITHOUT_COLON: &str = "a key in braces without `: ` after it: write `{key: value}`, a \
                                 space after the colon, and `~` for no value";
const BLOCK_IN_FLOW: &str = "a block scalar or a list item inside brackets: inside brackets, a \
                             value is one word, one quoted text, or one list or table in brackets";
/// The messages of the other refusals of the grammar, after the place.
const CARRIAGE_RETURN: &str = "a carriage return: atomos reads lines that end with a line feed \
                               alone, as Unix writes them -- save the file with Unix line endings";
const TAB: &str = "a tab where YAML counts the indentation: indent with spaces";
const EMPTY_ENTRY: &str = "a `,` with no entry before it";
const ESCAPE: &str = "an escape YAML does not have: a backslash in double quotes begins one of \
                      \\\\ \\\" \\/ \\0 \\a \\b \\t \\n \\v \\f \\r \\e \\N \\_ \\L \\P, \\x with \
                      two hexadecimal digits, \\u with four or \\U with eight -- write a \
                      backslash as \\\\";
const BLOCK_HEADER: &str = "a block scalar's header holds `|`, then at most a `+` or `-` and an \
                            indentation from 1 to 9, then a comment if any";
const BLOCK_INDENTATION: &str = "a line of spaces before the block's first line of text that is \
                                 longer than that line's indentation: give the block its \
                                 indentation -- `|2` -- or take the spaces out";
const COMMENT_AGAINST_VALUE: &str =
    "a `#` right after a value: a comment stands apart from it, after a space";
const AFTER_VALUE: &str = "more after a complete value on its line: a value is one word, one \
                           quoted text, or one list or table in brackets";
const NOT_AN_ENTRY: &str = "expected a `key: value` line here, like the lines above it";
const ITEM_AMONG_ENTRIES: &str = "a list item among `key: value` lines: indent the list under the \
                                  key it belongs to";
const ENTRY_AFTER_KEY: &str = "a `key: value` after a key on its line: put it on the next line, \
                               indented under the key, or in braces -- `{key: value}`";
const ITEM_AFTER_KEY: &str = "a list item after a key on its line: start the list on the next \
                              line, or write it in brackets -- `[a, b]`";
const NO_KEY: &str = "a `:` with no key before it";
const UNSPACED_COLON: &str = "a `:` after a key with no space after it, which readers of YAML \
                              read three ways: write a space after it -- `key: value`";
const INDENTATION: &str = "a line indented deeper than the value above it, or as no line above \
                           it: indent a key under the key it belongs to, and a list item under \
                           its key";
const FLOW_INDENTATION: &str = "a line inside brackets indented no deeper than the key or the \
                                dash the brackets belong to: indent it deeper, with spaces";
const SECOND_VALUE: &str = "a second value after the one the file holds: a file is one value -- \
                            `key: value` lines, a list, or a single value";

/// A text refused: where, why, and the words it is said in.
struct Refusal {
    text: String,
    line: u64,
    column: u64,
    kind: Kind,
    message: String,
}

/// A refusal of `text` at `line` and `column`, said in `message`.
fn refusal(text: &str, line: u64, column: u64, kind: Kind, message: &str) -> Refusal {
    Refusal {
        text: text.to_owned(),
        line,
        column,
        kind,
        message: message.to_owned(),
    }
}

/// The refusals of characters: a character no text holds, and a tab where
/// YAML counts indentation.
fn refusals_of_characters() -> Vec<Refusal> {
    let mut refusals = vec![
        refusal("a: 1\r\n", 1, 5, Kind::CarriageReturn, CARRIAGE_RETURN),
        refusal("a:\n\tb: 1\n", 2, 1, Kind::Tab, TAB),
        refusal("a:\n  \tb: 1\n", 2, 3, Kind::Tab, TAB),
        refusal("- \tx\n", 1, 3, Kind::Tab, TAB),
        refusal("a: |\n  x\n\tb: 1\n", 3, 1, Kind::Tab, TAB),
        refusal("[a]\n\tb\n", 2, 1, Kind::Tab, TAB),
    ];
    // Each character a text cannot hold, where it stands in a value.
    for character in [
        '\u{1}', '\u{7f}', '\u{85}', '\u{feff}', '\u{fffe}', '\u{ffff}',
    ] {
        let message = format!(
            "the character U+{:04X}, which a YAML file cannot hold as it is: write it as an \
             escape inside double quotes",
            u32::from(character)
        );
        let text = format!("a: {character}\n");
        refusals.push(refusal(&text, 1, 4, Kind::Character(character), &message));
    }
    refusals
}

/// The refusals of the constructs of YAML the subset leaves out.
fn refusals_of_constructs() -> Vec<Refusal> {
    let left_out = |text, line, column, construct, message| {
        refusal(text, line, column, Kind::Unsupported(construct), message)
    };
    vec![
        left_out("&a x\n", 1, 1, Construct::Anchor, ANCHOR),
        left_out("- &a\n", 1, 3, Construct::Anchor, ANCHOR),
        left_out("a: *b\n", 1, 4, Construct::Alias, ALIAS),
        left_out("a: !t x\n", 1, 4, Construct::Tag, TAG),
        left_out("%YAML 1.2\na: 1\n", 1, 1, Construct::Directive, DIRECTIVE),
        left_out("---\na: 1\n", 1, 1, Construct::DocumentMarker, MARKER),
        left_out("a: 1\n...\n", 2, 1, Construct::DocumentMarker, MARKER),
        left_out("-\n---\n", 2, 1, Construct::DocumentMarker, MARKER),
        left_out("|\nx\n---\n", 3, 1, Construct::DocumentMarker, MARKER),
        left_out("[a,\n---\n]\n", 2, 1, Construct::DocumentMarker, MARKER),
        left_out("{a: 1,\n... \n}\n", 2, 1, Construct::DocumentMarker, MARKER),
        left_out("? a\n", 1, 1, Construct::ExplicitKey, EXPLICIT_KEY),
        left_out("[?x]\n", 1, 2, Construct::ExplicitKey, EXPLICIT_KEY),
        left_out("{?x: y}\n", 1, 2, Construct::ExplicitKey, EXPLICIT_KEY),
        left_out("a: >\n  x\n", 1, 4, Construct::Folded, FOLDED),
        left_out(
            "a: b\n  c\n",
            2,
            3,
            Construct::PlainOverLines,
            PLAIN_OVER_LINES,
        ),
        left_out(
            "a\n  b\n",
            2,
            3,
            Construct::PlainOverLines,
            PLAIN_OVER_LINES,
        ),
        left_out(
            "- a\n - b\n",
            2,
            2,
            Construct::PlainOverLines,
            PLAIN_OVER_LINES,
        ),
        left_out(
            "[a\n  b]\n",
            2,
            3,
            Construct::PlainOverLines,
            PLAIN_OVER_LINES,
        ),
        left_out(
            "a: 'b\n  c'\n",
            1,
            4,
            Construct::QuotedOverLines,
            QUOTED_OVER_LINES,
        ),
        left_out(
            "\"a\n\"\n",
            1,
            1,
            Construct::QuotedOverLines,
            QUOTED_OVER_LINES,
        ),
        left_out(
            "{a\n  : 1}\n",
            2,
            3,
            Construct::KeyOverLines,
            KEY_OVER_LINES,
        ),
        left_out("[a]: 1\n", 1, 1, Construct::CollectionKey, COLLECTION_KEY),
        left_out(
            "{a: 1}: b\n",
            1,
            1,
            Construct::CollectionKey,
            COLLECTION_KEY,
        ),
        left_out("{[a]: 1}\n", 1, 2, Construct::CollectionKey, COLLECTION_KEY),
        left_out("[a: 1]\n", 1, 2, Construct::PairInList, PAIR_IN_LIST),
        left_out("{a}\n", 1, 2, Construct::KeyWithoutColon, KEY_WITHOUT_COLON),
        left_out(
            "{a:b}\n",
            1,
            2,
            Construct::KeyWithoutColon,
            KEY_WITHOUT_COLON,
        ),
        left_out("[- a]\n", 1, 2, Construct::BlockInFlow, BLOCK_IN_FLOW),
        left_out("{a: |}\n", 1, 5, Construct::BlockInFlow, BLOCK_IN_FLOW),
    ]
}

/// The refusals of indicators, brackets, quotes and escapes out of place.
fn refusals_of_tokens() -> Vec<Refusal> {
    let begins_no_value =
        |indicator| format!("`{indicator}` begins no value: put the text in quotes");
    let unclosed = |opening| format!("a `{opening}` that is never closed");
    let unopened = |bracket| format!("a `{bracket}` that closes no bracket open here");
    let separator = |closing| format!("expected a `,` or a `{closing}` after the entry here");
    let mut refusals: Vec<Refusal> = [
        ("a: @x\n", 4, '@'),
        ("a: `x\n", 4, '`'),
        ("a: %x\n", 4, '%'),
        ("a: ,x\n", 4, ','),
        ("[a,#c]\n", 4, '#'),
    ]
    .into_iter()
    .map(|(text, column, indicator)| {
        refusal(
            text,
            1,
            column,
            Kind::Indicator(indicator),
            &begins_no_value(indicator),
        )
    })
    .collect();
    for (text, column, opening) in [
        ("a: [x\n", 4, '['),
        ("- [a\n", 3, '['),
        ("{a: 1\n", 1, '{'),
        ("{a:", 1, '{'),
        ("'a", 1, '\''),
        ("a: \"x", 4, '"'),
        ("\"x\\", 1, '"'),
    ] {
        refusals.push(refusal(
            text,
            1,
            column,
            Kind::Unclosed(opening),
            &unclosed(opening),
        ));
    }
    for (text, column, bracket) in [("]\n", 1, ']'), ("[a}\n", 3, '}'), ("[}]\n", 2, '}')] {
        refusals.push(refusal(
            text,
            1,
            column,
            Kind::Unopened(bracket),
            &unopened(bracket),
        ));
    }
    for (text, column, closing) in [("['a' b]\n", 6, ']'), ("{a: 'x' y}\n", 9, '}')] {
        refusals.push(refusal(
            text,
            1,
            column,
            Kind::Separator(closing),
            &separator(closing),
        ));
    }
    refusals.extend([
        refusal("[,]\n", 1, 2, Kind::EmptyEntry, EMPTY_ENTRY),
        refusal("{a: 1,,}\n", 1, 7, Kind::EmptyEntry, EMPTY_ENTRY),
        refusal("\"\\q\"\n", 1, 2, Kind::Escape, ESCAPE),
        // Hexadecimal digits cut short by the text's end, or by a character
        // of more than one byte.
        refusal("\"\\x4", 1, 2, Kind::Escape, ESCAPE),
        refusal("\"\\x1\u{e9}\"\n", 1, 2, Kind::Escape, ESCAPE),
    ]);
    refusals
}

/// The refusals of lines out of place: a block scalar's, a value's, a
/// line's indentation.
fn refusals_of_lines() -> Vec<Refusal> {
    vec![
        refusal("a: |x\n", 1, 5, Kind::BlockHeader, BLOCK_HEADER),
        refusal(
            "a: |\n    \n  x\n",
            2,
            1,
            Kind::BlockIndentation,
            BLOCK_INDENTATION,
        ),
        refusal(
            "a: 'b'#c\n",
            1,
            7,
            Kind::CommentAgainstValue,
            COMMENT_AGAINST_VALUE,
        ),
        refusal(
            "a: |#c\n",
            1,
            5,
            Kind::CommentAgainstValue,
            COMMENT_AGAINST_VALUE,
        ),
        refusal("a: 'b' c\n", 1, 8, Kind::AfterValue, AFTER_VALUE),
        refusal("[a] b\n", 1, 5, Kind::AfterValue, AFTER_VALUE),
        refusal("a: 1\nb\n", 2, 1, Kind::NotAnEntry, NOT_AN_ENTRY),
        refusal("a: 1\n|\n", 2, 1, Kind::NotAnEntry, NOT_AN_ENTRY),
        refusal(
            "a: 1\n- b\n",
            2,
            1,
            Kind::ItemAmongEntries,
            ITEM_AMONG_ENTRIES,
        ),
        refusal("a: b: c\n", 1, 4, Kind::EntryAfterKey, ENTRY_AFTER_KEY),
        refusal("a: - b\n", 1, 4, Kind::ItemAfterKey, ITEM_AFTER_KEY),
        refusal(": a\n", 1, 1, Kind::NoKey, NO_KEY),
        refusal("a: 1\n: b\n", 2, 1, Kind::NoKey, NO_KEY),
        refusal("{a:}\n", 1, 3, Kind::UnspacedColon, UNSPACED_COLON),
        refusal("{a:, b: 1}\n", 1, 3, Kind::UnspacedColon, UNSPACED_COLON),
        refusal("{a:[1]}\n", 1, 3, Kind::UnspacedColon, UNSPACED_COLON),
        refusal("a: 'x'\n  b: 2\n", 2, 3, Kind::Indentation, INDENTATION),
        refusal("  a: 1\nb: 2\n", 2, 1, Kind::Indentation, INDENTATION),
        refusal("- 'a'\n  - b\n", 2, 3, Kind::Indentation, INDENTATION),
        refusal(
            "a: [x,\ny]\n",
            2,
            1,
            Kind::FlowIndentation,
            FLOW_INDENTATION,
        ),
        refusal(
            "x: {a:\ny}\n",
            2,
            1,
            Kind::FlowIndentation,
            FLOW_INDENTATION,
        ),
        refusal("'a'\n'b'\n", 2, 1, Kind::SecondValue, SECOND_VALUE),
        refusal("[a]\n[b]\n", 2, 1, Kind::SecondValue, SECOND_VALUE),
    ]
}

/// Every refusal the grammar has, from texts of a size a table holds.
fn refusals() -> Vec<Refusal> {
    let mut refusals = refusals_of_characters();
    refusals.extend(refusals_of_constructs());
    refusals.extend(refusals_of_tokens());
    refusals.extend(refusals_of_lines());
    refusals
}

#[test]
fn every_refusal_says_its_place_and_its_reason_in_the_file_s_words() {
    for refusal in refusals() {
        let text = refusal.text.as_str();
        let error = events::read(text).expect_err(text);
        assert_eq!(error.kind(), &refusal.kind, "{text:?}");
        assert_eq!(
            (error.location().line(), error.location().column()),
            (refusal.line, refusal.column),
            "{text:?}"
        );
        assert_eq!(
            error.to_string(),
            format!(
                "line {}, column {}: {}",
                refusal.line, refusal.column, refusal.message
            ),
            "{text:?}"
        );
        // The typed reader stands on the same grammar, and says the same.
        let typed = atomos_yaml::read::<atomos_json::Value>(text).expect_err(text);
        assert_eq!(typed, error, "{text:?}");
    }
}

/// Verifies: S-FILE-4.
#[test]
fn every_construct_left_out_is_refused_by_a_text_that_writes_it() {
    let refused: Vec<Construct> = refusals()
        .into_iter()
        .filter_map(|refusal| match refusal.kind {
            Kind::Unsupported(construct) => Some(construct),
            _ => None,
        })
        .collect();
    for construct in [
        Construct::Anchor,
        Construct::Alias,
        Construct::Tag,
        Construct::Directive,
        Construct::DocumentMarker,
        Construct::ExplicitKey,
        Construct::Folded,
        Construct::PlainOverLines,
        Construct::QuotedOverLines,
        Construct::KeyOverLines,
        Construct::CollectionKey,
        Construct::PairInList,
        Construct::KeyWithoutColon,
        Construct::BlockInFlow,
    ] {
        assert!(
            refused.contains(&construct),
            "{construct:?} is refused by no text"
        );
    }
}

#[test]
fn a_key_written_twice_names_both_of_its_lines() {
    let error = events::read("a: 1\nb: 2\na: 3\n").expect_err("twice");
    assert_eq!(
        error.to_string(),
        "line 3, column 1: the key `a` is written twice in one table, first on line 1"
    );
    // A quoted key is the same key as the word it holds.
    let error = events::read("{a: 1, 'a': 2}").expect_err("twice");
    assert_eq!(
        error.to_string(),
        "line 1, column 8: the key `a` is written twice in one table, first on line 1"
    );
    // Two tables may each have the key.
    assert!(events::read("x:\n  a: 1\ny:\n  a: 1\n").is_ok());
}

#[test]
fn a_key_is_as_long_as_its_characters_as_written() {
    let longest = format!("{}: 1\n", "\u{e9}".repeat(LONGEST_KEY));
    assert!(events::read(&longest).is_ok());
    let longer = format!("x:\n  {}: 1\n", "k".repeat(LONGEST_KEY + 1));
    let error = events::read(&longer).expect_err("too long");
    assert_eq!(error.kind(), &Kind::KeyTooLong);
    assert_eq!(
        error.to_string(),
        "line 2, column 3: a key longer than 1024 characters, more than YAML reads as a key"
    );
    // A quoted key's quotes are written too.
    let quoted = format!("'{}': 1\n", "k".repeat(LONGEST_KEY - 1));
    assert_eq!(
        events::read(&quoted).expect_err("too long").kind(),
        &Kind::KeyTooLong
    );
}

#[test]
fn a_text_past_its_bytes_is_refused_before_it_is_read() {
    let mut text = " ".repeat(MOST_BYTES);
    assert!(events::read(&text).is_ok());
    text.push(' ');
    let error = events::read(&text).expect_err("too large");
    assert_eq!(
        error.to_string(),
        "line 1, column 1: the text is longer than 16 MiB, which no file atomos reads comes near"
    );
}

#[test]
fn lists_nested_past_the_depth_are_refused_at_the_first_too_deep() {
    let deepest = format!("{}{}", "[".repeat(MOST_DEPTH), "]".repeat(MOST_DEPTH));
    assert!(events::read(&deepest).is_ok());
    let deeper = format!(
        "{}{}",
        "[".repeat(MOST_DEPTH + 1),
        "]".repeat(MOST_DEPTH + 1)
    );
    let error = events::read(&deeper).expect_err("too deep");
    assert_eq!(
        error.to_string(),
        "line 1, column 65: lists and tables nested more than 64 deep, which no file atomos \
         reads comes near"
    );
    // A block nests as deep as brackets do.
    let mut block = String::new();
    for depth in 0..=MOST_DEPTH {
        block.push_str(&" ".repeat(depth));
        block.push_str("k:\n");
    }
    let error = events::read(&block).expect_err("too deep");
    assert_eq!(error.kind(), &Kind::TooDeep);
    assert_eq!(error.location().line(), 65);
}

#[test]
fn a_text_of_more_values_than_the_bound_is_refused_at_the_first_past_it() {
    // The list itself is a value: it and its items come to one more than
    // the bound.
    let items = |count: usize| format!("[{}]", vec!["0"; count].join(","));
    assert!(events::read(&items(MOST_VALUES - 1)).is_ok());
    let error = events::read(&items(MOST_VALUES)).expect_err("too many");
    assert_eq!(error.kind(), &Kind::TooMany);
    assert_eq!(error.location().offset(), 1 + 2 * (MOST_VALUES - 1));
    assert_eq!(
        error.kind().to_string(),
        "more than 1000000 values and comments, which no file atomos reads comes near"
    );
}

#[test]
fn comments_count_against_the_bound_as_values_do() {
    // Each comment is kept until the node after it: a text of nothing but
    // comments holds no more of them than the bound allows.
    let line = u64::try_from(MOST_VALUES).expect("a line") + 1;
    let alone = "#\n".repeat(MOST_VALUES);
    assert!(events::read(&alone).is_ok());
    let error = events::read(&format!("{alone}#\n")).expect_err("too many");
    assert_eq!(error.kind(), &Kind::TooMany);
    assert_eq!(error.location().line(), line);
    // After a value on its line, inside brackets, and after a literal
    // block's header, the comment is the first past the bound: the heads
    // make the count odd where it must be.
    for (head, each) in [
        ("- a\n- a\n", "- a # c\n"),
        ("[\n", " # c\n"),
        ("- |\n- |\n", "- | # c\n"),
    ] {
        let text = format!("{head}{}", each.repeat(MOST_VALUES));
        let error = events::read(&text).expect_err(each);
        assert_eq!(error.kind(), &Kind::TooMany, "{each:?}");
        assert!(
            text[error.location().offset()..].starts_with('#'),
            "{each:?}"
        );
    }
}

#[test]
fn values_past_the_bound_are_refused_however_they_are_written() {
    // A list in a block of words, of nulls written as nothing, and of
    // literal blocks: the last item is one past the bound.
    for item in ["- 0\n", "-\n", "- |\n"] {
        let error = events::read(&item.repeat(MOST_VALUES)).expect_err(item);
        assert_eq!(error.kind(), &Kind::TooMany, "{item:?}");
        let line = u64::try_from(MOST_VALUES).expect("a line");
        assert_eq!(error.location().line(), line, "{item:?}");
    }
    // A table in braces whose last value is a null written as nothing.
    let entries: Vec<String> = (0..MOST_VALUES / 2)
        .map(|key| format!("k{key}: "))
        .collect();
    let text = format!("{{{}}}", entries.join(","));
    let error = events::read(&text).expect_err("too many");
    assert_eq!(error.kind(), &Kind::TooMany);
    assert_eq!(error.location().offset(), text.len() - 2);
}

#[test]
fn lists_in_a_block_nested_past_the_depth_are_refused_at_the_first_too_deep() {
    let deepest = format!("{}a\n", "- ".repeat(MOST_DEPTH));
    assert!(events::read(&deepest).is_ok());
    let deeper = format!("{}a\n", "- ".repeat(MOST_DEPTH + 1));
    let error = events::read(&deeper).expect_err("too deep");
    assert_eq!(error.kind(), &Kind::TooDeep);
    assert_eq!(error.location().column(), 129);
}

#[test]
fn a_column_counts_characters_where_a_refusal_follows_them() {
    let error = events::read("\u{e9}\u{e9}: [x\n").expect_err("unclosed");
    assert_eq!(error.location().column(), 5);
    assert_eq!(error.location().offset(), 6);
}

#[test]
fn a_prefix_is_every_event_before_the_refusal_and_the_refusal() {
    let prefix = events::prefix("a: 1\nb: [x, y\n");
    let error = events::read("a: 1\nb: [x, y\n").expect_err("unclosed");
    assert_eq!(prefix.stopped, Some(error));
    let described: Vec<String> = prefix
        .events
        .iter()
        .map(|(event, span)| format!("{}..{} {event:?}", span.start, span.end))
        .collect();
    assert_eq!(
        described,
        [
            "0..0 MappingStart(Block)",
            "0..1 Scalar { text: \"a\", style: Plain }",
            "3..4 Scalar { text: \"1\", style: Plain }",
            "5..6 Scalar { text: \"b\", style: Plain }",
            "8..9 SequenceStart(Flow)",
            "9..10 Scalar { text: \"x\", style: Plain }",
            "12..13 Scalar { text: \"y\", style: Plain }",
        ]
    );
    let whole = events::prefix("a: 1\n");
    assert_eq!(whole.stopped, None);
    assert_eq!(whole.events, events::read("a: 1\n").expect("reads"));
    assert_eq!(events::prefix("]").events, []);
}
