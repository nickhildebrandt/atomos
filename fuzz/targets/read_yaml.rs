// SPDX-License-Identifier: Apache-2.0

//! atomos's own YAML reader (`atomos-yaml`, decision 0126), which every
//! configuration, settings file and template is read with (§7: every parser
//! boundary): any text, read by its three readers -- as events, as far as it
//! reads, and through serde -- never a panic, and each held to what the
//! others say.
//!
//! - **The events** (`events::read`, `events::prefix`): each span inside the
//!   text and on its characters' boundaries; the events in the order they
//!   begin; every collection ended as it was started, in brackets or in a
//!   block, no deeper than `MOST_DEPTH` and no more values than
//!   `MOST_VALUES`; a table's keys scalars, none twice; a plain scalar its
//!   very text, a quoted one in its quotes, a literal block from its `|`, a
//!   comment its `#` to its line's end, each comment once. A text read is
//!   its prefix with nothing stopped; a text refused is its prefix stopped
//!   by that very refusal, at a place within the text whose line and column
//!   are counted again here -- the first character no YAML file holds as it
//!   is where there is one, and otherwise the character that begins what is
//!   refused.
//! - **Any value** (`atomos_yaml::read::<atomos_json::Value>`): read exactly
//!   where the events are and none of its values is one JSON has no room for
//!   -- a whole number past `u64` and `i64`, a null as a key -- and then the
//!   value the events make; refused at that value, or with the events'
//!   refusal. The value written as JSON, compact and indented -- every
//!   character atomos's YAML holds only escaped written as JSON's `\u`
//!   escape, which means the same -- reads back as the same value, where no
//!   key written grows past `LONGEST_KEY`. The value with its place
//!   (`Spanned`) is that value, placed where its first event begins; and a
//!   choice no word names (`#[serde(untagged)]`), read through what serde
//!   keeps of any value, takes the shape that value has.
//! - **A typed reading** of a table of fields and a choice of every shape,
//!   with their places (`Spanned`): never a panic, and every place inside
//!   the text with its line and column right.
//! - **What a refusal says** (C-SECRET-1): a refusal of any value or of the
//!   typed reading names what it read by its kind, and no run of the
//!   text's letters and digits longer than the words a refusal names back
//!   (`LONGEST_NAMED_WORD`) is in its text, its kind's `Debug` or the error
//!   said whole. And the text's twin -- each letter and digit of the
//!   scalars it reads before it stops turned to another, where no scalar's
//!   kind changes so -- is refused as any value in the same words, with the
//!   same kind at the same place: a refusal that said a word read, of
//!   letters alone or short, would say another of the twin. The field's
//!   path is left out of both: it is the place, in the keys of the file
//!   (`Error::field`).
//!
//! The input is the text; bytes that are no UTF-8 are no text and are left
//! out, as every caller reads a file into a `String` first.
//!
//! Checksums: none.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use atomos_json::Value as Json;
use atomos_testkit::withheld::run_said;
use atomos_text_location::{Location, Span};
use atomos_yaml::events::{self, Event, Notation, Style};
use atomos_yaml::{
    Construct, Error, Expected, Found, Kind, LONGEST_KEY, LONGEST_NAMED_WORD, MOST_BYTES,
    MOST_DEPTH, MOST_VALUES, Resolution, Shape, Spanned, elsewhere, resolution,
};
use serde::Deserialize;

/// A table of fields of every kind serde reads, each with its place: what a
/// configuration's types derive.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record<'a> {
    name: Spanned<String>,
    #[serde(borrow, default)]
    word: Option<Spanned<Cow<'a, str>>>,
    #[serde(default)]
    port: Option<Spanned<u16>>,
    #[serde(default)]
    offset: Option<Spanned<i64>>,
    #[serde(default)]
    large: Option<Spanned<u128>>,
    #[serde(default)]
    ratio: Option<Spanned<f64>>,
    #[serde(default)]
    enabled: Option<Spanned<bool>>,
    #[serde(default)]
    letter: Option<Spanned<char>>,
    #[serde(default)]
    tags: Vec<Spanned<String>>,
    #[serde(default)]
    pair: Option<Spanned<(u8, String)>>,
    #[serde(default)]
    choice: Option<Spanned<Choice>>,
    #[serde(default)]
    either: Option<Spanned<Either>>,
    #[serde(default)]
    nothing: Option<Spanned<()>>,
    #[serde(default)]
    any: Option<Spanned<Json>>,
    #[serde(borrow, default)]
    nested: BTreeMap<String, Spanned<Record<'a>>>,
}

/// A choice of every shape a variant has: a word, a word with a value, with
/// two, and with fields.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Choice {
    Alone,
    Carried(Spanned<u8>),
    Pair(Spanned<u8>, Spanned<u8>),
    Fields { at: Spanned<i32> },
}

/// A choice no word names: the first of its shapes that reads, as serde
/// tries them on what it kept of any value -- a whole number that fits 64
/// bits unsigned, text, or a list.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(untagged)]
enum Either {
    Number(u64),
    Text(String),
    List(Vec<Json>),
}

/// The line and column of the byte `offset` of `text`, counted here: the
/// line from one, after each line feed before it; the column from one, in
/// the characters before it on its line, a byte order mark that begins
/// the text not among them.
fn counted(text: &str, offset: usize) -> (u64, u64) {
    let before = &text[..offset];
    let line = before.bytes().filter(|&byte| byte == b'\n').count() + 1;
    let start = before.rfind('\n').map_or(0, |at| at + 1);
    let column = text[start..offset]
        .chars()
        .enumerate()
        .filter(|&(index, character)| !(start == 0 && index == 0 && character == '\u{feff}'))
        .count()
        + 1;
    (
        u64::try_from(line).expect("a line count fits"),
        u64::try_from(column).expect("a column fits"),
    )
}

/// Hold `location` to `text`: a place in it, on a character's boundary,
/// whose line and column are those counted again.
fn hold_place(text: &str, location: Location, what: &str) {
    assert!(location.is_known(), "{what}: no place, {location:?}");
    let offset = location.offset();
    assert!(
        offset <= text.len(),
        "{what}: {offset} is past the text's {}",
        text.len()
    );
    assert!(
        text.is_char_boundary(offset),
        "{what}: {offset} is inside a character"
    );
    assert_eq!(
        (location.line(), location.column()),
        counted(text, offset),
        "{what}: the line and column of {offset}"
    );
}

/// A collection open among the events: a list or a table, how it is
/// written, how many values it holds so far, and a table's keys.
struct Open<'a> {
    mapping: bool,
    notation: Notation,
    values: usize,
    keys: BTreeSet<Cow<'a, str>>,
}

/// Hold the events of `text` to what each event says of its bytes, and to
/// one another; `whole` where they are a text read to its end rather than
/// a prefix.
fn hold_events(text: &str, read: &[(Event<'_>, Span)], whole: bool) {
    let mut open: Vec<Open<'_>> = Vec::new();
    let (mut roots, mut values, mut last) = (0_usize, 0_usize, 0_usize);
    // Where each comment begins: a comment is handed on once.
    let mut comments = BTreeSet::new();
    for (event, span) in read {
        assert!(
            span.start <= span.end && span.end <= text.len(),
            "{event:?}: {span:?} is no span of a text of {}",
            text.len()
        );
        assert!(
            text.is_char_boundary(span.start) && text.is_char_boundary(span.end),
            "{event:?}: {span:?} cuts a character"
        );
        assert!(
            span.start >= last,
            "{event:?} at {span:?} begins before the event before it, at {last}"
        );
        last = span.start;
        let written = &text[span.range()];
        match event {
            Event::Comment(said) => {
                assert!(comments.insert(span.start), "the comment at {span:?} twice");
                hold_comment(text, said, *span);
                continue;
            }
            Event::SequenceEnd | Event::MappingEnd => {
                let closed = open.pop().expect("an end closes a collection open");
                assert_eq!(
                    closed.mapping,
                    *event == Event::MappingEnd,
                    "{event:?} ends another kind"
                );
                if closed.mapping {
                    assert_eq!(
                        closed.values % 2,
                        0,
                        "a table ends with a key without its value"
                    );
                }
                let bracket = match (closed.notation, closed.mapping) {
                    (Notation::Block, _) => "",
                    (Notation::Flow, true) => "}",
                    (Notation::Flow, false) => "]",
                };
                assert_eq!(written, bracket, "{event:?} at {span:?}");
                continue;
            }
            Event::Scalar { .. } | Event::SequenceStart(_) | Event::MappingStart(_) => {}
        }
        values += 1;
        assert!(values <= MOST_VALUES, "more than {MOST_VALUES} values");
        match open.last_mut() {
            None => roots += 1,
            Some(parent) => {
                if parent.mapping && parent.values % 2 == 0 {
                    let Event::Scalar { text: key, .. } = event else {
                        panic!("a key that is a collection: {event:?} at {span:?}");
                    };
                    assert!(
                        parent.keys.insert(key.clone()),
                        "the key {key:?} twice in one table"
                    );
                }
                parent.values += 1;
            }
        }
        assert!(roots <= 1, "a second root at {span:?}");
        match event {
            Event::Scalar { text: value, style } => hold_scalar(value, *style, written),
            Event::SequenceStart(notation) | Event::MappingStart(notation) => {
                let mapping = matches!(event, Event::MappingStart(_));
                let bracket = match (notation, mapping) {
                    (Notation::Block, _) => "",
                    (Notation::Flow, true) => "{",
                    (Notation::Flow, false) => "[",
                };
                assert_eq!(written, bracket, "{event:?} at {span:?}");
                open.push(Open {
                    mapping,
                    notation: *notation,
                    values: 0,
                    keys: BTreeSet::new(),
                });
                assert!(open.len() <= MOST_DEPTH, "nested past {MOST_DEPTH}");
            }
            Event::SequenceEnd | Event::MappingEnd | Event::Comment(_) => {
                unreachable!("ends and comments are held above")
            }
        }
    }
    if whole {
        assert!(open.is_empty(), "a text read with a collection never ended");
    }
}

/// Hold a comment that says `said` to its bytes at `span` of `text`: its
/// `#` and what follows, to where its line ends.
fn hold_comment(text: &str, said: &str, span: Span) {
    assert_eq!(
        text[span.range()].strip_prefix('#'),
        Some(said),
        "a comment is its `#` and what follows"
    );
    assert!(
        matches!(text.as_bytes().get(span.end), None | Some(b'\n')),
        "a comment ends where its line does: {span:?}"
    );
}

/// Hold a scalar read as `read`, written `style`, to its bytes `written`.
fn hold_scalar(read: &str, style: Style, written: &str) {
    match style {
        Style::Plain => {
            assert_eq!(read, written, "a plain scalar is its text");
            assert!(!read.contains('\n'), "a plain scalar over lines: {read:?}");
            assert!(
                !read.starts_with([' ', '\t']) && !read.ends_with([' ', '\t']),
                "a plain scalar with the white space around it: {read:?}"
            );
        }
        Style::SingleQuoted | Style::DoubleQuoted => {
            let quote = if style == Style::SingleQuoted {
                '\''
            } else {
                '"'
            };
            assert!(
                written.len() >= 2 && written.starts_with(quote) && written.ends_with(quote),
                "a quoted scalar without its quotes: {written:?}"
            );
            assert!(
                !written.contains('\n'),
                "a quoted scalar over lines: {written:?}"
            );
            if style == Style::SingleQuoted {
                assert_eq!(
                    read,
                    written[1..written.len() - 1].replace("''", "'"),
                    "{written:?}"
                );
            }
        }
        Style::Literal => assert!(
            written.starts_with('|'),
            "a literal block without its `|`: {written:?}"
        ),
    }
}

/// Hold a refusal of `text` to the place it names: there, and at what it
/// says is there.
fn hold_refusal(text: &str, error: &Error) {
    hold_place(text, error.location(), "a refusal");
    let at = error.location().offset();
    let here = &text[at..];
    // The first character no YAML file holds as it is: every reading
    // refuses it before anything else.
    let first_refused = text.char_indices().find(|&(offset, character)| {
        !(events::holds(character) || offset == 0 && character == '\u{feff}')
    });
    match first_refused {
        Some((offset, character)) => {
            let kind = if character == '\r' {
                Kind::CarriageReturn
            } else {
                Kind::Character(character)
            };
            assert_eq!(
                (error.kind(), at),
                (&kind, offset),
                "the first character a YAML file cannot hold is not what is refused"
            );
        }
        None => assert!(
            !matches!(error.kind(), Kind::CarriageReturn | Kind::Character(_)),
            "{error:?}: a character refused that a YAML file holds"
        ),
    }
    let begins = |prefix: &str| here.starts_with(prefix);
    let said = match error.kind() {
        Kind::Tab => begins("\t"),
        Kind::Unsupported(Construct::Anchor) => begins("&"),
        Kind::Unsupported(Construct::Alias) => begins("*"),
        Kind::Unsupported(Construct::Tag) => begins("!"),
        Kind::Unsupported(Construct::Directive) => begins("%"),
        Kind::Unsupported(Construct::DocumentMarker) => begins("---") || begins("..."),
        Kind::Unsupported(Construct::ExplicitKey) => begins("?"),
        Kind::Unsupported(Construct::Folded) => begins(">"),
        Kind::Unsupported(Construct::CollectionKey) => begins("[") || begins("{"),
        Kind::Indicator(character) | Kind::Unclosed(character) | Kind::Unopened(character) => {
            here.starts_with(*character)
        }
        Kind::Escape => begins("\\"),
        Kind::NoKey | Kind::UnspacedColon => begins(":"),
        Kind::EmptyEntry => begins(","),
        Kind::DuplicateKey { first, .. } => {
            hold_place(text, *first, "a key's first place");
            first.offset() < at
        }
        Kind::TooLarge => text.len() > MOST_BYTES,
        _ => true,
    };
    assert!(
        said,
        "{error:?}: refused at {at}, where {:?} begins",
        here.chars().next()
    );
}

/// The value `read` makes, as `atomos-json`'s own reading of any value takes
/// it; or where its reading must refuse: a whole number past both `u64`
/// and `i64`, which JSON's numbers hold no more of, or a key that is a
/// null, which JSON's keys, all text, have no room for.
fn value_of(read: &[(Event<'_>, Span)]) -> Result<Json, (usize, Kind)> {
    let mut nodes = read
        .iter()
        .filter(|(event, _)| !matches!(event, Event::Comment(_)))
        .peekable();
    if nodes.peek().is_none() {
        return Ok(Json::Null);
    }
    node(&mut nodes)
}

/// The next node of `nodes`, built.
fn node<'e, 'a: 'e>(
    nodes: &mut std::iter::Peekable<impl Iterator<Item = &'e (Event<'a>, Span)>>,
) -> Result<Json, (usize, Kind)> {
    let (event, span) = nodes.next().expect("a node where one is due");
    match event {
        Event::Scalar {
            text,
            style: Style::Plain,
        } => scalar_value(text, span.start),
        Event::Scalar { text, .. } => Ok(Json::String(text.to_string())),
        Event::SequenceStart(_) => {
            let mut items = Vec::new();
            while !matches!(nodes.peek(), Some((Event::SequenceEnd, _))) {
                items.push(node(nodes)?);
            }
            nodes.next();
            Ok(Json::Array(items))
        }
        Event::MappingStart(_) => {
            let mut entries = atomos_json::Map::new();
            while !matches!(nodes.peek(), Some((Event::MappingEnd, _))) {
                let Some((Event::Scalar { text, style }, at)) = nodes.next() else {
                    unreachable!("a key is a scalar, as the events are held to")
                };
                if *style == Style::Plain && resolution(text) == Resolution::Null {
                    return Err((at.start, Kind::NoValue));
                }
                entries.insert(text.to_string(), node(nodes)?);
            }
            nodes.next();
            Ok(Json::Object(entries))
        }
        Event::SequenceEnd | Event::MappingEnd | Event::Comment(_) => {
            unreachable!("an end is taken by its start, and comments are left out")
        }
    }
}

/// What `atomos-json`'s number says of a whole number of 128 bits, which it
/// holds no more of: its own words, at the version `fuzz/Cargo.lock` pins.
const OUT_OF_JSON: &str = "JSON number out of range";

/// A plain scalar's value, as the reader's own resolution has it.
fn scalar_value(text: &str, at: usize) -> Result<Json, (usize, Kind)> {
    Ok(match resolution(text) {
        Resolution::Null => Json::Null,
        Resolution::Boolean(truth) => Json::Bool(truth),
        Resolution::Integer => {
            if let Ok(number) = text.parse::<u64>() {
                Json::from(number)
            } else if let Ok(number) = text.parse::<i64>() {
                Json::from(number)
            } else if text.parse::<u128>().is_ok() || text.parse::<i128>().is_ok() {
                // Handed on as 128 bits, which atomos-json's number refuses.
                return Err((at, Kind::Custom(OUT_OF_JSON.to_owned())));
            } else {
                // Past 128 bits too: past every type's bounds, which the
                // reader says itself.
                return Err((
                    at,
                    Kind::Mismatch {
                        expected: Expected::Integer {
                            least: i128::MIN,
                            most: u128::MAX,
                        },
                        found: Found::Shaped(Shape::OutOfRange),
                    },
                ));
            }
        }
        // JSON's grammar of a number is a grammar Rust's reads; past f64's
        // range it is an infinity, and a number other than zero -- a digit
        // other than nought before its exponent -- nearer zero than f64
        // holds reads as zero, both of which the reader refuses
        // (REQ-FORMAT-312).
        Resolution::Float => {
            let number = text
                .parse::<f64>()
                .expect("a number in JSON's grammar reads");
            let other_than_zero = text
                .split(['e', 'E'])
                .next()
                .is_some_and(|written| written.bytes().any(|byte| matches!(byte, b'1'..=b'9')));
            let refused = if !number.is_finite() {
                Some(Shape::OutOfRange)
            } else if number == 0.0 && other_than_zero {
                Some(Shape::NearerZero)
            } else {
                None
            };
            if let Some(shape) = refused {
                return Err((
                    at,
                    Kind::Mismatch {
                        expected: Expected::Number,
                        found: Found::Shaped(shape),
                    },
                ));
            }
            Json::from(number)
        }
        // Where any value goes, a word YAML 1.1 or 1.2 types otherwise is
        // refused, named where it is short (Q-525).
        Resolution::Text => match elsewhere(text) {
            Some(elsewhere) => {
                return Err((
                    at,
                    Kind::ReadOtherwise {
                        word: (text.chars().count() <= LONGEST_NAMED_WORD).then(|| text.to_owned()),
                        elsewhere,
                    },
                ));
            }
            None => Json::String(text.to_owned()),
        },
    })
}

/// Whether a key of `read` is written plain and is no text where any value
/// goes: a null, a truth value or a number, which serde keeps as what it is
/// rather than as text -- and a table kept so reads into no value whose
/// keys are all text -- or a word YAML 1.1 or 1.2 types, which is refused
/// there (Q-525).
fn typed_key(read: &[(Event<'_>, Span)]) -> bool {
    // Each open collection: whether it is a table, and how many values it
    // holds so far.
    let mut open: Vec<(bool, usize)> = Vec::new();
    for (event, _) in read {
        match event {
            Event::Comment(_) => continue,
            Event::SequenceEnd | Event::MappingEnd => {
                open.pop();
                continue;
            }
            Event::Scalar { text, style } => {
                // A key serde keeps as any value -- as an untagged choice
                // buffers it -- that is no text: atomos's own null, truth
                // value or number, or a word YAML 1.1 or 1.2 types, which
                // such a reading refuses (Q-525).
                if let Some(&(true, values)) = open.last()
                    && values % 2 == 0
                    && *style == Style::Plain
                    && (resolution(text) != Resolution::Text || elsewhere(text).is_some())
                {
                    return true;
                }
            }
            Event::SequenceStart(_) | Event::MappingStart(_) => {}
        }
        if let Some((_, values)) = open.last_mut() {
            *values += 1;
        }
        match event {
            Event::SequenceStart(_) => open.push((false, 0)),
            Event::MappingStart(_) => open.push((true, 0)),
            Event::Scalar { .. } | Event::SequenceEnd | Event::MappingEnd | Event::Comment(_) => {}
        }
    }
    false
}

/// `json` with every character atomos's YAML holds only escaped -- each
/// inside a string, where JSON writes it as it is -- written as JSON's
/// `\u` escape, which means the same; every such character is in the Basic
/// Multilingual Plane.
fn held(json: &str) -> Cow<'_, str> {
    if json.chars().all(events::holds) {
        return Cow::Borrowed(json);
    }
    Cow::Owned(
        json.chars()
            .map(|character| {
                if events::holds(character) {
                    character.to_string()
                } else {
                    format!("\\u{:04x}", u32::from(character))
                }
            })
            .collect(),
    )
}

/// The most characters a key of `value` takes written as JSON writes it,
/// quotes included: what atomos's YAML bounds a key by.
fn longest_key(value: &Json) -> usize {
    match value {
        Json::Object(entries) => entries
            .iter()
            .map(|(key, value)| {
                let written = atomos_json::to_string(key).expect("a key writes");
                held(&written).chars().count().max(longest_key(value))
            })
            .max()
            .unwrap_or(0),
        Json::Array(items) => items.iter().map(longest_key).max().unwrap_or(0),
        Json::Null | Json::Bool(_) | Json::Number(_) | Json::String(_) => 0,
    }
}

/// Every place a record read holds, `Spanned` by `Spanned`.
fn places(record: &Record<'_>, found: &mut Vec<Location>) {
    found.push(record.name.defined);
    found.extend(record.word.as_ref().map(|value| value.defined));
    found.extend(record.port.as_ref().map(|value| value.defined));
    found.extend(record.offset.as_ref().map(|value| value.defined));
    found.extend(record.large.as_ref().map(|value| value.defined));
    found.extend(record.ratio.as_ref().map(|value| value.defined));
    found.extend(record.enabled.as_ref().map(|value| value.defined));
    found.extend(record.letter.as_ref().map(|value| value.defined));
    found.extend(record.tags.iter().map(|value| value.defined));
    found.extend(record.pair.as_ref().map(|value| value.defined));
    if let Some(choice) = &record.choice {
        found.push(choice.defined);
        match &choice.value {
            Choice::Carried(value) => found.push(value.defined),
            Choice::Fields { at } => found.push(at.defined),
            Choice::Pair(first, second) => found.extend([first.defined, second.defined]),
            Choice::Alone => {}
        }
    }
    found.extend(record.either.as_ref().map(|value| value.defined));
    found.extend(record.nothing.as_ref().map(|value| value.defined));
    found.extend(record.any.as_ref().map(|value| value.defined));
    for nested in record.nested.values() {
        found.push(nested.defined);
        places(&nested.value, found);
    }
}

/// The events of `text` held to the text and to its prefix; where its
/// first node begins, nought for none.
fn hold_reading(text: &str, read: &Result<Vec<(Event<'_>, Span)>, Error>) -> usize {
    let prefix = events::prefix(text);
    hold_events(text, &prefix.events, false);
    match read {
        Ok(read) => {
            hold_events(text, read, true);
            assert_eq!(&prefix.events, read, "a text read is its whole prefix");
            assert_eq!(prefix.stopped, None, "a text read stopped");
            assert!(
                text.char_indices()
                    .all(|(offset, character)| events::holds(character)
                        || (offset == 0 && character == '\u{feff}')),
                "a text read holds a character no YAML file holds"
            );
            read.iter()
                .find(|(event, _)| !matches!(event, Event::Comment(_)))
                .map_or(0, |(_, span)| span.start)
        }
        Err(error) => {
            hold_refusal(text, error);
            assert_eq!(
                prefix.stopped.as_ref(),
                Some(error),
                "a prefix stopped otherwise"
            );
            0
        }
    }
}

/// Any value of `text`, held to its events `read`: read exactly where they
/// say, as they make it, and with its place where the first node begins.
fn hold_value(
    text: &str,
    read: &Result<Vec<(Event<'_>, Span)>, Error>,
    first: usize,
) -> Result<Json, Error> {
    let value = atomos_yaml::read::<Json>(text);
    match read {
        Err(refused) => assert_eq!(
            value.as_ref().err(),
            Some(refused),
            "any value read otherwise"
        ),
        Ok(read) => match (value_of(read), &value) {
            (Ok(made), Ok(value)) => assert_eq!(&made, value, "any value is not the events' value"),
            (Err((at, kind)), Err(error)) => {
                hold_place(text, error.location(), "a value refused");
                assert_eq!(
                    (error.location().offset(), error.kind()),
                    (at, &kind),
                    "refused otherwise than at the value JSON has no room for"
                );
            }
            (made, value) => panic!("the events make {made:?}, and any value reads {value:?}"),
        },
    }
    let spanned = atomos_yaml::read::<Spanned<Json>>(text);
    assert_eq!(
        spanned.as_ref().map(|spanned| &spanned.value),
        value.as_ref(),
        "a value with its place read otherwise than the value"
    );
    if let Ok(spanned) = &spanned {
        hold_place(text, spanned.defined, "the whole's place");
        assert_eq!(
            spanned.defined.offset(),
            first,
            "the whole is not where its first event begins"
        );
    }
    value
}

/// `value` written as JSON, compact and indented, read back as itself --
/// where no key written grows past what a key may be.
fn hold_written(value: &Json) {
    if longest_key(value) > LONGEST_KEY {
        return;
    }
    for json in [
        atomos_json::to_string(value),
        atomos_json::to_string_pretty(value),
    ] {
        let json = json.expect("a value read writes");
        let written = held(&json);
        if written.len() > MOST_BYTES {
            continue;
        }
        match atomos_yaml::read::<Json>(&written) {
            Ok(again) => assert_eq!(&again, value, "{written:?} reads as another value"),
            Err(error) => panic!("{written:?}, written of {value:?}, is refused: {error}"),
        }
    }
}

/// A choice no word names, read from `text` through what serde keeps of
/// any value: the shape that `value` has -- a list only where no key of
/// the events `read` is kept as a truth value or a number.
fn hold_untagged(text: &str, read: &[(Event<'_>, Span)], value: &Json) {
    let expected = match value {
        Json::Number(number) => number.as_u64().map(Either::Number),
        Json::String(said) => Some(Either::Text(said.clone())),
        Json::Array(items) if !typed_key(read) => Some(Either::List(items.clone())),
        Json::Null | Json::Bool(_) | Json::Object(_) | Json::Array(_) => None,
    };
    assert_eq!(
        atomos_yaml::read::<Either>(text).ok(),
        expected,
        "an untagged choice read otherwise than its value"
    );
}

/// `refused`, a refusal of `text`, held to say no run of it but a word as
/// short as a refusal names back: its text, its kind's `Debug` and the
/// error said whole -- its field's path, the keys of the tables it is in,
/// is the place it names, not what it read.
fn hold_withheld(text: &str, refused: &Error) {
    for said in [
        refused.to_string(),
        format!("{:?}", refused.kind()),
        atomos_error::said(refused),
    ] {
        assert_eq!(
            run_said(text, &said, LONGEST_NAMED_WORD),
            None,
            "a refusal says nothing it read: {said}"
        );
    }
}

/// `byte` turned to another of its kind: a letter by 13, a digit from 1 to
/// 9 by 4 among them, a nought kept, so that no number gains a leading
/// nought; any other byte kept.
fn turned(byte: u8) -> u8 {
    match byte {
        b'a'..=b'z' => b'a' + (byte - b'a' + 13) % 26,
        b'A'..=b'Z' => b'A' + (byte - b'A' + 13) % 26,
        b'1'..=b'9' => b'1' + (byte - b'1' + 4) % 9,
        _ => byte,
    }
}

/// The most digits a plain number may have to be turned: of fewer than
/// 16, a whole number stays inside 64 bits and a decimal one inside
/// `f64`'s range, either way.
const TURNED_DIGITS: usize = 15;

/// What a plain scalar's text is, as any value reads it: its resolution,
/// and whether it is a word YAML 1.1 or 1.2 types otherwise.
fn plain_kind(text: &str) -> (Resolution, bool) {
    (resolution(text), elsewhere(text).is_some())
}

/// The bytes of `text` in `range` turned.
fn turn(text: &mut [u8], range: std::ops::Range<usize>) {
    for byte in text.get_mut(range).unwrap_or_default() {
        *byte = turned(*byte);
    }
}

/// The text of `scalar` turned, as [`twin`] turns it.
fn turned_text(scalar: &str) -> String {
    scalar
        .bytes()
        .map(|byte| char::from(turned(byte)))
        .collect()
}

/// `text`'s twin: each letter and digit of each scalar its events `read`
/// before it stops turned -- a double-quoted one's escapes kept whole, a
/// literal block's header kept -- the same document, or the same fault at
/// the same place, but for what its scalars hold. None where turning a
/// plain scalar would change its kind -- `true` to text, `yes` to a word
/// read otherwise -- or a number's turned digits could leave its type's
/// range, a double-quoted one escapes a character by its number, or a
/// scalar holds more than ASCII; and where a plain scalar is
/// a word YAML 1.1 or 1.2 types otherwise, which a refusal names where it
/// is short (Q-525): the twin would be another document, or another
/// refusal by design.
fn twin(text: &str, read: &[(Event<'_>, Span)]) -> Option<String> {
    let mut twin = text.as_bytes().to_vec();
    for (event, span) in read {
        let Event::Scalar {
            text: scalar,
            style,
        } = event
        else {
            continue;
        };
        let written = text.get(span.start..span.end)?;
        if !written.is_ascii() {
            return None;
        }
        match style {
            Style::Plain => {
                let kind = plain_kind(scalar);
                if kind.1 || kind != plain_kind(&turned_text(scalar)) {
                    return None;
                }
                if matches!(kind.0, Resolution::Integer | Resolution::Float)
                    && (scalar.bytes().filter(u8::is_ascii_digit).count() > TURNED_DIGITS
                        || scalar.bytes().any(|byte| byte.is_ascii_alphabetic()))
                {
                    return None;
                }
                turn(&mut twin, span.start..span.end);
            }
            Style::SingleQuoted => turn(&mut twin, span.start..span.end),
            // An escape of a character by its number may write a letter
            // or a digit, which the twin cannot turn: two keys equal as
            // read would be two keys in the twin.
            Style::DoubleQuoted
                if ["\\x", "\\u", "\\U"]
                    .iter()
                    .any(|escape| written.contains(escape)) =>
            {
                return None;
            }
            Style::DoubleQuoted => {
                let bytes = written.as_bytes();
                let mut index = 0;
                while let Some(&byte) = bytes.get(index) {
                    if byte == b'\\' {
                        index += match bytes.get(index + 1) {
                            Some(b'x') => 4,
                            Some(b'u') => 6,
                            Some(b'U') => 10,
                            _ => 2,
                        };
                    } else {
                        turn(&mut twin, span.start + index..span.start + index + 1);
                        index += 1;
                    }
                }
            }
            Style::Literal => {
                let header = written.find('\n').map_or(written.len(), |end| end + 1);
                turn(&mut twin, span.start + header..span.end);
            }
        }
    }
    String::from_utf8(twin).ok()
}

/// What a refusal of any value says that its twin must say alike: its
/// text, its kind, its place and its key's place.
fn twin_said(refused: &Error) -> (String, String, Location, Option<Location>) {
    (
        refused.to_string(),
        format!("{:?}", refused.kind()),
        refused.location(),
        refused.key(),
    )
}

/// `text`, whose events as far as it reads are `read`, refused as any
/// value as its twin is, where it has one. Not a key refused as written
/// twice: the key it is refused at is the one the reading stops before,
/// which the twin leaves as it is while it turns the first -- the twin is
/// another document, its keys two. Such a refusal names the two places
/// alone, which [`hold_withheld`] holds.
fn hold_twin(text: &str, read: &[(Event<'_>, Span)]) {
    let Some(twin) = twin(text, read) else {
        return;
    };
    let refused = atomos_yaml::read::<Json>(text).err();
    if refused
        .as_ref()
        .is_some_and(|refused| matches!(refused.kind(), Kind::DuplicateKey { .. }))
    {
        return;
    }
    assert_eq!(
        refused.as_ref().map(twin_said),
        atomos_yaml::read::<Json>(&twin)
            .err()
            .as_ref()
            .map(twin_said),
        "a refusal says nothing of what its scalars hold: {twin:?}"
    );
}

/// A typed reading of `text`, each place it holds or refuses at inside it.
fn hold_typed(text: &str) {
    match atomos_yaml::read::<Record<'_>>(text) {
        Ok(record) => {
            let mut found = Vec::new();
            places(&record, &mut found);
            for location in found {
                hold_place(text, location, "a field's place");
            }
        }
        Err(error) => {
            hold_place(text, error.location(), "a record refused");
            hold_withheld(text, &error);
        }
    }
}

/// One run: the text, read by each reader and held to the others.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let read = events::read(text);
    let first = hold_reading(text, &read);
    hold_twin(text, &events::prefix(text).events);
    let value = hold_value(text, &read, first);
    if let Err(refused) = &value {
        hold_withheld(text, refused);
    }
    if let (Ok(read), Ok(value)) = (&read, &value) {
        hold_written(value);
        hold_untagged(text, read, value);
    }
    hold_typed(text);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
