// SPDX-License-Identifier: Apache-2.0

//! The configuration editor (`atomos_config::edit`, decision 0101): any text
//! read as a document to edit, and any operation at any of its places --
//! set, insert, remove, append, rename, comment -- either refused, the
//! document unchanged, or made so that an independent judge agrees: the
//! configuration's reader, `serde-saphyr`, reads the result as the text
//! before with the intended change, and the parser's own comment events
//! are those before -- in order, but for those a removal takes and the one
//! a comment writes (the explicit-choices design §2.5, round-trip proof 4).
//! A text the editor reads, the reader reads too. A result the editor
//! refuses as read otherwise than intended is a crash here as well: it
//! means the editor planned a wrong edit.
//!
//! The first three bytes choose: the operation, the place among the
//! document's, and the value written; the rest is the text. Pure: no file,
//! no clock -- a crash is reproducible from the input alone. Its seeds are
//! files of the corpus the editor's tests walk: the reference project, a
//! machine with block scalars and flow lists, comments and blank lines, and
//! flow collections over several lines with comments beside their children.

use atomos_config::edit::{
    self, Error, Operation, Placement, Scalar, Segment, Substitution, Value,
};
use granit_parser::{Event, Parser};
use serde_json::Value as Json;

/// The values an operation writes, the selector byte picking one: plain
/// words, lines and separators, and every kind of scalar the reader may
/// take for another type than text, and what the template engine reads.
const WRITTEN: [&str; 24] = [
    "v",
    "two\nlines\n",
    "it's: # not a comment",
    "-1",
    "a, b]",
    "",
    " leading",
    "{{ x }}",
    "nULL",
    "NuLl",
    "Off",
    "yES",
    "nan",
    "-Inf",
    "2026-12-12",
    "<<",
    "=",
    "{% if x %}",
    "{# x #}",
    "a\u{2028}b",
    "\u{feff}x",
    "${x}",
    "~",
    "- x",
];

/// `text` as the configuration's reader reads it: a document of nothing but
/// comments as an empty mapping, as the editor takes one.
fn reading(text: &str) -> Option<Json> {
    if text.lines().all(holds_no_node) {
        return Some(Json::Object(serde_json::Map::new()));
    }
    serde_saphyr::from_str(text).ok()
}

/// Whether `line` holds no node: blank, a comment, or a document's marker
/// with nothing after it but a comment -- a file of nothing else is read as
/// an empty mapping.
fn holds_no_node(line: &str) -> bool {
    let line = line.trim_end();
    let rest = ["---", "..."]
        .iter()
        .find_map(|marker| {
            line.strip_prefix(marker)
                .filter(|rest| rest.is_empty() || rest.starts_with([' ', '\t']))
        })
        .unwrap_or(line)
        .trim();
    rest.is_empty() || rest.starts_with('#')
}

/// `value` as the reader reads it, written.
fn json_of(value: &Value) -> Option<Json> {
    Some(match value {
        Value::Scalar(Scalar::Text(text)) => Json::String(text.clone()),
        Value::Scalar(Scalar::Plain(text)) => reading(&format!("{text}\n"))?,
        Value::Mapping(entries) => Json::Object(
            entries
                .iter()
                .map(|(key, value)| Some((key.clone(), json_of(value)?)))
                .collect::<Option<_>>()?,
        ),
        Value::Sequence(items) => Json::Array(items.iter().map(json_of).collect::<Option<_>>()?),
    })
}

/// The JSON value at `segments` of `json`: each step a key or a position.
fn json_at<'j>(json: &'j mut Json, segments: &[Segment]) -> &'j mut Json {
    segments.iter().fold(json, |here, segment| match segment {
        Segment::Key(key) => &mut here[key.as_str()],
        Segment::Index(index) => &mut here[*index],
        Segment::Item { .. } => unreachable!("a document's paths name entries and positions"),
    })
}

/// `before`, the reading of a file, with `operation` made.
fn expected(before: &Json, operation: &Operation) -> Option<Json> {
    let mut json = before.clone();
    let segments = &operation.path().segments;
    match operation {
        Operation::Set { value, .. } => {
            *json_at(&mut json, segments) = json_of(&Value::Scalar(value.clone()))?;
        }
        Operation::Insert { key, value, .. } => {
            let here = json_at(&mut json, segments);
            if !here.is_object() {
                *here = Json::Object(serde_json::Map::new());
            }
            here[key.as_str()] = json_of(value)?;
        }
        Operation::Append { value, .. } => {
            let here = json_at(&mut json, segments);
            if !here.is_array() {
                *here = Json::Array(Vec::new());
            }
            here.as_array_mut()?.push(json_of(value)?);
        }
        Operation::Remove { .. } => {
            let (last, parent) = segments.split_last()?;
            let here = json_at(&mut json, parent);
            match last {
                Segment::Key(key) => {
                    here.as_object_mut()?.remove(key);
                }
                Segment::Index(index) => {
                    here.as_array_mut()?.remove(*index);
                }
                Segment::Item { .. } => return None,
            }
        }
        Operation::Rename { key, .. } => {
            let (Segment::Key(old), parent) = segments.split_last()? else {
                return None;
            };
            let here = json_at(&mut json, parent).as_object_mut()?;
            let value = here.remove(old)?;
            here.insert(key.clone(), value);
        }
        Operation::Comment { .. } => {}
    }
    Some(json)
}

/// The text of each comment of `text`, in order, as the parser's events say
/// them.
fn comments(text: &str) -> Vec<String> {
    let offsets: Vec<usize> = text
        .char_indices()
        .map(|(at, _)| at)
        .chain(std::iter::once(text.len()))
        .collect();
    let mut parser = Parser::new_from_str(text);
    let mut found = Vec::new();
    while let Some(Ok((event, span))) = parser.next_event() {
        if let Event::Comment(..) = event {
            let at = offsets[span.start.index()];
            let end = text[at..].find('\n').map_or(text.len(), |end| at + end);
            found.push(text[at..end].trim_end().to_owned());
        }
    }
    found
}

/// Whether `shorter` is `longer` with some of its items left out.
fn within(shorter: &[String], longer: &[String]) -> bool {
    let mut rest = longer.iter();
    shorter.iter().all(|wanted| rest.any(|each| each == wanted))
}

/// The operation the selector bytes choose, at `path`.
fn chosen(kind: u8, chosen: u8, path: edit::Path) -> Operation {
    let written = WRITTEN[usize::from(chosen) % WRITTEN.len()];
    let value = match chosen / 8 % 3 {
        0 => Value::text(written),
        1 => Value::plain("7"),
        _ => Value::mapping(vec![
            ("k", Value::text(written)),
            (
                "l",
                Value::Sequence(vec![Value::plain("1"), Value::text(written)]),
            ),
        ]),
    };
    match kind % 7 {
        0 => Operation::Set {
            path,
            value: if chosen % 2 == 0 {
                Scalar::Text(written.to_owned())
            } else {
                Scalar::Plain("7".to_owned())
            },
            substitution: Substitution::Kept,
        },
        1 => Operation::Insert {
            path,
            key: written.to_owned(),
            value,
            placement: Placement::Last,
        },
        2 => Operation::Remove { path },
        3 => Operation::Append { path, value },
        4 => Operation::Rename {
            path,
            key: format!("r{chosen}"),
        },
        5 => Operation::Comment {
            path,
            text: written.to_owned(),
        },
        _ => Operation::Insert {
            path,
            key: "zz".to_owned(),
            value,
            placement: Placement::Ordered(vec!["a".to_owned(), "zz".to_owned(), "name".to_owned()]),
        },
    }
}

/// One run: the selector bytes, then the text.
fn exercise(data: &[u8]) {
    let [kind, pick, choice, rest @ ..] = data else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    let Ok(document) = edit::read(text) else {
        return;
    };
    let before = reading(text).expect("a text the editor reads, the reader reads too");
    let paths = document.paths();
    let Some(path) = paths.get(usize::from(*pick) % paths.len().max(1)).cloned() else {
        return;
    };
    let operation = chosen(*kind, *choice, path);
    let mut edited = document.clone();
    match edited.apply(&operation) {
        Ok(_) => {
            let new = edited.text();
            assert_eq!(
                reading(new),
                expected(&before, &operation),
                "{operation:?}: the reader's reading is not the intended change"
            );
            let (old_comments, new_comments) = (comments(text), comments(new));
            match &operation {
                Operation::Remove { .. } => assert!(
                    within(&new_comments, &old_comments),
                    "{operation:?}: a comment moved or came"
                ),
                Operation::Comment { text: said, .. } => {
                    let said = if said.is_empty() {
                        "#".to_owned()
                    } else {
                        format!("# {said}")
                    };
                    // The comment written is one of those alike, wherever
                    // it stands among them.
                    let written = (0..new_comments.len()).any(|at| {
                        let mut without = new_comments.clone();
                        without.remove(at) == said && without == old_comments
                    });
                    assert!(
                        written,
                        "{operation:?}: the comment written, and no other change"
                    );
                }
                _ => assert_eq!(new_comments, old_comments, "{operation:?}"),
            }
        }
        Err(Error::Unverified { path, .. }) => {
            panic!(
                "{operation:?}: the editor read its own result at {path} otherwise than intended"
            )
        }
        Err(_) => assert_eq!(edited.text(), document.text(), "refused, and unchanged"),
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("edit: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
