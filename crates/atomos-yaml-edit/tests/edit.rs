// SPDX-License-Identifier: Apache-2.0

//! The editor on every configuration atomos has -- each example, each YAML
//! file of the brain and the manual, the reference among them, each machine
//! the command line's tests build, and each YAML listing of a page -- and on
//! generated ones: each operation at every place it can be made gives a file
//! whose reading by the configuration's reader is the reading before with
//! the change, and every byte outside what it replaced is as it was
//! (the explicit-choices design §2.5, its round-trip proofs 1 and 2).
//!
//! The judge is independent of the editor's model: the reading is the
//! configuration's reader's own, `atomos_yaml::read` into a tree of JSON's
//! values, held to the reading before with the change -- the editor lays a
//! file out from that reader's events, and what is tested is what it plans
//! and splices; the comments are the reader's own events, held to
//! the rule of what each operation may take and change -- a removed child
//! takes its own lines alone, and every comment kept stands beside the same
//! text, but on the lines of the node the operation is made on. And an entry
//! inserted and removed again, an item appended and removed again, give the
//! file back byte for byte (proof 3).

use std::fmt::Write as _;
use std::ops::Range;
use std::path::{Path as FilePath, PathBuf};

use atomos_json::Value as Json;
use atomos_yaml::Resolution;
use atomos_yaml::events::{self, Event, Notation, Style};
use atomos_yaml_edit::{
    self as edit, Document, Error, Kind, Operation, Path, Placement, Scalar, Segment, Splice,
    Substitution, Value,
};
use proptest::prelude::*;

/// The places the corpus is read from, each with its name from the
/// repository's root: the examples, the documentation and its listings, the
/// files `atomos init` writes, the manual and its listings.
const PLACES: [(&str, &str); 4] = [
    (
        "examples",
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples"),
    ),
    ("docs", concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs")),
    (
        "crates/atomos-cli/data",
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates/atomos-cli/data"),
    ),
    (
        "manual",
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../manual"),
    ),
];

/// `path`, under the place `directory` named `name`, by its name from the
/// repository's root.
fn from_root(name: &str, directory: &FilePath, path: &FilePath) -> String {
    let under = path.strip_prefix(directory).expect("under its place");
    format!("{name}/{}", under.display())
}

/// Every `.yaml` file under `directory`, but under `skipped`.
fn yaml_files(directory: &FilePath, skipped: &[&str], found: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(directory)
        .expect("a directory of the corpus")
        .flatten()
        .map(|entry| entry.path())
        .collect();
    entries.sort();
    for path in entries {
        if skipped.iter().any(|skip| path.ends_with(skip)) {
            continue;
        }
        if path.is_dir() {
            yaml_files(&path, skipped, found);
        } else if path
            .extension()
            .is_some_and(|extension| extension == "yaml")
        {
            found.push(path);
        }
    }
}

/// Every `.md` file under `directory`.
fn pages(directory: &FilePath, found: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(directory)
        .expect("a directory of pages")
        .flatten()
        .map(|entry| entry.path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            pages(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "md") {
            found.push(path);
        }
    }
}

/// The corpus: each file and listing by its name, and its text.
fn corpus() -> Vec<(String, String)> {
    let mut corpus = Vec::new();
    let mut found = Vec::new();
    for (name, directory) in PLACES {
        let directory = FilePath::new(directory);
        let mut files = Vec::new();
        // The manual's own, but for its prose linter's styles, and the
        // rulebook's glossary, the data its rules' words are generated from:
        // neither is configuration, which a person edits.
        yaml_files(directory, &["styles", "schema/glossary.yaml"], &mut files);
        for path in files {
            let text = std::fs::read_to_string(&path).expect("a file of the corpus");
            corpus.push((from_root(name, directory, &path), text));
        }
        // The pages: the documentation's, and the manual's sources.
        let paged = match name {
            "docs" => Some(directory.to_path_buf()),
            "manual" => Some(directory.join("src")),
            _ => None,
        };
        if let Some(paged) = paged {
            let mut listed = Vec::new();
            pages(&paged, &mut listed);
            found.extend(
                listed
                    .into_iter()
                    .map(|page| (from_root(name, directory, &page), page)),
            );
        }
    }
    for (name, page) in found {
        let text = std::fs::read_to_string(&page).expect("a page");
        let mut listing: Option<(usize, String)> = None;
        for (number, line) in text.lines().enumerate() {
            let fence = line.trim_start();
            match &mut listing {
                None if fence == "```yaml" || fence.starts_with("```yaml ") => {
                    listing = Some((number + 1, String::new()));
                }
                Some((first, block)) if fence == "```" => {
                    // A listing that includes a file shows a file of the
                    // corpus.
                    if !block.contains("{{#include") {
                        corpus.push((format!("{name}:{first}"), std::mem::take(block)));
                    }
                    listing = None;
                }
                Some((_, block)) => {
                    block.push_str(line);
                    block.push('\n');
                }
                None => {}
            }
        }
    }
    corpus
}

/// The corpus, each read: every file is YAML as written (decision 0282,
/// T1).
fn documents() -> Vec<(String, String, Document)> {
    corpus()
        .into_iter()
        .map(|(name, text)| {
            let document = edit::read(&text)
                .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
            (name, text, document)
        })
        .collect()
}

/// `text` as the configuration's reader reads it: each plain scalar by
/// atomos-yaml's resolution, as a field of its kind reads it -- not as a
/// value of any kind, which refuses a word other readers type (Q-525), a
/// file may hold all the same where a field of text takes it.
fn reading(text: &str) -> Json {
    if text.lines().all(holds_no_node) {
        return Json::Object(atomos_json::Map::new());
    }
    let read = events::read(text)
        .unwrap_or_else(|error| panic!("unread: {}\n{text}", atomos_error::said(&error)));
    let nodes: Vec<Event<'_>> = read
        .into_iter()
        .map(|(event, _)| event)
        .filter(|event| !matches!(event, Event::Comment(_)))
        .collect();
    json_from(&nodes, &mut 0)
}

/// The node of `nodes` at `at`, as JSON; `at` moved past it.
fn json_from(nodes: &[Event<'_>], at: &mut usize) -> Json {
    let node = &nodes[*at];
    *at += 1;
    match node {
        Event::Scalar {
            text,
            style: Style::Plain,
        } => match atomos_yaml::resolution(text) {
            Resolution::Null => Json::Null,
            Resolution::Boolean(truth) => Json::Bool(truth),
            Resolution::Integer | Resolution::Float => {
                atomos_json::from_str(text).unwrap_or_else(|_| Json::String(text.to_string()))
            }
            Resolution::Text => Json::String(text.to_string()),
        },
        Event::Scalar { text, .. } => Json::String(text.to_string()),
        Event::SequenceStart(_) => {
            let mut items = Vec::new();
            while !matches!(nodes[*at], Event::SequenceEnd) {
                items.push(json_from(nodes, at));
            }
            *at += 1;
            Json::Array(items)
        }
        Event::MappingStart(_) => {
            let mut entries = atomos_json::Map::new();
            while !matches!(nodes[*at], Event::MappingEnd) {
                let key = match json_from(nodes, at) {
                    Json::String(key) => key,
                    other => other.to_string(),
                };
                entries.insert(key, json_from(nodes, at));
            }
            *at += 1;
            Json::Object(entries)
        }
        other => panic!("a node where {other:?} stands"),
    }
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

/// `value` as the reader reads it, written: a text with each `${` written
/// `$${`, which substitution reads as these characters (decision 0282, T2).
fn json_of(value: &Value) -> Json {
    match value {
        Value::Scalar(Scalar::Text(text)) => Json::String(text.replace("${", "$${")),
        Value::Scalar(Scalar::Plain(text)) => reading(&format!("{text}\n")),
        Value::Mapping(entries) => Json::Object(
            entries
                .iter()
                .map(|(key, value)| (key.clone(), json_of(value)))
                .collect(),
        ),
        Value::Sequence(items) => Json::Array(items.iter().map(json_of).collect()),
    }
}

/// The JSON value at `segments` of `json`.
fn json_at<'j>(json: &'j mut Json, segments: &[Segment]) -> &'j mut Json {
    let mut here = json;
    for segment in segments {
        here = match segment {
            Segment::Key(key) => &mut here[key.as_str()],
            Segment::Index(index) => &mut here[*index],
            Segment::Item { field, value } => {
                let items = here.as_array_mut().expect("a list");
                let index = items
                    .iter()
                    .position(|item| item[field.as_str()] == Json::String(value.clone()))
                    .expect("the item");
                &mut items[index]
            }
        };
    }
    here
}

/// `before`, the reading of a file, with `operation` made.
fn expected(before: &Json, operation: &Operation) -> Json {
    let mut json = before.clone();
    let segments = &operation.path().segments;
    match operation {
        Operation::Set { value, .. } => {
            *json_at(&mut json, segments) = json_of(&Value::Scalar(value.clone()));
        }
        Operation::Insert { key, value, .. } => {
            let here = json_at(&mut json, segments);
            if !here.is_object() {
                *here = Json::Object(atomos_json::Map::new());
            }
            here[key.as_str()] = json_of(value);
        }
        Operation::Append { value, .. } => {
            let here = json_at(&mut json, segments);
            if !here.is_array() {
                *here = Json::Array(Vec::new());
            }
            here.as_array_mut().expect("a list").push(json_of(value));
        }
        Operation::Remove { .. } => {
            let (last, parent) = segments.split_last().expect("not the root");
            let here = json_at(&mut json, parent);
            match last {
                Segment::Key(key) => {
                    here.as_object_mut().expect("a mapping").remove(key);
                }
                Segment::Index(index) => {
                    here.as_array_mut().expect("a list").remove(*index);
                }
                Segment::Item { .. } => unreachable!("the corpus walks lists by position"),
            }
        }
        Operation::Rename { key, .. } => {
            let (last, parent) = segments.split_last().expect("not the root");
            let Segment::Key(old) = last else {
                unreachable!("a rename names an entry");
            };
            let here = json_at(&mut json, parent)
                .as_object_mut()
                .expect("a mapping");
            let value = here.remove(old).expect("the entry");
            here.insert(key.clone(), value);
        }
        Operation::Comment { .. } => {}
    }
    json
}

/// Where the line holding `at` of `text` begins.
fn line_start(text: &str, at: usize) -> usize {
    text[..at].rfind('\n').map_or(0, |found| found + 1)
}

/// Where the line holding `at` of `text` ends.
fn line_end(text: &str, at: usize) -> usize {
    text[at..].find('\n').map_or(text.len(), |found| at + found)
}

/// The comments of `text`, as the reader's own events say them: where each
/// begins, and its text.
fn comments(text: &str) -> Vec<(usize, String)> {
    events::prefix(text)
        .events
        .into_iter()
        .filter(|(event, _)| matches!(event, Event::Comment(..)))
        .map(|(_, span)| (span.start, text[span.range()].trim_end().to_owned()))
        .collect()
}

/// A node as the parser's events place it: where it begins and ends, and
/// its children -- each an entry's key or none, and where the child begins:
/// an entry at its key, an item at its node.
#[derive(Debug)]
struct Placed {
    /// Its first byte.
    start: usize,
    /// After its last byte of text.
    end: usize,
    /// Its children.
    children: Vec<(Option<String>, usize, Placed)>,
}

/// The nodes of `text`, from the reader's events.
fn placed(text: &str) -> Option<Placed> {
    let events: Vec<_> = events::prefix(text)
        .events
        .into_iter()
        .filter(|(event, _)| !matches!(event, Event::Comment(..)))
        .map(|(event, span)| (event, span.range()))
        .collect();
    let mut at = 0;
    (!events.is_empty()).then(|| build(text, &events, &mut at))
}

/// The node whose events begin at `at` of `events`, in `text`: a null
/// written as nothing where the reader places it, right after its `:` or
/// its dash.
fn build(text: &str, events: &[(Event<'_>, Range<usize>)], at: &mut usize) -> Placed {
    let (event, range) = &events[*at];
    *at += 1;
    if let Event::Scalar { .. } = event {
        let end = text[..range.end].trim_end().len().max(range.start);
        return Placed {
            start: range.start,
            end,
            children: Vec::new(),
        };
    }
    let (mapping, flow) = match event {
        Event::MappingStart(notation) => (true, *notation == Notation::Flow),
        Event::SequenceStart(notation) => (false, *notation == Notation::Flow),
        other => panic!("{other:?} where a node begins"),
    };
    let mut children = Vec::new();
    loop {
        if let (Event::MappingEnd | Event::SequenceEnd, close) = &events[*at] {
            *at += 1;
            // A block collection is its children: from the first one's
            // start, its key's or its own, to where the last one ends.
            let start = if flow {
                range.start
            } else {
                children.first().map_or(range.start, |(_, start, _)| *start)
            };
            return Placed {
                start,
                end: close.end,
                children,
            };
        }
        if mapping {
            let Event::Scalar { text: key, .. } = &events[*at].0 else {
                panic!("a key that is no scalar");
            };
            let key = key.to_string();
            let key_start = events[*at].1.start;
            *at += 1;
            let value = build(text, events, at);
            children.push((Some(key), key_start, value));
        } else {
            let item = build(text, events, at);
            children.push((None, item.start, item));
        }
    }
}

/// The child at `segment` of `node`: its key's or its own start, and it.
fn child<'p>(node: &'p Placed, segment: &Segment) -> (usize, &'p Placed) {
    let found = match segment {
        Segment::Key(key) => node
            .children
            .iter()
            .find(|(name, ..)| name.as_deref() == Some(key.as_str())),
        Segment::Index(index) => node.children.get(*index),
        Segment::Item { .. } => unreachable!("the corpus walks lists by position"),
    };
    let (_, start, child) = found.expect("the child");
    (*start, child)
}

/// The node at `segments` under `root`, and where it begins as a child.
fn at_path<'p>(root: &'p Placed, segments: &[Segment]) -> (usize, &'p Placed) {
    segments
        .iter()
        .fold((root.start, root), |(_, node), segment| {
            child(node, segment)
        })
}

/// The lines of `text` a child that begins at `start` and ends at `end`
/// owns, by the design's rule: from the comment lines directly above it at
/// its column -- not the document's header -- or from its dash, where it
/// shares its line with the dash of its item, or from itself after another
/// child; to its last line's end, and the comment lines after it indented
/// deeper than it begins.
fn owned_lines(text: &str, start: usize, end: usize) -> Range<usize> {
    let line = line_start(text, start);
    let before = text[line..start].trim_end();
    // An item begins at its dash.
    let start = match before.strip_suffix('-') {
        Some(rest) if rest.trim().is_empty() => line + before.len() - 1,
        _ => start,
    };
    let column = start - line;
    let mut from = if text[line..start].trim().is_empty() {
        line
    } else {
        start
    };
    if from == line {
        let mut above = line;
        while above > 0 {
            let previous = line_start(text, above - 1);
            let written = &text[previous..above - 1];
            let trimmed = written.trim_start();
            if !(trimmed.starts_with('#') && written.len() - trimmed.len() == column) {
                break;
            }
            above = previous;
        }
        // The comment lines that begin the document, or follow its `---`,
        // are its header: the marker a line of its own, not the end of a
        // line that ends in dashes, as a PEM block's last line does.
        let header = above == 0 || text[line_start(text, above - 1)..above - 1].trim_end() == "---";
        if !header {
            from = above;
        }
    }
    let mut to = line_end(text, end);
    while to < text.len() {
        let next = line_end(text, to + 1);
        let written = &text[to + 1..next];
        let trimmed = written.trim_start();
        if !(trimmed.starts_with('#') && written.len() - trimmed.len() > column) {
            break;
        }
        to = next;
    }
    from..to
}

/// `prefix`, the text before a comment on its line, without its layout --
/// indentation, dashes -- and what stands in for removed text at its end;
/// of several children on its line, the last's.
fn beside(prefix: &str) -> &str {
    let mut rest = prefix.trim();
    while let Some(shorter) = rest.strip_prefix("- ") {
        rest = shorter.trim_start();
    }
    while let Some(shorter) = rest
        .strip_suffix(',')
        .or_else(|| rest.strip_suffix("{}"))
        .or_else(|| rest.strip_suffix("[]"))
    {
        rest = shorter.trim_end();
    }
    // Of several children on the line, the last's.
    rest.rsplit_once([',', '[', '{'])
        .map_or(rest, |(_, last)| last.trim_start())
}

/// `operation` on `old`, which gave `new`, held to the comments of `old`:
/// every one kept in order but those a removed child owns, a comment written
/// where one was asked for, and each kept beside the same text -- but on the
/// first and last lines of the node the operation is made on.
fn comments_kept(old: &str, new: &str, operation: &Operation) -> Result<(), String> {
    let (before, mut after) = (comments(old), comments(new));
    if let Operation::Comment { text, .. } = operation {
        let said = if text.is_empty() {
            "#".to_owned()
        } else {
            format!("# {text}")
        };
        let written = after
            .iter()
            .position(|(_, comment)| *comment == said)
            .ok_or("the comment asked for is not there")?;
        after.remove(written);
    }
    let Some(root) = placed(old) else {
        return (before == after)
            .then_some(())
            .ok_or_else(|| "a comment changed".to_owned());
    };
    let segments = &operation.path().segments;
    let (subject, owned) = match operation {
        Operation::Remove { .. } => {
            let (parent, last) = (
                &segments[..segments.len() - 1],
                &segments[segments.len() - 1],
            );
            let (_, parent) = at_path(&root, parent);
            let (start, child) = child(parent, last);
            (
                Some((parent.start, parent.end)),
                owned_lines(old, start, child.end),
            )
        }
        Operation::Comment { .. } => (None, 0..0),
        Operation::Rename { .. } => {
            let (start, _) = at_path(&root, segments);
            (Some((start, start)), 0..0)
        }
        _ => {
            let (_, node) = at_path(&root, segments);
            (Some((node.start, node.end)), 0..0)
        }
    };
    let exempt: Vec<usize> = subject.map_or_else(Vec::new, |(start, end)| {
        vec![line_start(old, start), line_start(old, end)]
    });
    let mut kept = after.iter();
    for (number, (at, comment)) in before.iter().enumerate() {
        // Of comments alike, one the operation owns is the one gone where
        // fewer are left after than before.
        let alike = |list: &mut dyn Iterator<Item = &(usize, String)>| {
            list.filter(|(_, other)| other == comment).count()
        };
        let gone =
            owned.contains(at) && alike(&mut before[number..].iter()) > alike(&mut kept.clone());
        let next = kept.clone().next().filter(|(_, next)| next == comment);
        let Some((new_at, _)) = next.filter(|_| !gone) else {
            if owned.contains(at) {
                continue;
            }
            return Err(format!("{comment:?}, not the operation's own, is gone"));
        };
        kept.next();
        let (old_line, new_line) = (line_start(old, *at), line_start(new, *new_at));
        let prefix = &old[old_line..*at];
        if !prefix.trim().is_empty()
            && !exempt.contains(&old_line)
            && beside(prefix) != beside(&new[new_line..*new_at])
        {
            return Err(format!("{comment:?} stands beside other text"));
        }
    }
    kept.next().map_or(Ok(()), |(_, comment)| {
        Err(format!("{comment:?} was not there"))
    })
}

/// What made of every operation tells.
#[derive(Debug, Default)]
struct Tally {
    /// Operations made, by their word.
    made: std::collections::BTreeMap<&'static str, usize>,
    /// Operations refused, by their word and why.
    refused: std::collections::BTreeMap<String, usize>,
}

/// `operation` made on `document`, the file `name` read as `before`: held
/// to the reader and to every byte outside its range, or refused for a
/// reason the operation may be refused for there -- never for a reading
/// other than intended.
fn exercised(
    name: &str,
    document: &Document,
    before: &Json,
    operation: &Operation,
    tally: &mut Tally,
) {
    let mut edited = document.clone();
    match edited.apply(operation) {
        Ok(Splice { range, written }) => {
            let (old, new) = (document.text(), edited.text());
            assert_eq!(
                &old[..range.start],
                &new[..range.start],
                "{name}: {operation:?}"
            );
            assert_eq!(
                &old[range.end..],
                &new[range.start + written..],
                "{name}: {operation:?}"
            );
            assert_eq!(
                reading(new),
                expected(before, operation),
                "{name}: {operation:?}\n--- after\n{new}"
            );
            if let Err(why) = comments_kept(old, new, operation) {
                panic!("{name}: {operation:?}: {why}\n--- before\n{old}\n--- after\n{new}");
            }
            *tally.made.entry(operation.word()).or_default() += 1;
        }
        Err(error @ Error::Unverified { .. }) => {
            panic!(
                "{name}: {operation:?}: {}\n--- before\n{}",
                atomos_error::said(&error),
                document.text()
            );
        }
        Err(error) => {
            let why = match &error {
                Error::Commented { .. } => "a person's comment there",
                Error::Substituted { .. } => "a reference",
                Error::Unwritable { why, .. } => why,
                Error::Unescapable { .. } => "a character a comment cannot escape",
                Error::Exists { .. } => "the key there",
                Error::Mismatched { expected, .. } => expected,
                _ => panic!("{name}: {operation:?}: {}", atomos_error::said(&error)),
            };
            *tally
                .refused
                .entry(format!("{} ({why})", operation.word()))
                .or_default() += 1;
            assert_eq!(
                edited.text(),
                document.text(),
                "{name}: refused, and changed"
            );
        }
    }
}

/// Every operation at every place in `document`.
fn every_operation(name: &str, document: &Document, tally: &mut Tally) {
    let before = reading(document.text());
    let block = Value::mapping(vec![
        ("zz_a", Value::plain("1")),
        (
            "zz_b",
            Value::Sequence(vec![Value::text("x"), Value::text("y: z")]),
        ),
    ]);
    let paths = document.paths();
    for path in &paths {
        let path = path.clone();
        let mut operations = Vec::new();
        match document.kind(&path) {
            Some(Kind::Scalar) => {
                for value in [
                    Scalar::Text("zz_edit".to_owned()),
                    Scalar::Text("one\ntwo\n".to_owned()),
                    Scalar::Text("nULL".to_owned()),
                    Scalar::Text("Off".to_owned()),
                    Scalar::Text("2026-12-12".to_owned()),
                    Scalar::Text("=".to_owned()),
                ] {
                    operations.push(Operation::Set {
                        path: path.clone(),
                        value,
                        substitution: Substitution::Kept,
                    });
                }
            }
            Some(Kind::Mapping) => {
                let keys: Vec<String> = paths
                    .iter()
                    .filter(|other| {
                        other.segments.len() == path.segments.len() + 1
                            && other.segments.starts_with(&path.segments)
                    })
                    .filter_map(|other| match other.segments.last() {
                        Some(Segment::Key(key)) => Some(key.clone()),
                        _ => None,
                    })
                    .collect();
                // After each entry, and before the first; a block at the end.
                for key in &keys {
                    operations.push(Operation::Insert {
                        path: path.clone(),
                        key: "zz_new".to_owned(),
                        value: Value::plain("1"),
                        placement: Placement::Ordered(vec![key.clone(), "zz_new".to_owned()]),
                    });
                }
                if let Some(first) = keys.first() {
                    operations.push(Operation::Insert {
                        path: path.clone(),
                        key: "zz_new".to_owned(),
                        value: Value::text("first"),
                        placement: Placement::Ordered(vec!["zz_new".to_owned(), first.clone()]),
                    });
                }
                operations.push(Operation::Insert {
                    path: path.clone(),
                    key: "zz_block".to_owned(),
                    value: block.clone(),
                    placement: Placement::Last,
                });
            }
            Some(Kind::Sequence) => {
                operations.push(Operation::Append {
                    path: path.clone(),
                    value: Value::text("zz_item"),
                });
                operations.push(Operation::Append {
                    path: path.clone(),
                    value: block.clone(),
                });
            }
            None => unreachable!("a path the document gave"),
        }
        if !path.segments.is_empty() {
            operations.push(Operation::Remove { path: path.clone() });
            operations.push(Operation::Comment {
                path: path.clone(),
                text: "zz said".to_owned(),
            });
            if let Some(Segment::Key(_)) = path.segments.last() {
                operations.push(Operation::Rename {
                    path: path.clone(),
                    key: "zz_renamed".to_owned(),
                });
            }
        }
        for operation in &operations {
            exercised(name, document, &before, operation, tally);
        }
        undone_whole(name, document, (&path, &paths));
    }
}

/// Proof 3 at `path` of `document`: an entry inserted into the mapping
/// there and removed again, or an item appended to the list there and
/// removed again, gives the file back byte for byte -- wherever the insert
/// or the append is made at all.
fn undone_whole(name: &str, document: &Document, (path, paths): (&Path, &[Path])) {
    let (made, undone) = match document.kind(path) {
        Some(Kind::Mapping) => (
            Operation::Insert {
                path: path.clone(),
                key: "zz_new".to_owned(),
                value: Value::plain("1"),
                placement: Placement::Last,
            },
            path.clone().key("zz_new"),
        ),
        Some(Kind::Sequence) => {
            let items = paths
                .iter()
                .filter(|other| other.segments.len() == path.segments.len() + 1)
                .filter(|other| other.segments.starts_with(&path.segments))
                .count();
            (
                Operation::Append {
                    path: path.clone(),
                    value: Value::text("zz_item"),
                },
                path.clone().index(items),
            )
        }
        _ => return,
    };
    let mut edited = document.clone();
    if edited.apply(&made).is_err() {
        return;
    }
    edited
        .apply(&Operation::Remove { path: undone })
        .unwrap_or_else(|error| panic!("{name}: {made:?}: {}", atomos_error::said(&error)));
    assert_eq!(edited.text(), document.text(), "{name}: {made:?}, undone");
}

#[test]
fn every_file_of_the_corpus_reads_and_writes_itself_unchanged() {
    let corpus = corpus();
    let documents = documents();
    // Every one: none is passed over unsaid.
    assert_eq!(documents.len(), corpus.len());
    assert!(corpus.len() > 200, "{} documents", corpus.len());
    for (name, text, document) in &documents {
        assert_eq!(document.text(), text, "{name}");
        // Written as it is, through the write every edit takes.
        let at = tempfile::Builder::new()
            .prefix("atomos-edit-identity-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        let file = at.path().join("file.yaml");
        std::fs::write(&file, text).expect("written");
        edit::replaced(&[
            edit::Replacement::of(&file, Some(document.text().to_owned()), 0o644).expect("read"),
        ])
        .expect("replaced");
        assert_eq!(
            &std::fs::read_to_string(&file).expect("read"),
            text,
            "{name}"
        );
    }
}

#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn every_operation_at_every_place_of_the_corpus_reads_as_intended() {
    let mut tally = Tally::default();
    let documents = documents();
    for (name, _, document) in &documents {
        every_operation(name, document, &mut tally);
    }
    eprintln!("{} documents: {tally:#?}", documents.len());
    for word in ["set", "insert", "remove", "append", "rename", "comment"] {
        assert!(
            tally.made.get(word).is_some_and(|made| *made > 400),
            "{word}: {tally:?}"
        );
    }
}

#[test]
fn a_document_says_what_is_where() {
    let document = edit::read("a:\n  - x\n  - name: gw\nb: {c: 1}\n").expect("read");
    assert_eq!(document.kind(&Path::root()), Some(Kind::Mapping));
    assert_eq!(document.kind(&Path::root().key("a")), Some(Kind::Sequence));
    assert_eq!(
        document.kind(&Path::root().key("a").index(0)),
        Some(Kind::Scalar)
    );
    assert_eq!(
        document.kind(&Path::root().key("a").item("name", "gw")),
        Some(Kind::Mapping)
    );
    assert!(document.contains(&Path::root().key("b").key("c")));
    assert!(!document.contains(&Path::root().key("a").item("name", "other")));
    assert!(!document.contains(&Path::root().key("a").index(5)));
    assert_eq!(document.paths().len(), 7);
    assert_eq!(
        Path::root()
            .key("a")
            .item("name", "gw")
            .key("k")
            .index(1)
            .to_string(),
        "a[name=gw].k[1]"
    );
    assert_eq!(Path::root().to_string(), "the document's root");
    let empty = edit::read("# nothing\n").expect("read");
    assert_eq!(empty.paths(), Vec::<Path>::new());
    assert_eq!(empty.kind(&Path::root()), None);
    assert_eq!(empty.clone().into_text(), "# nothing\n");
}

#[test]
fn a_second_byte_order_mark_is_refused_as_the_reader_refuses_it() {
    // The editor read past the first mark and handed the rest to the
    // reader, which read past the second as if it were the first: a text
    // the configuration's reader refuses, the editor read (the edit
    // target's finding).
    for text in [
        "\u{feff}\u{feff}a: 1\n",
        "\u{feff}\u{feff}8i:",
        "\u{feff}\u{feff}c-c--",
    ] {
        let reader = atomos_yaml::events::read(text).expect_err("two marks");
        let Err(refused) = edit::read(text) else {
            panic!("{text:?}: the editor read what the reader refuses");
        };
        assert_eq!(
            refused.to_string(),
            format!(
                "line {}, column {}: {}",
                reader.location().line(),
                reader.location().column(),
                reader.kind()
            ),
            "{text:?}"
        );
    }
    // One mark, as the first character, is read past by both.
    assert!(edit::read("\u{feff}a: 1\n").is_ok());
}

/// A key a generated document uses.
fn key() -> impl Strategy<Value = String> {
    prop::sample::select(vec!["a", "b", "name", "key", "zz", "x-y", "on"]).prop_map(str::to_owned)
}

/// A single value a generated document writes, as written.
fn scalar() -> impl Strategy<Value = String> {
    prop::sample::select(vec![
        "x",
        "1",
        "true",
        "''",
        "'it''s'",
        "\"q\\n\"",
        "~",
        "",
        "a b",
        "|\n  one\n  two",
        ">-\n  folded\n  text",
        "|+\n  kept\n",
        "{}",
        "[]",
        "[p, q]",
        "{k: v}",
        "x # right",
        "nULL",
        "Off",
        "# lone",
        "[\n    p, # about p\n    q ]",
        "{\n    k: v, # about k\n    # about l\n    l: w}",
    ])
    .prop_map(str::to_owned)
}

/// A block mapping at `indent`, `depth` levels deep at most, as written --
/// comments, blank lines and nested lists among its entries.
fn mapping(indent: usize, depth: u32) -> BoxedStrategy<String> {
    let entry = (key(), value(indent, depth), any::<u8>()).prop_map(move |(key, value, extra)| {
        let pad = " ".repeat(indent);
        let above = if extra % 5 == 0 {
            format!("{pad}# about {key}\n")
        } else {
            String::new()
        };
        let blank = if extra % 7 == 0 { "\n" } else { "" };
        format!("{blank}{above}{pad}{key}:{value}")
    });
    prop::collection::vec(entry, 1..5)
        .prop_map(|entries| {
            // One key once.
            let mut seen = Vec::new();
            entries
                .into_iter()
                .filter(|entry| {
                    let key = entry
                        .trim_start_matches('\n')
                        .lines()
                        .last()
                        .unwrap_or_default()
                        .trim_start()
                        .split(':')
                        .next()
                        .unwrap_or_default()
                        .to_owned();
                    let fresh = !seen.contains(&key);
                    seen.push(key);
                    fresh
                })
                .collect::<String>()
        })
        .boxed()
}

/// What follows a key's colon at `indent`: a single value on its line, a
/// nested mapping, or a list.
fn value(indent: usize, depth: u32) -> BoxedStrategy<String> {
    let inline = scalar().prop_map(move |scalar| {
        let scalar = scalar.replace("\n  ", &format!("\n{}  ", " ".repeat(indent)));
        if scalar.is_empty() {
            "\n".to_owned()
        } else {
            format!(" {scalar}\n")
        }
    });
    if depth == 0 {
        return inline.boxed();
    }
    let nested = mapping(indent + 2, depth - 1).prop_map(|mapping| format!("\n{mapping}"));
    let list =
        (prop::collection::vec(scalar(), 1..4), any::<bool>()).prop_map(move |(items, under)| {
            let pad = " ".repeat(if under { indent + 2 } else { indent });
            let items: String = items
                .iter()
                .map(|item| {
                    let item = item.replace("\n  ", &format!("\n{pad}    "));
                    if item.is_empty() {
                        format!("{pad}-\n")
                    } else {
                        format!("{pad}- {item}\n")
                    }
                })
                .collect();
            format!("\n{items}")
        });
    let records =
        prop::collection::vec(mapping(indent + 4, depth - 1), 1..3).prop_map(move |records| {
            // Each a mapping whose first key stands after its dash, its lines
            // before that key -- blank, or a comment -- left out.
            let pad = " ".repeat(indent + 2);
            let mut items = String::new();
            for record in &records {
                let lines: Vec<&str> = record
                    .lines()
                    .skip_while(|line| line.trim().is_empty() || line.trim_start().starts_with('#'))
                    .collect();
                items.push_str(&pad);
                items.push_str("- ");
                items.push_str(lines[0].trim_start());
                items.push('\n');
                for line in &lines[1..] {
                    items.push_str(line);
                    items.push('\n');
                }
            }
            format!("\n{items}")
        });
    prop_oneof![3 => inline, 1 => nested, 1 => list, 1 => records].boxed()
}

/// An operation for the place `pick` chooses in `document`.
fn operation(document: &Document, pick: usize, kind: u8, text: &str) -> Option<Operation> {
    let paths = document.paths();
    let path = paths.get(pick % paths.len().max(1))?.clone();
    let value = match kind % 3 {
        0 => Value::text(text),
        1 => Value::plain("7"),
        _ => Value::mapping(vec![
            ("k", Value::text(text)),
            ("l", Value::Sequence(vec![Value::plain("1")])),
        ]),
    };
    let scalar = match kind % 2 {
        0 => Scalar::Text(text.to_owned()),
        _ => Scalar::Plain("7".to_owned()),
    };
    Some(match kind % 7 {
        0 => Operation::Set {
            path,
            value: scalar,
            substitution: Substitution::Kept,
        },
        1 => Operation::Insert {
            path,
            key: text.lines().next().unwrap_or("k").to_owned(),
            value,
            placement: Placement::Last,
        },
        2 => Operation::Remove { path },
        3 => Operation::Append { path, value },
        4 => Operation::Rename {
            path,
            key: format!("r{}", text.len()),
        },
        5 => Operation::Comment {
            path,
            text: text.to_owned(),
        },
        _ => Operation::Insert {
            path,
            key: "zz".to_owned(),
            value,
            placement: Placement::Ordered(vec!["a".to_owned(), "zz".to_owned(), "name".to_owned()]),
        },
    })
}

/// The values a generated operation writes: plain words, lines, separators
/// and indicators, and every kind of scalar the reader may take for another
/// type than text -- nulls and booleans in any case, YAML 1.1's, floats
/// without a point, days, the merge and value keys -- Jinja's forms and a
/// `${`, each text to the configuration (decision 0282, T2), the line
/// separators, and a key too long for its line.
fn written_values() -> Vec<String> {
    let mut values: Vec<String> = [
        "v",
        "two\nlines\n",
        "it's: #",
        "-1",
        "a, b",
        "",
        " lead",
        "tab\there",
        "{{ x }}",
        "${x}",
        "nULL",
        "NuLl",
        "~",
        "Off",
        "yES",
        "y",
        "nan",
        "-Inf",
        ".NaN",
        "2026-12-12",
        "2026-12-12T10:00:00Z",
        "0x1F",
        "1_000",
        "<<",
        "=",
        "{% if x %}",
        "{# x #}",
        "a\u{2028}b",
        "\u{feff}x",
        "- x",
        "? x",
        "x:",
        "#x",
        "x #y",
        "'q'",
        "\"q\"",
    ]
    .map(str::to_owned)
    .to_vec();
    values.push("k".repeat(1025));
    values
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn an_operation_on_a_generated_file_reads_as_intended_or_is_refused(
        text in mapping(0, 2),
        pick in any::<usize>(),
        kind in any::<u8>(),
        written in prop::sample::select(written_values()),
    ) {
        let Ok(document) = edit::read(&text) else {
            // A generated file the editor refuses is one the reader refuses
            // too: nothing to edit.
            prop_assert!(atomos_yaml::read::<Json>(&text).is_err(), "{text}");
            return Ok(());
        };
        let before = reading(&text);
        if let Some(operation) = operation(&document, pick, kind, &written) {
            let mut tally = Tally::default();
            exercised("generated", &document, &before, &operation, &mut tally);
        }
    }
}

#[test]
#[ignore = "a measurement: run it with --ignored when the editor's cost is in question"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn an_operation_on_the_largest_file_costs_under_a_millisecond() {
    let (name, text) = corpus()
        .into_iter()
        .max_by_key(|(_, text)| text.len())
        .expect("a corpus");
    let signature = "-----BEGIN SSH SIGNATURE-----\nAAAA\nBBBB\n-----END SSH SIGNATURE-----\n";
    let block = Value::mapping(vec![
        ("by", Value::text("ada")),
        ("signature", Value::text(signature)),
    ]);
    let user = Path::root().key("users").index(0);
    let operations = [
        ("read alone", None),
        (
            "set",
            Some(Operation::Set {
                path: Path::root().key("keyboard"),
                value: Scalar::Text("fr".to_owned()),
                substitution: Substitution::Kept,
            }),
        ),
        (
            "insert a block",
            Some(Operation::Insert {
                path: user.clone(),
                key: "zz".to_owned(),
                value: block.clone(),
                placement: Placement::Last,
            }),
        ),
        (
            "remove",
            Some(Operation::Remove {
                path: Path::root().key("packages").index(0),
            }),
        ),
        (
            "append",
            Some(Operation::Append {
                path: Path::root().key("packages"),
                value: Value::text("htop"),
            }),
        ),
        (
            "rename",
            Some(Operation::Rename {
                path: Path::root().key("locale"),
                key: "zz".to_owned(),
            }),
        ),
        (
            "comment",
            Some(Operation::Comment {
                path: Path::root().key("packages").index(1),
                text: "zz".to_owned(),
            }),
        ),
    ];
    let rounds: u32 = 2000;
    let read = edit::read(&text).expect("read");
    for (word, operation) in &operations {
        let began = std::time::Instant::now();
        for _ in 0..rounds {
            let mut edited = edit::read(&text).expect("read");
            if let Some(operation) = operation {
                edited.apply(operation).expect("made");
            }
        }
        let with_read = began.elapsed() / rounds;
        // The operation alone, on a copy of the document read once: what
        // each further operation on an open file costs.
        let began = std::time::Instant::now();
        for _ in 0..rounds {
            let mut edited = read.clone();
            if let Some(operation) = operation {
                edited.apply(operation).expect("made");
            }
        }
        eprintln!(
            "{name} ({} bytes): {word}, its read included: {with_read:?}; alone: {:?}",
            text.len(),
            began.elapsed() / rounds
        );
    }
}

#[test]
#[ignore = "a measurement: run it with --ignored when the editor's cost is in question"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn reading_a_mapping_of_many_entries_costs_time_linear_in_them() {
    // The pathological input of the review: one mapping of many keys, as a
    // block and as one line of a flow mapping, beside the reader alone.
    for keys in [10_000_usize, 50_000, 100_000] {
        let block = (0..keys).fold(String::new(), |mut block, key| {
            writeln!(block, "key{key}: {key}").expect("written");
            block
        });
        let flow = format!(
            "m: {{{}}}\n",
            (0..keys)
                .map(|key| format!("k{key}: {key}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        for (shape, text) in [("block", &block), ("flow", &flow)] {
            let began = std::time::Instant::now();
            let _: Json = atomos_yaml::read(text).expect("read");
            let reader = began.elapsed();
            let began = std::time::Instant::now();
            let mut document = edit::read(text).expect("read");
            let read = began.elapsed();
            let path = if shape == "block" {
                Path::root().key("key5")
            } else {
                Path::root().key("m").key("k5")
            };
            let began = std::time::Instant::now();
            document
                .apply(&Operation::Set {
                    path,
                    value: Scalar::Text("x".to_owned()),
                    substitution: Substitution::Kept,
                })
                .expect("set");
            eprintln!(
                "{keys} keys, {shape}, {} bytes: the reader alone {reader:?}, read {read:?}, \
                 set {:?}",
                text.len(),
                began.elapsed()
            );
        }
    }
}

/// The place `at`, its keys and indices as written: `a.b`, `a[0]`.
fn at(written: &str) -> Path {
    let mut path = Path::root();
    for part in written.split('.').filter(|part| !part.is_empty()) {
        let (key, index) = part.split_once('[').map_or((part, None), |(key, index)| {
            (
                key,
                Some(index.trim_end_matches(']').parse().expect("an index")),
            )
        });
        if !key.is_empty() {
            path = path.key(key);
        }
        if let Some(index) = index {
            path = path.index(index);
        }
    }
    path
}

/// Inserting `key: value` at `path`, last.
fn inserting(path: &str, key: &str, value: Value) -> Operation {
    Operation::Insert {
        path: at(path),
        key: key.to_owned(),
        value,
        placement: Placement::Last,
    }
}

/// Setting the value at `path` to the text `text`.
fn setting(path: &str, text: &str) -> Operation {
    Operation::Set {
        path: at(path),
        value: Scalar::Text(text.to_owned()),
        substitution: Substitution::Kept,
    }
}

/// Placing the keys in the order `keys`.
fn ordered(keys: &[&str]) -> Placement {
    Placement::Ordered(keys.iter().map(|key| (*key).to_owned()).collect())
}

/// What a comment holding `character` at `place` is refused with: the
/// character by its code point and its place, and why.
fn refused_comment(code: &str, place: usize) -> String {
    format!(
        "a: the comment holds U+{code} as its character {place}, a character written only \
         escaped -- a control, an invisible or bidirectional character, a separator, a byte \
         order mark -- and a comment cannot escape one: leave it out"
    )
}

/// Each of `cases` -- a file, an operation on it, and what it is to write
/// or why it is refused -- on a file of its own: the text exactly, the
/// reading as intended, and a refused file unchanged.
fn written_as_intended(cases: Vec<(&str, Operation, Result<&str, &str>)>) {
    for (before, operation, intended) in cases {
        let mut document = edit::read(before).expect("read");
        let said = match document.apply(&operation) {
            Ok(_) => Ok(document.text().to_owned()),
            Err(error) => {
                assert_eq!(
                    document.text(),
                    before,
                    "{operation:?}: refused, and changed"
                );
                Err(error.to_string())
            }
        };
        assert_eq!(
            said.as_deref(),
            intended.map_err(str::to_owned).as_deref(),
            "{before:?}: {operation:?}"
        );
        if let Ok(after) = said {
            assert_eq!(
                reading(&after),
                expected(&reading(before), &operation),
                "{before:?}: {operation:?}"
            );
        }
    }
}

#[test]
fn a_comment_of_a_character_the_file_holds_only_escaped_is_refused_unchanged() {
    written_as_intended(vec![
        (
            "a: 1\n",
            Operation::Comment {
                path: at("a"),
                text: "a\u{7}".to_owned(),
            },
            Err(refused_comment("0007", 2).as_str()),
        ),
        (
            "a: 1\n",
            Operation::Comment {
                path: at("a"),
                text: "\u{feff}x".to_owned(),
            },
            Err(refused_comment("FEFF", 1).as_str()),
        ),
        (
            "a: 1\n",
            Operation::Comment {
                path: at("a"),
                text: "x\u{2028}".to_owned(),
            },
            Err(refused_comment("2028", 2).as_str()),
        ),
        // A comment cannot escape: one that would show its line otherwise
        // than a reader reads it (Trojan Source, R22-10) is never written.
        (
            "a: 1\n",
            Operation::Comment {
                path: at("a"),
                text: "admin \u{202e}ton\u{2066}".to_owned(),
            },
            Err(refused_comment("202E", 7).as_str()),
        ),
        (
            "a: 1\n",
            Operation::Comment {
                path: at("a"),
                text: "x\u{200b}y".to_owned(),
            },
            Err(refused_comment("200B", 2).as_str()),
        ),
        // A joiner, as Persian and Indic text and emoji hold one: named by
        // its code point and its place.
        (
            "a: 1\n",
            Operation::Comment {
                path: at("a"),
                text: "ab\u{200d}c".to_owned(),
            },
            Err(refused_comment("200D", 3).as_str()),
        ),
    ]);
}

#[test]
fn a_place_of_another_kind_or_a_key_there_already_is_refused_unchanged() {
    written_as_intended(vec![
        (
            "a:\n  - x\n",
            setting("a.b", "y"),
            Err("a.b: expected a mapping before its last step there"),
        ),
        (
            "a:\n  b: 1\n",
            setting("a[0].b", "y"),
            Err("a[0]: expected a list before its last step there"),
        ),
        (
            "# c\n",
            inserting("", "a\nb", Value::text("v")),
            Err("the document's root: a key of several lines is not written"),
        ),
        (
            "a:\n  b: 1\n",
            setting("a", "x"),
            Err("a: expected a single value there"),
        ),
        (
            "a: [1]\n",
            inserting("a", "k", Value::text("v")),
            Err("a: expected a mapping, or nothing there"),
        ),
        (
            "a:\n  b: 1\n",
            inserting("a", "b", Value::text("v")),
            Err("a: the key `b` is there already"),
        ),
        (
            "a:\n  b: 1\n",
            inserting("a", "x\ny", Value::text("v")),
            Err("a: a key of several lines is not written"),
        ),
        (
            "a:\n  b: 1\n",
            Operation::Append {
                path: at("a"),
                value: Value::text("x"),
            },
            Err("a: expected a list, or nothing there"),
        ),
        (
            "a: 1\n",
            Operation::Remove { path: at("") },
            Err("the document's root: the root is not removed"),
        ),
        (
            "- a\n- b\n",
            Operation::Rename {
                path: at("[0]"),
                key: "x".to_owned(),
            },
            Err("[0]: expected an entry of a mapping there"),
        ),
        (
            "a: 1\nb: 2\n",
            Operation::Rename {
                path: at("a"),
                key: "b".to_owned(),
            },
            Err("a: the key `b` is there already"),
        ),
        (
            "a: 1\n",
            Operation::Set {
                path: at("a"),
                value: Scalar::Plain("x: y".to_owned()),
                substitution: Substitution::Kept,
            },
            Err("a: a plain value that would not read as written: give it as text"),
        ),
        (
            "a: [~]\n",
            inserting("a[0]", "x\ny", Value::text("v")),
            Err("a[0]: a key of several lines is not written"),
        ),
        // A null inside brackets becomes a table in braces where it is; one
        // written as nothing gets a space after its colon, and the space
        // that was there stays after it.
        (
            "a: [~]\n",
            inserting("a[0]", "k", Value::text("v")),
            Ok("a: [{k: v}]\n"),
        ),
        (
            "a: {b: }\n",
            inserting("a.b", "k", Value::text("v")),
            Ok("a: {b: {k: v} }\n"),
        ),
        (
            "a:\nb: 2\n",
            inserting("a", "x\ny", Value::text("v")),
            Err("a: a key of several lines is not written"),
        ),
    ]);
}

#[test]
fn an_entry_or_an_item_is_written_where_nothing_was() {
    written_as_intended(vec![
        (
            "# only a comment\n",
            inserting("", "k", Value::text("v")),
            Ok("# only a comment\n\nk: v\n"),
        ),
        (
            "# no line break",
            inserting("", "k", Value::text("v")),
            Ok("# no line break\n\nk: v\n"),
        ),
        ("", inserting("", "k", Value::text("v")), Ok("k: v\n")),
        ("a:\nb: 2\n", setting("a", "x"), Ok("a: x\nb: 2\n")),
        ("just text\n", setting("", "other"), Ok("other\n")),
        (
            "a:\nb: 2\n",
            inserting("a", "k", Value::text("v")),
            Ok("a:\n  k: v\nb: 2\n"),
        ),
        (
            "a: ~ # none yet\nb: 2\n",
            inserting("a", "k", Value::text("v")),
            Ok("a: # none yet\n  k: v\nb: 2\n"),
        ),
        (
            "a:\nb: 2\n",
            Operation::Append {
                path: at("a"),
                value: Value::text("x"),
            },
            // A list of words begun is written in flow style (S-FORM-1).
            Ok("a: [x]\nb: 2\n"),
        ),
        (
            "-\n- x\n",
            inserting("[0]", "k", Value::text("v")),
            Ok("- k: v\n- x\n"),
        ),
        // An entry begun is written in block style (S-FORM-1).
        ("{}\n", inserting("", "k", Value::text("v")), Ok("k: v\n")),
        ("~\n", inserting("", "k", Value::text("v")), Ok("k: v\n")),
        // Plain in a block, though no flow collection holds it so.
        (
            "a: {}\n",
            inserting("a", "k", Value::plain("x,y")),
            Ok("a:\n  k: x,y\n"),
        ),
    ]);
}

#[test]
fn a_flow_collection_keeps_its_layout_and_a_removal_its_neighbours() {
    written_as_intended(vec![
        (
            "a: {x: 1, z: 3}\n",
            Operation::Insert {
                path: at("a"),
                key: "y".to_owned(),
                value: Value::plain("2"),
                placement: ordered(&["x", "y", "z"]),
            },
            Ok("a: {x: 1, y: 2, z: 3}\n"),
        ),
        (
            "a: {x: 1, z: 3}\n",
            Operation::Insert {
                path: at("a"),
                key: "w".to_owned(),
                value: Value::plain("0"),
                placement: ordered(&["w", "x", "z"]),
            },
            Ok("a: {w: 0, x: 1, z: 3}\n"),
        ),
        (
            "a: {\n    x: 1,\n    z: 3\n  }\n",
            Operation::Insert {
                path: at("a"),
                key: "y".to_owned(),
                value: Value::plain("2"),
                placement: ordered(&["x", "y", "z"]),
            },
            Ok("a: {\n    x: 1,\n    y: 2,\n    z: 3\n  }\n"),
        ),
        ("- a\n", Operation::Remove { path: at("[0]") }, Ok("[]\n")),
        (
            "a: |+\n  x\n\nb: 1\nc: 2\n",
            Operation::Remove { path: at("b") },
            Ok("a: |+\n  x\n\nc: 2\n"),
        ),
        (
            "a: 1\n",
            Operation::Comment {
                path: at("a"),
                text: String::new(),
            },
            Ok("#\na: 1\n"),
        ),
    ]);
}

#[test]
fn a_value_is_written_plain_quoted_or_as_a_block_as_it_reads_back() {
    written_as_intended(vec![
        (
            "l:\n  - x\n",
            Operation::Append {
                path: at("l"),
                value: Value::text("one\ntwo\n"),
            },
            Ok("l:\n  - x\n  - |\n    one\n    two\n"),
        ),
        (
            "a: 1\n",
            inserting("", "t", Value::text("one\n\ntwo")),
            Ok("a: 1\n\nt: |-\n  one\n\n  two\n"),
        ),
        (
            "l:\n  - x\n",
            Operation::Append {
                path: at("l"),
                value: Value::Sequence(Vec::new()),
            },
            Ok("l:\n  - x\n  - []\n"),
        ),
        (
            "l:\n  - x\n",
            Operation::Append {
                path: at("l"),
                value: Value::Sequence(vec![Value::text("y")]),
            },
            Ok("l:\n  - x\n  - ['y']\n"),
        ),
        // A list of words held in a new list: in flow style, after its
        // dash.
        (
            "l:\n  - x\n",
            Operation::Append {
                path: at("l"),
                value: Value::Sequence(vec![Value::Sequence(vec![
                    Value::text("y"),
                    Value::text("z"),
                ])]),
            },
            Ok("l:\n  - x\n  - - ['y', z]\n"),
        ),
        (
            "a: 1\n",
            inserting("", "b: c", Value::text("v")),
            Ok("a: 1\n'b: c': v\n"),
        ),
        ("a: 1\n", setting("a", ""), Ok("a: ''\n")),
        ("a: 1\n", setting("a", "-x"), Ok("a: -x\n")),
        ("a: 1\n", setting("a", "- x"), Ok("a: '- x'\n")),
        ("a: 1\n", setting("a", "@x"), Ok("a: '@x'\n")),
        (
            "a: 1\n",
            setting("a", "a\u{7}\"\\\t"),
            Ok("a: \"a\\u0007\\\"\\\\\\t\"\n"),
        ),
        ("a: [x]\n", setting("a[0]", "a\nb"), Ok("a: [\"a\\nb\"]\n")),
        ("a: [x]\n", setting("a[0]", "-["), Ok("a: ['-[']\n")),
        ("a: [x]\n", setting("a[0]", "?x"), Ok("a: ['?x']\n")),
        ("a: 1\n", setting("a", "?x"), Ok("a: ?x\n")),
        (
            "a: 1\n",
            setting("a", "a\u{2028}b"),
            Ok("a: \"a\\u2028b\"\n"),
        ),
        // A bidirectional override, an invisible joiner and a tag beyond the
        // Basic Multilingual Plane are written escaped, by the one writer of
        // atomos's YAML (R22-10: the editor wrote U+202E as it is).
        (
            "a: 1\n",
            setting("a", "ab\u{202e}cd"),
            Ok("a: \"ab\\u202Ecd\"\n"),
        ),
        (
            "a: 1\n",
            setting("a", "x\u{200d}y\u{e0041}"),
            Ok("a: \"x\\u200Dy\\U000E0041\"\n"),
        ),
        (
            "a: [x]\n",
            setting("a[0]", "\u{2067}x"),
            Ok("a: [\"\\u2067x\"]\n"),
        ),
        (
            "a: 1\n",
            inserting("", "null", Value::text("v")),
            Ok("a: 1\n'null': v\n"),
        ),
    ]);
}

#[test]
fn whatever_a_reader_could_take_for_another_type_is_written_quoted() {
    let mut cases: Vec<(&str, Operation, String)> = Vec::new();
    for text in [
        "nULL", "NuLl", "nUll", "Off", "yES", "nan", "-Inf", "=", "<<", "_1",
    ] {
        let quoted = format!("name: x\nnote: '{text}'\n");
        cases.push(("name: x\nnote: y\n", setting("note", text), quoted));
    }
    cases.push((
        "a: 1\n",
        inserting("", "nULL", Value::text("v")),
        "a: 1\n'nULL': v\n".to_owned(),
    ));
    cases.push((
        "a: 1\n",
        inserting("", "<<", Value::text("v")),
        "a: 1\n'<<': v\n".to_owned(),
    ));
    cases.push((
        "a: 1\n",
        Operation::Rename {
            path: at("a"),
            key: "Null".to_owned(),
        },
        "'Null': 1\n".to_owned(),
    ));
    let cases: Vec<(&str, Operation, Result<&str, &str>)> = cases
        .iter()
        .map(|(before, operation, after)| (*before, operation.clone(), Ok(after.as_str())))
        .collect();
    written_as_intended(cases);
    // A plain null as a value is one, and as a key is refused.
    let document = edit::read("a: nULL\n").expect("read");
    assert_eq!(document.kind(&at("a")), Some(Kind::Scalar));
    assert_eq!(
        edit::read("nULL: 1\n").expect_err("a null key").to_string(),
        "line 1: a key that is a null, which the editor does not edit"
    );
}

#[test]
fn a_comment_stays_with_what_it_is_about() {
    written_as_intended(vec![
        // The comment beside the item before the one removed stays.
        (
            "x: [\n  a, # about a\n  b\n]\n",
            Operation::Remove { path: at("x[1]") },
            Ok("x: [\n  a # about a\n]\n"),
        ),
        (
            "x: [\n  a,\n  b\n]\n",
            Operation::Remove { path: at("x[1]") },
            Ok("x: [\n  a\n]\n"),
        ),
        (
            "x: [\n  a, # about a\n  b]\n",
            Operation::Remove { path: at("x[1]") },
            Ok("x: [\n  a, # about a\n  ]\n"),
        ),
        (
            "x: [a, b # about b\n]\n",
            Operation::Remove { path: at("x[1]") },
            Ok("x: [a\n]\n"),
        ),
        // A comment between the last two that neither owns stays.
        (
            "x: [\n  a,\n# neither's\n  b\n]\n",
            Operation::Remove { path: at("x[1]") },
            Ok("x: [\n  a,\n# neither's\n]\n"),
        ),
        // The comment above the item after the one removed stays with it.
        (
            "x: [\n  a,\n  # about b\n  b\n]\n",
            Operation::Remove { path: at("x[0]") },
            Ok("x: [\n  # about b\n  b\n]\n"),
        ),
        (
            "x: [a, # about a\n  b]\n",
            Operation::Remove { path: at("x[0]") },
            Ok("x: [\n  b]\n"),
        ),
        (
            "x: [\n  a # about a\n]\n",
            Operation::Remove { path: at("x[0]") },
            Ok("x: [\n]\n"),
        ),
    ]);
}

#[test]
fn an_entry_inserted_or_emptied_keeps_the_comments_around_it() {
    written_as_intended(vec![
        // An entry inserted between two goes after the comment beside the
        // one before, and before the comment above the one after.
        (
            "m: {\n  a: 1, # about a\n  b: 2\n}\n",
            Operation::Insert {
                path: at("m"),
                key: "zz".to_owned(),
                value: Value::plain("3"),
                placement: ordered(&["a", "zz", "b"]),
            },
            Ok("m: {\n  a: 1, # about a\n  zz: 3,\n  b: 2\n}\n"),
        ),
        (
            "m: {\n  a: 1, # about a\n  # about b\n  b: 2\n}\n",
            Operation::Insert {
                path: at("m"),
                key: "zz".to_owned(),
                value: Value::plain("3"),
                placement: ordered(&["a", "zz", "b"]),
            },
            Ok("m: {\n  a: 1, # about a\n  zz: 3,\n  # about b\n  b: 2\n}\n"),
        ),
        (
            "m: {\n  a: 1 # about a\n}\n",
            inserting("m", "zz", Value::plain("3")),
            Ok("m: {\n  a: 1, # about a\n  zz: 3\n}\n"),
        ),
        (
            "m: {\n  a: 1, # about a\n}\n",
            inserting("m", "zz", Value::plain("3")),
            Ok("m: {\n  a: 1, # about a\n  zz: 3\n}\n"),
        ),
        (
            "m: {\n  a: 1}  # about m\n",
            inserting("m", "zz", Value::plain("3")),
            Ok("m: {\n  a: 1,\n  zz: 3}  # about m\n"),
        ),
        // A collection emptied keeps its parent's comment.
        (
            "a: # about a\n  b: 1\nc: 2\n",
            Operation::Remove { path: at("a.b") },
            Ok("a: {} # about a\nc: 2\n"),
        ),
        (
            "a: # the list\n  - x\nc: 2\n",
            Operation::Remove { path: at("a[0]") },
            Ok("a: [] # the list\nc: 2\n"),
        ),
        (
            "a: # about a\n# not b's\n  b: 1\nc: 2\n",
            Operation::Remove { path: at("a.b") },
            Ok("a: {} # about a\n# not b's\nc: 2\n"),
        ),
        // The first entry after a dash: the next takes its place, but not
        // where its comment would have to move onto the dash's line.
        (
            "- a: 1 # note a\n  b: 2\n",
            Operation::Remove { path: at("[0].a") },
            Ok("- b: 2\n"),
        ),
        (
            "- a: 1 # note a\n  # about b\n  b: 2\n",
            Operation::Remove { path: at("[0].a") },
            Err(
                "[0].a: it stands after its item's dash, and the comment above the entry after \
                 it would have to move onto the dash's line",
            ),
        ),
        // The header is the file's, not its first entry's.
        (
            "# The office's project file.\n# SPDX-License-Identifier: CC0-1.0\nname: office\nx: 1\n",
            Operation::Remove { path: at("name") },
            Ok("# The office's project file.\n# SPDX-License-Identifier: CC0-1.0\nx: 1\n"),
        ),
        (
            "# The office's project file.\nname: office\n",
            Operation::Insert {
                path: at(""),
                key: "zz".to_owned(),
                value: Value::plain("1"),
                placement: ordered(&["zz", "name"]),
            },
            Ok("# The office's project file.\nzz: 1\nname: office\n"),
        ),
    ]);
}

#[test]
fn what_the_editor_planned_wrong_before_is_written_as_intended() {
    written_as_intended(vec![
        // A block scalar's last line ends with its spaces.
        (
            "a: |\n  x  \nb: 1\n",
            setting("a", "y\nz\n"),
            Ok("a: |\n  y\n  z\nb: 1\n"),
        ),
        ("a: |\n  x  \nb: 1\n", setting("a", "w"), Ok("a: w\nb: 1\n")),
        // An item of nothing but a comment.
        (
            "a:\n  - # note\n  - x\n",
            setting("a[0]", "v"),
            Ok("a:\n  - v # note\n  - x\n"),
        ),
        // A byte order mark is no indentation.
        (
            "\u{feff}name: x\n",
            Operation::Comment {
                path: at("name"),
                text: "zz".to_owned(),
            },
            Ok("\u{feff}# zz\nname: x\n"),
        ),
        (
            "\u{feff}name: x\n",
            setting("name", "y: z"),
            Ok("\u{feff}name: 'y: z'\n"),
        ),
        (
            "a: 1\n",
            inserting("", &"k".repeat(1025), Value::text("v")),
            Err(
                "the document's root: a key longer than 1024 characters is not written: YAML \
                 reads none on its line",
            ),
        ),
        // A block scalar of no text.
        ("a: |\nb: 1\n", setting("a", "x"), Ok("a: x\nb: 1\n")),
        // A value a variable fills, whole or in part, is not replaced
        // unasked -- a reference left open said as far as it goes.
        (
            "a: \"${name}\"\n",
            setting("a", "v"),
            Err("a: its value is filled by `${name}`, and is replaced only where a person agrees"),
        ),
        (
            "a: x ${name} y\n",
            setting("a", "v"),
            Err("a: its value is filled by `${name}`, and is replaced only where a person agrees"),
        ),
        (
            "a: '${x'\n",
            setting("a", "v"),
            Err("a: its value is filled by `${x`, and is replaced only where a person agrees"),
        ),
    ]);
}

#[test]
fn a_value_that_holds_a_reference_is_replaced_where_a_person_agrees_or_escaped() {
    // Requirement: decision 0282 T2 and the explicit-choices design §2.5 --
    // a value a variable fills is replaced only where a person agreed, and
    // `$${` is no reference. Technique: partition by how the value holds a
    // `${` and by the substitution the operation gives; oracle: the text
    // written, byte for byte, and its reading by atomos-yaml.
    let replacing = |path: &str, text: &str| Operation::Set {
        path: at(path),
        value: Scalar::Text(text.to_owned()),
        substitution: Substitution::Replaced,
    };
    written_as_intended(vec![
        ("a: ${name}\n", replacing("a", "v"), Ok("a: v\n")),
        ("a: |\n  x ${name}\n", replacing("a", "w"), Ok("a: w\n")),
        // An escaped `${` is text: replaced unasked.
        ("a: $${name}\n", setting("a", "v"), Ok("a: v\n")),
        // A `${` in a key or a comment is never read as one (T2).
        (
            "${k}: 1 # ${c}\n",
            setting("${k}", "v"),
            Ok("${k}: v # ${c}\n"),
        ),
    ]);
}

#[test]
fn jinja_s_forms_and_a_dollar_brace_are_written_as_text_and_read_back_as_that_text() {
    // Requirement: decision 0282 T1-T3 (Q-270) -- the configuration is YAML
    // as written, `{{ }}`, `{% %}` and `{# #}` are text with no meaning, and
    // text that holds `${` is written `$${`. Technique: partition by form
    // and by place -- a value, a block text, a key, a comment. Oracle: the
    // text written, byte for byte; atomos-yaml reads every value back as
    // that text but each `${` as `$${`; and the configuration's own reader
    // (`substitution::read`, no variables) reads the values back as the
    // very text given.
    let forms = [
        "{{ x }}",
        "{% if x %}",
        "{# x #}",
        "a {{ b }} {%- for c in d %} e",
        "${x}",
        "cost ${price} and $${tip}",
        "$6$salt$hash",
    ];
    for form in forms {
        let mut document = edit::read("a: 1\n").expect("read");
        document.apply(&setting("a", form)).expect("set");
        document
            .apply(&inserting("", "b", Value::text(&format!("{form}\nline\n"))))
            .expect("inserted");
        let written = document.text();
        let yaml: Json = atomos_yaml::read(written).expect("YAML as written");
        let escaped = form.replace("${", "$${");
        assert_eq!(
            yaml,
            atomos_json::json!({ "a": escaped, "b": format!("{escaped}\nline\n") }),
            "{written}"
        );
        let (read, used): (Json, _) = atomos_config::substitution::read(
            "file.yaml",
            written,
            &atomos_config::substitution::Scope::default(),
        )
        .unwrap_or_else(|error| panic!("{written}: {}", atomos_error::said(&error)));
        assert_eq!(
            read,
            atomos_json::json!({ "a": form, "b": format!("{form}\nline\n") }),
            "{written}"
        );
        assert!(used.is_empty(), "{written}");
    }
    written_as_intended(vec![
        (
            "a: 1\n",
            setting("a", "{% if x %}"),
            Ok("a: '{% if x %}'\n"),
        ),
        ("a: 1\n", setting("a", "{{ x }}"), Ok("a: '{{ x }}'\n")),
        (
            "a: 1\n",
            setting("a", "x {{ y }} {% if z %}"),
            Ok("a: x {{ y }} {% if z %}\n"),
        ),
        ("a: 1\n", setting("a", "x {# y #}"), Ok("a: 'x {# y #}'\n")),
        ("a: 1\n", setting("a", "${x}"), Ok("a: $${x}\n")),
        // A key and a comment are never substituted: written as they are.
        (
            "a: 1\n",
            inserting("", "${k}", Value::plain("1")),
            Ok("a: 1\n${k}: 1\n"),
        ),
        (
            "a: 1\n",
            Operation::Comment {
                path: at("a"),
                text: "{# x #} {% if %} ${y}".to_owned(),
            },
            Ok("# {# x #} {% if %} ${y}\na: 1\n"),
        ),
    ]);
}

#[test]
fn what_the_edit_target_found_is_written_as_intended_or_refused() {
    // The edit target's findings of 2026-12-20: each read back otherwise
    // than intended, or refused by the reader, before.
    let entry = || {
        Value::Mapping(vec![
            ("k".to_owned(), Value::text("a\u{2028}b")),
            (
                "l".to_owned(),
                Value::Sequence(vec![
                    Value::Scalar(Scalar::Plain("1".to_owned())),
                    Value::text("="),
                ]),
            ),
        ])
    };
    let appending = |path: Path| Operation::Append {
        path,
        value: entry(),
    };
    // The first item of the first item, `depth` deep.
    let first = |depth: usize| (0..depth).fold(Path::root(), |path, _| path.index(0));
    let deepest = format!(
        "{}~\n",
        (0..atomos_yaml::MOST_DEPTH - 1)
            .map(|_| "- ")
            .collect::<String>()
    );
    let past_the_deepest = format!(
        "{}: lists and tables would be nested deeper than atomos's YAML reads them",
        first(atomos_yaml::MOST_DEPTH - 2)
    );
    written_as_intended(vec![
        // A block written into a null that stands elsewhere than two past
        // its dash: its later lines under its first.
        (
            "-\n ~",
            appending(first(1)),
            Ok("-\n - k: \"a\\u2028b\"\n   l: [1, '=']\n"),
        ),
        (
            "- -  ~\n",
            appending(first(2)),
            Ok("- -  - k: \"a\\u2028b\"\n       l: [1, '=']\n"),
        ),
        // A quoted key with its colon right after it, renamed: quoted still.
        (
            "a: { '':{}}\n",
            Operation::Rename {
                path: at("a").key(""),
                key: "r0".to_owned(),
            },
            Ok("a: { 'r0':{}}\n"),
        ),
        // An item gone from the line of a comment after another: what the
        // comment stands beside was replaced.
        (
            "[ i,   # a\nsai,[] # c\n]",
            Operation::Remove { path: at("[1]") },
            Ok("[ i,   # a\n[] # c\n]"),
        ),
        // The last item gone after `---` with a comma of its own, and after
        // one with white space and a line break before the next.
        (
            "[ i,   # c\n---,--t:1p,]",
            Operation::Remove { path: at("[2]") },
            Ok("[ i,   # c\n---,]"),
        ),
        (
            "[ i,   # c\n---, \n7\tk\n\n]",
            Operation::Remove { path: at("[2]") },
            Ok("[ i,   # c\n---, \n\n]"),
        ),
        // A comma that follows only after a blank: `---` and the blank
        // still read as a marker.
        (
            "[ i,   # c\n---,--t:1p\t,\t]",
            Operation::Remove { path: at("[2]") },
            Ok("[ i,   # c\n---,\t]"),
        ),
        // An item gone from a line's start, the next moving there: `--- `
        // there is a marker.
        (
            "[ i,   # c\n...,--- - x\n]",
            Operation::Remove { path: at("[1]") },
            Ok("[ i,   # c\n --- - x\n]"),
        ),
        (
            "[ i,   # c\n---,---\t\t,y\n]",
            Operation::Remove { path: at("[1]") },
            Ok("[ i,   # c\n ---\t\t,y\n]"),
        ),
        // A quoted key with white space before its colon, renamed.
        (
            " {'' :{}}",
            Operation::Rename {
                path: at("").key(""),
                key: "r58".to_owned(),
            },
            Ok(" {'r58' :{}}"),
        ),
        // A key that begins with a no-break space and a `#`, below a
        // comment: a key, which the reader reads, and no comment line.
        (
            "a: 1\n# c\n\u{a0}# k: 1\nb: 2\n",
            Operation::Rename {
                path: at("").key("\u{a0}# k"),
                key: "r".to_owned(),
            },
            Ok("a: 1\n# c\nr: 1\nb: 2\n"),
        ),
        // Nested past what the reader reads: refused, not written.
        (
            deepest.as_str(),
            appending(first(atomos_yaml::MOST_DEPTH - 2)),
            Err(past_the_deepest.as_str()),
        ),
    ]);
}

#[test]
fn a_key_or_a_block_text_written_in_place_reads_as_intended() {
    written_as_intended(vec![
        // Renamed before its colon to a key written quoted anyway, and to
        // one that cannot be written at all.
        (
            "a: {'':1}\n",
            Operation::Rename {
                path: at("a").key(""),
                key: "Null".to_owned(),
            },
            Ok("a: {'Null':1}\n"),
        ),
        (
            "a: 1\n",
            Operation::Rename {
                path: at("a"),
                key: "x\ny".to_owned(),
            },
            Err("a: a key of several lines is not written"),
        ),
        // A block text whose header has a comment beside it, set: the
        // comment stays on the header's line.
        (
            "a: | # note\n  x\nb: 1\n",
            setting("a", "y\nz\n"),
            Ok("a: | # note\n  y\n  z\nb: 1\n"),
        ),
    ]);
}

#[test]
fn a_file_past_what_the_reader_reads_is_refused_before_it_is_written() {
    // More values than the reader reads in one file, and more bytes: each
    // refused before it is written, never read back as the editor's error.
    written_as_intended(vec![
        (
            "a: 1\n",
            Operation::Insert {
                path: at(""),
                key: "b".to_owned(),
                value: Value::Sequence(vec![
                    Value::Scalar(Scalar::Plain("1".to_owned()));
                    atomos_yaml::MOST_VALUES
                ]),
                placement: Placement::Last,
            },
            Err(
                "the document's root: the file would hold more values than atomos's YAML reads in one",
            ),
        ),
        (
            "a: 1\n",
            setting("a", &"x".repeat(atomos_yaml::MOST_BYTES)),
            Err("a: the file would be longer than atomos's YAML reads"),
        ),
    ]);
}

#[test]
fn what_the_edit_target_found_in_flow_lists_is_written_as_intended() {
    written_as_intended(vec![
        // The last item gone from a flow list, `---` left first on its line,
        // where it reads as a document marker: its comma stays.
        (
            "[ i,   # c\n---,--t:1p\n]",
            Operation::Remove { path: at("[2]") },
            Ok("[ i,   # c\n---,\n]"),
        ),
    ]);
}

#[test]
fn what_the_fuzz_target_found_is_written_as_intended_or_refused_up_front() {
    written_as_intended(vec![
        // A root block scalar after an implicit start whose text stands at
        // the first column.
        (" |+\n'x'\n", setting("", "Off"), Ok(" 'Off'\n")),
        // A comment between two children of a flow collection that neither
        // owns stays where it is.
        (
            "list: [\n  first, # about first\n# neither's\n  # about second\n  second\n]\n",
            Operation::Remove {
                path: at("list[0]"),
            },
            Ok("list: [\n# neither's\n  # about second\n  second\n]\n"),
        ),
        (
            "list: [ first, # about first\n  # about second\n  second\n]\n",
            Operation::Remove {
                path: at("list[0]"),
            },
            Ok("list: [ \n  # about second\n  second\n]\n"),
        ),
        // Several children on a line: the comment is the last's.
        (
            "list: [\n  a, b, # about b\n  c\n]\n",
            Operation::Remove {
                path: at("list[0]"),
            },
            Ok("list: [\n  b, # about b\n  c\n]\n"),
        ),
        // Appended after a child that has a comment beside it, in a list
        // whose children share their lines.
        (
            "list: [a,\n  b # about b\n]\n",
            Operation::Append {
                path: at("list"),
                value: Value::text("v"),
            },
            Ok("list: [a,\n  b, # about b\n  v\n]\n"),
        ),
        (
            "list: [a, b # about b\n]\n",
            Operation::Append {
                path: at("list"),
                value: Value::text("v"),
            },
            Ok("list: [a, b, # about b\n       v\n]\n"),
        ),
    ]);
}

#[test]
fn a_null_written_as_nothing_in_braces_keeps_a_space_after_its_colon() {
    written_as_intended(vec![
        // The entry after it is written so that no `:` stands against a
        // comma -- beside a comment, on a line of its own, and on the
        // null's line -- and one removed after it leaves the space.
        (
            "{a: # c\n}\n",
            inserting("", "v", Value::text("v")),
            Ok("{a: , # c\n v: v\n}\n"),
        ),
        (
            "{\n  a:\n}\n",
            inserting("", "v", Value::text("v")),
            Ok("{\n  a: ,\n  v: v\n}\n"),
        ),
        (
            "{a: }\n",
            inserting("", "v", Value::text("v")),
            Ok("{a: , v: v }\n"),
        ),
        (
            "{a: , b: 1}\n",
            Operation::Remove { path: at("b") },
            Ok("{a: }\n"),
        ),
        (
            "{\n  a: , # c\n  b: 1\n}\n",
            Operation::Remove { path: at("b") },
            Ok("{\n  a: # c\n}\n"),
        ),
        (
            "{b: 1, a: }\n",
            Operation::Remove { path: at("b") },
            Ok("{a: }\n"),
        ),
    ]);
}

#[test]
fn what_the_fuzz_target_found_beside_blocks_and_ends_is_written_as_intended() {
    written_as_intended(vec![
        // An empty flow collection with comments inside keeps them.
        (
            "list: [\n  # nothing yet\n]\n",
            Operation::Append {
                path: at("list"),
                value: Value::text("v"),
            },
            Ok("list: [v\n  # nothing yet\n]\n"),
        ),
        // A block given to an item of nothing but a comment begins after it.
        (
            "items:\n  - # to come\n  - x\n",
            Operation::Append {
                path: at("items[0]"),
                value: Value::text("two\nlines\n"),
            },
            Ok("items:\n  - # to come\n    - |\n      two\n      lines\n  - x\n"),
        ),
        (
            "~ # to come\n",
            inserting("", "k", Value::text("v")),
            Ok("# to come\nk: v\n"),
        ),
        // No blank line after a block scalar that keeps its line breaks:
        // it would be its text.
        (
            "a: |+\n  x\nb: 1\n",
            Operation::Insert {
                path: at(""),
                key: "zz".to_owned(),
                value: Value::mapping(vec![("k", Value::text("v"))]),
                placement: ordered(&["a", "zz", "b"]),
            },
            Ok("a: |+\n  x\nzz:\n  k: v\n\nb: 1\n"),
        ),
        // A block scalar at the end of a file without a last line break
        // would gain one: refused, unless it strips it.
        (
            "a: |\n  x",
            inserting("", "zz", Value::plain("1")),
            Err(
                "the document's root: it follows a block scalar at the end of a file that has \
                 no last line break, which would gain one",
            ),
        ),
        (
            "a: |+\n ",
            inserting("", "zz", Value::plain("1")),
            Err(
                "the document's root: it follows a block scalar at the end of a file that has \
                 no last line break, which would gain one",
            ),
        ),
        // The same, an item appended after a block list's last.
        (
            "a:\n  - |\n    x",
            Operation::Append {
                path: at("a"),
                value: Value::text("y"),
            },
            Err(
                "a: it follows a block scalar at the end of a file that has no last line \
                 break, which would gain one",
            ),
        ),
        (
            "a: |-\n  x",
            inserting("", "zz", Value::plain("1")),
            Ok("a: |-\n  x\nzz: 1\n"),
        ),
        // Lines written last in a file without a last line break end with
        // one: a literal block's own.
        (
            "a:\n  -",
            Operation::Append {
                path: at("a[0]"),
                value: Value::text("two\nlines\n"),
            },
            Ok("a:\n  - - |\n      two\n      lines\n"),
        ),
        ("a: x", setting("a", "y\nz\n"), Ok("a: |\n  y\n  z\n")),
        // A last line of white space alone would make a block an edit could
        // not tell the end of: quoted instead, as the reader reads it back.
        ("a: x", setting("a", "y\n  \n"), Ok("a: \"y\\n  \\n\"")),
        ("a: x", setting("a", "y\n \t"), Ok("a: \"y\\n \\t\"")),
        (
            "a:\n  - ",
            Operation::Append {
                path: at("a[0]"),
                value: Value::text("two\nlines\n"),
            },
            Ok("a:\n  - - |\n      two\n      lines\n"),
        ),
    ]);
}

#[test]
fn what_the_fuzz_target_found_around_comments_is_written_as_intended() {
    written_as_intended(vec![
        // A comment between two children of a flow mapping, neither's,
        // stays above the child it stood above.
        (
            "m: {\n  a: 1,\n# c\n\n  b: 2\n}\n",
            Operation::Insert {
                path: at("m"),
                key: "zz".to_owned(),
                value: Value::plain("7"),
                placement: ordered(&["a", "zz", "b"]),
            },
            Ok("m: {\n  a: 1,\n  zz: 7,\n# c\n\n  b: 2\n}\n"),
        ),
        // Before the first child, on a line of its own: above the comment
        // above it, with no child before to stand after.
        (
            "m: {\n  # about b\n  b: 2\n}\n",
            Operation::Insert {
                path: at("m"),
                key: "zz".to_owned(),
                value: Value::plain("7"),
                placement: ordered(&["zz", "b"]),
            },
            Ok("m: {\n  zz: 7,\n  # about b\n  b: 2\n}\n"),
        ),
        // A comment line after an item's first entry, before the next.
        (
            "l:\n  - name: x\n# c\n    value: 1\n",
            Operation::Remove {
                path: at("l[0].name"),
            },
            Err(
                "l[0].name: it stands after its item's dash, and the comment above the entry \
                 after it would have to move onto the dash's line",
            ),
        ),
    ]);
}

#[test]
fn what_a_block_text_would_take_in_is_refused_up_front() {
    written_as_intended(vec![
        // White space after the null goes with it, not into the block.
        (
            "a:\n  - \n# c\n",
            Operation::Append {
                path: at("a[0]"),
                value: Value::text("two\nlines\n"),
            },
            Ok("a:\n  - - |\n      two\n      lines\n# c\n"),
        ),
        // A line of white space, or a comment, as deep as a block text
        // before it, which the edit would leave after it.
        (
            "t: |\n  x\nb: 1\n    \nc: 2\n",
            Operation::Remove { path: at("b") },
            Err("b: a block text before what is written would take in the lines after it"),
        ),
        // A literal block set before a comment deeper than it would take
        // it in: the text is written quoted.
        (
            "a: x\n    # deeper\nb: 1\n",
            setting("a", "y\nz\n"),
            Ok("a: \"y\\nz\\n\"\n    # deeper\nb: 1\n"),
        ),
        // A blank line stays apart.
        (
            "t: |\n  x\nb: 1\n\nc: 2\n",
            Operation::Remove { path: at("b") },
            Ok("t: |\n  x\n\nc: 2\n"),
        ),
        // But not a line of white space that starts with a tab, which no
        // block text takes in: a tab is never indentation.
        (
            "m: |1\nb: 1\n\t\t \nc: 2\n",
            Operation::Remove { path: at("b") },
            Ok("m: |1\n\t\t \nc: 2\n"),
        ),
        // A blank line a kept block would take in goes with the entry.
        (
            "a: |+\n  x\nb: 1\n\nc: 2\n",
            Operation::Remove { path: at("b") },
            Ok("a: |+\n  x\nc: 2\n"),
        ),
        // A comment after a blank line, which a kept block before the
        // entry removed would take for its text.
        (
            "t: |+\ny: 1\n\n  # c\n",
            Operation::Remove { path: at("y") },
            Err("y: a block text before what is written would take in the lines after it"),
        ),
        // A comment deeper than a literal block set before it, past a line
        // of white space: the text is written quoted.
        (
            "a: x\n      \n    # deeper\nb: 1\n",
            setting("a", "y\nz\n"),
            Ok("a: \"y\\nz\\n\"\n      \n    # deeper\nb: 1\n"),
        ),
        // The comment and the white space after an entry, deeper than it,
        // go with it: a kept block before it takes in none.
        (
            "k: |+\n  x\nn: 1\n  # c\n  \t\n",
            Operation::Remove { path: at("n") },
            Ok("k: |+\n  x\n"),
        ),
        // White space at the end that a clipped block takes in as an empty
        // line, the entry before it removed: the block's text is the same.
        (
            "t: |1\n x\nb:\n ",
            Operation::Remove { path: at("b") },
            Ok("t: |1\n x\n "),
        ),
        // A null below a comment on the line after its key.
        (
            "a:\n  # c\n  ~\n",
            inserting("a", "k", Value::text("v")),
            Err("a: its null stands below a comment on the lines after its key"),
        ),
        // A block text written before a line of white space deeper than it.
        (
            "a:\n      ",
            Operation::Append {
                path: at("a"),
                value: Value::text("two\nlines\n"),
            },
            Err("a: a block text before what is written would take in the lines after it"),
        ),
        // A root null indented: a list of words begun takes its place, in
        // flow style (S-FORM-1).
        (
            "# c\n  ~\n",
            Operation::Append {
                path: at(""),
                value: Value::text("v"),
            },
            Ok("# c\n  [v]\n"),
        ),
    ]);
}

#[test]
fn a_flow_child_removed_takes_its_own_comma_and_white_space() {
    written_as_intended(vec![
        // A list of one, the last child after its bracket: its comma and
        // the white space after it go with it.
        (
            "a: [x,]\n",
            Operation::Remove { path: at("a[0]") },
            Ok("a: []\n"),
        ),
        (
            "a: [\n x\t]\n",
            Operation::Remove { path: at("a[0]") },
            Ok("a: [\n ]\n"),
        ),
        (
            "a: [w,\n x\t]\n",
            Operation::Remove { path: at("a[1]") },
            Ok("a: [w,\n ]\n"),
        ),
        // Two children of a flow list on a line, no space between them.
        (
            "list: [\n  a,b, # about b\n  c\n]\n",
            Operation::Remove {
                path: at("list[0]"),
            },
            Ok("list: [\n  b, # about b\n  c\n]\n"),
        ),
    ]);
}
