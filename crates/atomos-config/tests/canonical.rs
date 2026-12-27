// SPDX-License-Identifier: Apache-2.0

//! The canonical form of a configuration file (decision 0282, S-FORM-1;
//! roadmap M3.183) on every configuration file of the repository and on
//! generated ones: written once, it is written again unchanged; it reads,
//! by the configuration's own reader, as the file did; it keeps every
//! comment; and how a file orders its keys, styles its collections, quotes
//! its values or indents its blocks makes no difference to it.
//!
//! The judge is independent of the editor's model: the reading is
//! `atomos_yaml::read` into a tree of JSON's values, whose mappings compare
//! whatever their order, and the comments are the reader's own events.

use std::path::{Path as FilePath, PathBuf};

use atomos_config::canonical;
use atomos_config::schema::registry::File;
use atomos_json::Value as Json;
use atomos_yaml::Resolution;
use atomos_yaml::events::{self, Event, Style};
use atomos_yaml_edit::{self as edit, Path};
use proptest::prelude::*;

/// The places the repository's configuration files are read from, each
/// with its name from the repository's root.
const PLACES: [(&str, &str); 5] = [
    (
        "examples",
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples"),
    ),
    ("docs", concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs")),
    (
        "manual",
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../manual"),
    ),
    (
        "crates/atomos-cli/data",
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates/atomos-cli/data"),
    ),
    (
        "crates/atomos-testkit/data",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../crates/atomos-testkit/data"
        ),
    ),
];

/// The file whose name is `name`: the project's, or a machine's,
/// `<machine>.atomos.yaml`.
fn file_of_name(name: &str) -> Option<File> {
    if name == atomos_config::project::FILE {
        Some(File::Project)
    } else {
        name.strip_suffix(atomos_config::project::MACHINE_SUFFIX)
            .is_some_and(|machine| !machine.is_empty())
            .then_some(File::Image)
    }
}

/// Every file under `directory` that is a project's or a machine's, by its
/// name.
fn configuration_files(directory: &FilePath, found: &mut Vec<(PathBuf, File)>) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(directory)
        .expect("a directory of the repository")
        .flatten()
        .map(|entry| entry.path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            configuration_files(&path, found);
        } else if let Some(file) = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(file_of_name)
        {
            found.push((path, file));
        }
    }
}

/// Every configuration file of the repository: its name from the root,
/// which file it is, and its text.
fn repository() -> Vec<(String, File, String)> {
    let mut all = Vec::new();
    for (name, directory) in PLACES {
        let directory = FilePath::new(directory);
        let mut found = Vec::new();
        configuration_files(directory, &mut found);
        for (path, file) in found {
            let text = std::fs::read_to_string(&path).expect("a configuration file");
            let under = path.strip_prefix(directory).expect("under its place");
            all.push((format!("{name}/{}", under.display()), file, text));
        }
    }
    all
}

/// `text` as the configuration's reader reads it, a document of nothing but
/// comments as an empty mapping: a quoted value and a plain one that any
/// reader of YAML reads as text as the same text, any other plain value as
/// what it is written as, apart from text -- so that a value quoted where
/// it has to be, and a number, a truth value or a null, stay what they are.
fn read_as_yaml(text: &str) -> Json {
    let nodes: Vec<Event<'_>> = events::read(text)
        .unwrap_or_else(|error| panic!("unread: {}\n{text}", atomos_error::said(&error)))
        .into_iter()
        .map(|(event, _)| event)
        .filter(|event| !matches!(event, Event::Comment(_)))
        .collect();
    if nodes.is_empty() {
        return Json::Object(atomos_json::Map::new());
    }
    json_of_events(&nodes, &mut 0)
}

/// The node of `nodes` at `at`, as JSON; `at` moved past it.
fn json_of_events(nodes: &[Event<'_>], at: &mut usize) -> Json {
    let node = &nodes[*at];
    *at += 1;
    match node {
        Event::Scalar {
            text,
            style: Style::Plain,
        } if atomos_yaml::resolution(text) != Resolution::Text
            || atomos_yaml::elsewhere(text).is_some() =>
        {
            atomos_json::json!({ "plain": text.to_string() })
        }
        Event::Scalar { text, .. } => Json::String(text.to_string()),
        Event::SequenceStart(_) => {
            let mut items = Vec::new();
            while !matches!(nodes[*at], Event::SequenceEnd) {
                items.push(json_of_events(nodes, at));
            }
            *at += 1;
            Json::Array(items)
        }
        Event::MappingStart(_) => {
            let mut entries = atomos_json::Map::new();
            while !matches!(nodes[*at], Event::MappingEnd) {
                let key = match &nodes[*at] {
                    Event::Scalar { text, .. } => text.to_string(),
                    other => panic!("a key where {other:?} stands"),
                };
                *at += 1;
                entries.insert(key, json_of_events(nodes, at));
            }
            *at += 1;
            Json::Object(entries)
        }
        other => panic!("a node where {other:?} stands"),
    }
}

/// Every comment of `text`, as the reader reads it, sorted.
fn comments_said(text: &str) -> Vec<String> {
    let mut said: Vec<String> = events::read(text)
        .expect("YAML atomos reads")
        .into_iter()
        .filter_map(|(event, _)| match event {
            Event::Comment(comment) => Some(comment.trim_end().to_owned()),
            _ => None,
        })
        .collect();
    said.sort();
    said
}

/// `text` held to its canonical form `written`: written again it is the
/// same, it reads as `text` does, and it keeps each comment of `text`.
fn held(name: &str, text: &str, written: &str) {
    let again = edit::read(written)
        .and_then(|document| document.canonical(&|_: &Path| Vec::new()))
        .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
    // Written again in the order it is in now, nothing moves.
    assert_eq!(again.text(), written, "{name}: no fixed point");
    assert_eq!(
        read_as_yaml(written),
        read_as_yaml(text),
        "{name}: read otherwise"
    );
    assert_eq!(
        comments_said(written),
        comments_said(text),
        "{name}: a comment lost"
    );
}

/// Verifies: S-FORM-1. Technique: corpus. Oracle: atomos-yaml's reading
/// and its comment events; the form's fixed point.
#[test]
fn every_configuration_file_s_form_reads_as_it_and_keeps_its_comments() {
    let files = repository();
    assert!(files.len() > 100, "{} files", files.len());
    for (name, file, text) in files {
        let written = canonical::written(file, &text)
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        held(&name, &text, written.text());
        let again = canonical::written(file, written.text()).expect("written again");
        assert_eq!(again.text(), written.text(), "{name}: not idempotent");
    }
}

/// Verifies: S-FORM-1. Technique: metamorphic -- each file's keys written
/// in the reverse of the schema's order first. Oracle: the form of the file
/// as it is, line for line but its blank lines and its comment lines, and
/// every comment.
#[test]
fn a_file_s_keys_written_in_any_order_take_the_same_form() {
    let schema = atomos_config::schema::registry::registry();
    for (name, file, text) in repository() {
        let reversed = edit::read(&text)
            .and_then(|document| {
                document.canonical(&|path: &Path| {
                    let mut keys = schema.keys(file, &path.segments);
                    keys.reverse();
                    keys
                })
            })
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        let straight = canonical::written(file, &text).expect("written");
        let turned = canonical::written(file, reversed.text())
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        assert_eq!(content(turned.text()), content(straight.text()), "{name}");
        assert_eq!(
            comments_said(turned.text()),
            comments_said(straight.text()),
            "{name}"
        );
    }
}

/// The lines of `text` that hold a node: neither blank nor a comment alone.
/// A blank line, and a comment on a line of its own, go with the entry
/// written after them, and one before the first entry is the file's
/// header: where the keys were written in another order, those stand
/// elsewhere.
fn content(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| {
            let line = line.trim_start();
            !line.is_empty() && !line.starts_with('#')
        })
        .collect()
}

/// The canonical form of `text` with every mapping's keys in the order of
/// their names.
fn alphabetical(text: &str) -> Result<String, edit::Error> {
    let document = edit::read(text)?;
    let keys = keys_of(&read_as_yaml(text));
    let written = document.canonical(&|_: &Path| keys.clone())?;
    Ok(written.into_text())
}

/// Every key of `json`, sorted.
fn keys_of(json: &Json) -> Vec<String> {
    let mut keys = Vec::new();
    collect_keys(json, &mut keys);
    keys.sort();
    keys.dedup();
    keys
}

/// Every key of `json` onto `keys`.
fn collect_keys(json: &Json, keys: &mut Vec<String>) {
    match json {
        Json::Object(map) => {
            for (key, value) in map {
                keys.push(key.clone());
                collect_keys(value, keys);
            }
        }
        Json::Array(items) => {
            for item in items {
                collect_keys(item, keys);
            }
        }
        _ => {}
    }
}

/// Verifies: S-FORM-1. Technique: worked examples, one per rule of the
/// form. Oracle: specification (decision 0282's C1, Q-525).
#[test]
fn each_rule_of_the_form_is_written_as_the_rulebook_says() {
    let cases: [(&str, &str); 12] = [
        // Keys in the order given; an entry's comments go with it.
        (
            "b: 2  # two\n# about a\na: 1\n",
            "# about a\na: 1\nb: 2  # two\n",
        ),
        // A list of single words in flow style, however it was written.
        (
            "servers:\n- a.example\n-   b.example\n",
            "servers: [a.example, b.example]\n",
        ),
        // Entries in block style, a flow mapping too.
        (
            "s: [{name: x, people: 3}]\n",
            "s:\n  - name: x\n    people: 3\n",
        ),
        // Text quoted only where it would not read back plain as itself.
        (
            "a: \"plain\"\nb: \"yes\"\nc: '22'\nd: \"x: y\"\n",
            "a: plain\nb: 'yes'\nc: '22'\nd: 'x: y'\n",
        ),
        // What reads as other than text, as written.
        ("a: 0o644\nb: true\nc:\n", "a: 0o644\nb: true\nc:\n"),
        // The reference's indentation.
        ("a:\n      b:\n          c: 1\n", "a:\n  b:\n    c: 1\n"),
        // A list of things with spaces is no list of words.
        (
            "k: ['ssh-ed25519 AAAA one', two]\n",
            "k:\n  - ssh-ed25519 AAAA one\n  - two\n",
        ),
        // A list whose items carry comments keeps them, in block style.
        ("s:\n  - a  # first\n  - b\n", "s:\n  - a  # first\n  - b\n"),
        // A comment beside a key whose list goes to flow stays beside it.
        ("s:  # said\n  - a\n  - b\n", "s: [a, b]  # said\n"),
        // Blank lines kept one, none first in a block, none at the end.
        (
            "\n\n# head\n\n\na: 1\n\n\nb:\n\n  c: 1\n\n\n",
            "# head\n\na: 1\n\nb:\n  c: 1\n",
        ),
        // Text of several lines as a literal block, its comment kept.
        (
            "a: \"one\\ntwo\\n\"  # said\n",
            "a: |  # said\n  one\n  two\n",
        ),
        // An item's entries: the first after its dash, the comment above
        // it above the dash.
        (
            "l:\n  -\n    # above\n    a: 1\n    b: 2\n",
            "l:\n  # above\n  - a: 1\n    b: 2\n",
        ),
    ];
    for (text, form) in cases {
        let written = alphabetical(text)
            .unwrap_or_else(|error| panic!("{text:?}: {}", atomos_error::said(&error)));
        assert_eq!(written, form, "{text:?}");
        held(text, text, &written);
    }
}

/// Verifies: S-FORM-1. Technique: partition of what a document's root is
/// -- nothing, a list of words, a list of entries, text of several lines,
/// an empty mapping. Oracle: specification (the form of each value, at
/// the root as under a key).
#[test]
fn a_document_of_one_value_is_written_in_its_form() {
    let cases: [(&str, &str); 5] = [
        ("", ""),
        ("- b\n-   a\n", "[b, a]\n"),
        ("- a: 1\n- x\n", "- a: 1\n- x\n"),
        ("\"one\\ntwo\\n\"\n", "|\n  one\n  two\n"),
        ("{ }\n", "{}\n"),
    ];
    for (text, form) in cases {
        let written = alphabetical(text)
            .unwrap_or_else(|error| panic!("{text:?}: {}", atomos_error::said(&error)));
        assert_eq!(written, form, "{text:?}");
        held(text, text, &written);
    }
}

/// Verifies: S-FORM-1. Technique: worked examples of a list held in a list
/// -- of words, of entries -- of an item's entries with a comment after its
/// dash, and of a comment further right than what follows it. Oracle:
/// specification (the form of each, read again).
#[test]
fn a_list_in_a_list_and_a_comment_out_of_line_are_written_in_their_form() {
    let cases: [(&str, &str); 4] = [
        // A list of words held in a list: in flow style after its dash.
        ("- - b\n  - a\n", "- [b, a]\n"),
        // A list of entries held in a list: its first item after the
        // dash of the item that holds it.
        ("- - k: 1\n  - x y\n", "- - k: 1\n  - x y\n"),
        // The comment after an item's dash goes beside its first entry.
        (
            "l:\n  - # c\n    a: 1\n    b: 2\n",
            "l:\n  - a: 1  # c\n    b: 2\n",
        ),
        // A comment further right than the entry after it is that entry's.
        ("a: 1\n    # deep\nb: 2\n", "a: 1\n# deep\nb: 2\n"),
    ];
    for (text, form) in cases {
        let written = alphabetical(text)
            .unwrap_or_else(|error| panic!("{text:?}: {}", atomos_error::said(&error)));
        assert_eq!(written, form, "{text:?}");
        held(text, text, &written);
    }
}

/// Verifies: S-FORM-1. Technique: worked examples of each place a comment
/// belongs to. Oracle: specification (the comment's place, read again).
#[test]
fn every_comment_is_written_where_it_belongs() {
    let cases: [(&str, &str); 14] = [
        // A file of nothing but comments: its header.
        ("# only\n", "# only\n"),
        // After a value that is the whole document.
        ("x\n# end\n", "x\n# end\n"),
        // A comment with a blank line below it, above the entry that comes
        // first: right above it, or it would be read as the header.
        ("b: 1\n# of a\n\na: 2\n", "# of a\na: 2\nb: 1\n"),
        // After an item's dash, its value on the line below: beside it.
        (
            "l:\n  - # the editor\n    vim\n  - git\n",
            "l:\n  - vim  # the editor\n  - git\n",
        ),
        // Children of a flow collection on one line, below a blank line:
        // none is apart from the one before it.
        (
            "x: 1\n\nk: ['a b', 'c d']\n",
            "k:\n  - a b\n  - c d\nx: 1\n",
        ),
        (
            "x: 1\n\nl:\n  - {b: 1, a: 2}\n",
            "l:\n  - a: 2\n    b: 1\nx: 1\n",
        ),
        // The header -- apart from the first entry by a blank line -- stays
        // first, whatever entry comes first, and apart.
        // The blank line before the entry goes with it.
        ("# header\n\nb: 1\na: 2\n", "# header\n\na: 2\n\nb: 1\n"),
        // A comment on the line above the first entry is that entry's.
        ("# of b\nb: 1\na: 2\n", "a: 2\n# of b\nb: 1\n"),
        // Both: the header first, the entry's comment with it.
        (
            "# header\n\n# of b\nb: 1\na: 2\n",
            "# header\n\na: 2\n\n# of b\nb: 1\n",
        ),
        // After a block's last child, at its children's column.
        (
            "b:\n  y: 1\n  # last of b\na:\n  x: 1\n",
            "a:\n  x: 1\nb:\n  y: 1\n  # last of b\n",
        ),
        // After an item's last entry.
        (
            "l:\n  - b: 1\n    a: 2\n    # end of the item\n  - c: 3\n",
            "l:\n  - a: 2\n    b: 1\n    # end of the item\n  - c: 3\n",
        ),
        // After everything.
        ("b: 1\na: 2\n# the end\n", "a: 2\nb: 1\n# the end\n"),
        // Beside a block's key.
        ("b:  # of b\n  x: 1\na: 1\n", "a: 1\nb:  # of b\n  x: 1\n"),
        // Inside a flow list, beside each item: kept, in block style.
        ("l: [\n  a,  # one\n  b,\n]\n", "l:\n  - a  # one\n  - b\n"),
    ];
    for (text, form) in cases {
        let written = alphabetical(text)
            .unwrap_or_else(|error| panic!("{text:?}: {}", atomos_error::said(&error)));
        assert_eq!(written, form, "{text:?}");
        held(text, text, &written);
    }
}

/// Verifies: S-FORM-1. Technique: partition of what the form refuses: a
/// key it cannot write on its line, two comments for one line.
/// Oracle: specification (refused at its path, the document unchanged).
#[test]
fn two_comments_beside_one_value_are_refused_at_its_path() {
    let several = alphabetical("\"x\\ny\": 1\n").expect_err("a key of two lines");
    assert!(
        atomos_error::said(&several).contains("a key of several lines is not written"),
        "{}",
        atomos_error::said(&several)
    );
    for text in ["a: # one\n  b # two\n", "l:\n  - # one\n    a: 1 # two\n"] {
        let refused = alphabetical(text).expect_err("two comments, one line");
        let said = atomos_error::said(&refused);
        assert!(
            said.contains("two comments stand beside one value"),
            "{text:?}: {said}"
        );
    }
}

/// A generated value: a word, a text with spaces, a number, a list or a
/// mapping of keys from a small set.
#[derive(Debug, Clone)]
enum GeneratedValue {
    /// A single word.
    Word(String),
    /// A text with a space in it.
    Spaced(String),
    /// A whole number.
    Number(u32),
    /// A list.
    List(Vec<GeneratedValue>),
    /// A mapping, its keys unique.
    Map(Vec<(String, GeneratedValue)>),
}

/// A generated value of at most `depth` levels.
fn generated_of(depth: u32) -> impl Strategy<Value = GeneratedValue> {
    let leaf = prop_oneof![
        "x[a-z0-9.-]{0,6}".prop_map(GeneratedValue::Word),
        "[a-z]{1,4} [a-z]{1,4}".prop_map(GeneratedValue::Spaced),
        (0_u32..5000).prop_map(GeneratedValue::Number),
    ];
    leaf.prop_recursive(depth, 24, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 1..4).prop_map(GeneratedValue::List),
            prop::collection::btree_map("[a-h]", inner, 1..4)
                .prop_map(|map| GeneratedValue::Map(map.into_iter().collect())),
        ]
    })
}

/// How a generated value is written: each choice drawn from `choices`.
struct Styled<'c> {
    /// The choices, used in turn.
    choices: &'c [u8],
    /// The next.
    at: usize,
    /// The comments written, counted to name each apart.
    comments: usize,
}

impl Styled<'_> {
    /// The next choice, below `bound`.
    fn choose(&mut self, bound: u8) -> u8 {
        let choice = self.choices.get(self.at).copied().unwrap_or(0) % bound;
        self.at += 1;
        choice
    }

    /// A comment, sometimes: ` # cN` beside a line.
    fn beside(&mut self) -> String {
        if self.choose(4) == 0 {
            self.comments += 1;
            format!(" # c{}", self.comments)
        } else {
            String::new()
        }
    }

    /// `value` written in flow style.
    fn flow(&mut self, value: &GeneratedValue) -> String {
        match value {
            GeneratedValue::Word(word) => self.scalar(word),
            GeneratedValue::Spaced(text) => format!("'{text}'"),
            GeneratedValue::Number(number) => number.to_string(),
            GeneratedValue::List(items) => {
                let items: Vec<String> = items.iter().map(|item| self.flow(item)).collect();
                format!("[{}]", items.join(", "))
            }
            GeneratedValue::Map(entries) => {
                let entries: Vec<String> = entries
                    .iter()
                    .map(|(key, value)| format!("{key}: {}", self.flow(value)))
                    .collect();
                format!("{{{}}}", entries.join(", "))
            }
        }
    }

    /// A word, plain or quoted.
    fn scalar(&mut self, word: &str) -> String {
        match self.choose(3) {
            0 => format!("\"{word}\""),
            1 => format!("'{word}'"),
            _ => word.to_owned(),
        }
    }

    /// The lines of `entries`, a mapping's, their keys at `indent`, the
    /// keys in an order the choices pick.
    fn mapping(
        &mut self,
        entries: &[(String, GeneratedValue)],
        indent: usize,
        lines: &mut Vec<String>,
    ) {
        let mut entries: Vec<&(String, GeneratedValue)> = entries.iter().collect();
        if self.choose(2) == 0 {
            entries.reverse();
        }
        for (key, value) in entries {
            if self.choose(5) == 0 {
                self.comments += 1;
                lines.push(format!("{}# c{}", " ".repeat(indent), self.comments));
            }
            let head = format!("{}{key}:", " ".repeat(indent));
            self.value(&head, value, indent, lines);
        }
    }

    /// `value`, after `head`, its block below at `indent` and deeper.
    fn value(
        &mut self,
        head: &str,
        value: &GeneratedValue,
        indent: usize,
        lines: &mut Vec<String>,
    ) {
        let step = usize::from(self.choose(3)) + 2;
        match value {
            GeneratedValue::List(items) if self.choose(2) == 0 => {
                let said = self.beside();
                lines.push(format!("{head}{said}"));
                for item in items {
                    match item {
                        GeneratedValue::Map(entries) => {
                            let mut inner = Vec::new();
                            self.mapping(entries, indent + step + 2, &mut inner);
                            let first = inner
                                .iter()
                                .position(|line| !line.trim_start().starts_with('#'))
                                .unwrap_or(0);
                            for (number, line) in inner.into_iter().enumerate() {
                                if number == first {
                                    lines.push(format!(
                                        "{}- {}",
                                        " ".repeat(indent + step),
                                        line.trim_start()
                                    ));
                                } else {
                                    lines.push(line);
                                }
                            }
                        }
                        other => {
                            let said = self.beside();
                            let written = self.flow(other);
                            lines.push(format!("{}- {written}{said}", " ".repeat(indent + step)));
                        }
                    }
                }
            }
            GeneratedValue::Map(entries) if self.choose(2) == 0 => {
                let said = self.beside();
                lines.push(format!("{head}{said}"));
                self.mapping(entries, indent + step, lines);
            }
            other => {
                let written = self.flow(other);
                let said = self.beside();
                lines.push(format!("{head} {written}{said}"));
            }
        }
    }
}

/// `entries` written as a file, in styles and key orders `choices` picks.
fn styled(entries: &[(String, GeneratedValue)], choices: &[u8]) -> String {
    let mut styled = Styled {
        choices,
        at: 0,
        comments: 0,
    };
    let mut lines = Vec::new();
    styled.mapping(entries, 0, &mut lines);
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: S-FORM-1. Technique: property over generated files of
    /// every style. Oracle: atomos-yaml's reading and comment events; the
    /// form's fixed point.
    #[test]
    fn a_generated_file_s_form_reads_as_it_keeps_its_comments_and_stays(
        entries in prop::collection::btree_map("[a-h]", generated_of(3), 1..5),
        choices in prop::collection::vec(any::<u8>(), 64..256),
    ) {
        let entries: Vec<(String, GeneratedValue)> = entries.into_iter().collect();
        let text = styled(&entries, &choices);
        let written = alphabetical(&text).map_err(|error| {
            TestCaseError::fail(format!("{text}: {}", atomos_error::said(&error)))
        })?;
        held(&text, &text, &written);
    }

    /// Verifies: S-FORM-1. Technique: metamorphic property -- one file
    /// written in two styles and key orders, without comments. Oracle: the
    /// two forms are one.
    #[test]
    fn a_file_written_in_two_styles_takes_one_form(
        entries in prop::collection::btree_map("[a-h]", generated_of(3), 1..5),
        one in prop::collection::vec(any::<u8>(), 64..256),
        other in prop::collection::vec(any::<u8>(), 64..256),
    ) {
        let entries: Vec<(String, GeneratedValue)> = entries.into_iter().collect();
        let silent = |choices: &[u8]| {
            styled(&entries, choices)
                .lines()
                .filter(|line| !line.trim_start().starts_with('#'))
                .map(|line| line.split(" # ").next().unwrap_or_default().to_owned() + "\n")
                .collect::<String>()
        };
        let (first, second) = (silent(&one), silent(&other));
        prop_assert_eq!(alphabetical(&first).ok(), alphabetical(&second).ok());
    }
}
