// SPDX-License-Identifier: Apache-2.0

//! The tree as a golden's text: one element a line, nested by indentation,
//! in reading order; a window's text held to its golden file; and, over
//! generated trees, every element found by its role and name and written
//! on a line of its own.

mod common;

use std::path::PathBuf;

use atomos_semantics::{Role, Semantics, State, States, Value, find, golden};
use atomos_terminal_text::unquoted;
use proptest::prelude::*;

use common::{Node, element, layout, leaf};

/// `text` held to the golden file `tests/golden/<name>`, or written there
/// where it differs and the run blesses (`ATOMOS_BLESS=1`).
#[expect(
    clippy::print_stderr,
    reason = "a blessing run says what it found (CONTRIBUTING §5d rule 32), on the test's standard error"
)]
fn held_to_golden(name: &str, text: &str) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(name);
    let committed = std::fs::read_to_string(&path);
    if atomos_testkit::golden::Mode::asked().blesses() {
        if committed.as_deref().ok() == Some(text) {
            eprintln!("{}: the same as its golden", path.display());
        } else {
            eprintln!("{}: differs from its golden, written anew", path.display());
            let written = path
                .parent()
                .map_or(Ok(()), std::fs::create_dir_all)
                .and_then(|()| std::fs::write(&path, text));
            written.unwrap_or_else(|error| {
                panic!("{}: {}", path.display(), atomos_error::said(&error))
            });
        }
        return;
    }
    let committed = committed.unwrap_or_else(|error| {
        panic!(
            "{}: {}; write it with ATOMOS_BLESS=1",
            path.display(),
            atomos_error::said(&error)
        )
    });
    assert_eq!(
        text,
        committed,
        "{} differs; bless it with ATOMOS_BLESS=1 once the new text is right",
        path.display()
    );
}

/// The states `states` names.
fn states(states: &[State]) -> States {
    states.iter().copied().collect()
}

/// A window of a text editor's preferences, with an element of each kind
/// of line: every part of a line present and absent, every kind of value,
/// a text without a name, a password, and nodes only of layout at several
/// depths. Its names are ASCII, as every file of the repository but a
/// catalogue is (CONTRIBUTING §1); a name in another script is written
/// alike, which the test of reading order holds.
fn preferences() -> Node {
    element(
        Semantics::new(Role::Window, "Preferences"),
        vec![
            element(
                Semantics::new(Role::Toolbar, ""),
                vec![
                    leaf(Semantics::new(Role::Heading, "Preferences")),
                    leaf(
                        Semantics::new(Role::Button, "Main Menu")
                            .with_states(states(&[State::Expanded])),
                    ),
                ],
            ),
            layout(vec![element(
                Semantics::new(Role::Group, "Editor"),
                vec![
                    leaf(
                        Semantics::new(Role::Switch, "Wrap Lines")
                            .with_states(states(&[State::Focused, State::Checked])),
                    ),
                    leaf(
                        Semantics::new(Role::SpinButton, "Tab Width").with_value(Value::Number {
                            current: 4.0,
                            minimum: 1.0,
                            maximum: 32.0,
                        }),
                    ),
                    leaf(
                        Semantics::new(Role::Slider, "Line Height").with_value(Value::Number {
                            current: 1.25,
                            minimum: 0.5,
                            maximum: 3.0,
                        }),
                    ),
                    leaf(Semantics::new(Role::Separator, "")),
                    leaf(
                        Semantics::new(Role::TextField, "Font")
                            .with_states(states(&[State::Invalid]))
                            .with_value(Value::Text("Mono \"Bold\" 12".to_owned())),
                    ),
                ],
            )]),
            element(
                Semantics::new(Role::List, "Recent Files"),
                vec![
                    leaf(
                        Semantics::new(Role::ListItem, "notes.txt")
                            .with_states(states(&[State::Selected])),
                    ),
                    layout(vec![leaf(Semantics::new(Role::ListItem, "archive.tar.gz"))]),
                ],
            ),
            leaf(
                Semantics::new(Role::PasswordField, "Passphrase")
                    .with_value(Value::Text("correct horse".to_owned())),
            ),
            leaf(
                Semantics::new(Role::ProgressBar, "Indexing")
                    .with_states(states(&[State::Busy, State::ReadOnly]))
                    .with_value(Value::Number {
                        current: 0.5,
                        minimum: 0.0,
                        maximum: 1.0,
                    }),
            ),
            leaf(Semantics::new(Role::SearchField, "").with_value(Value::Text("tab".to_owned()))),
            leaf(Semantics::new(Role::Button, "Apply").with_states(states(&[State::Disabled]))),
        ],
    )
}

/// Verifies: R11.5. Technique: scenario. Oracle: approved (a window's
/// whole text, held to its golden file).
#[test]
fn a_window_s_tree_is_written_as_its_golden() {
    let text = golden(&preferences());
    held_to_golden("window/preferences.txt", &text);
}

/// Verifies: R11.5. Technique: partition. Oracle: specification (an
/// element inside another is indented by two spaces more; a node only of
/// layout writes no line, and its children stand at its depth).
#[test]
fn an_element_is_indented_by_the_elements_it_lies_within_and_layout_by_none() {
    let tree = layout(vec![element(
        Semantics::new(Role::Dialog, "About"),
        vec![layout(vec![
            element(
                Semantics::new(Role::Group, ""),
                vec![layout(vec![leaf(Semantics::new(Role::Link, "Website"))])],
            ),
            leaf(Semantics::new(Role::Label, "Version 1")),
        ])],
    )]);
    assert_eq!(
        golden(&tree),
        "dialog \"About\"\n  group\n    link \"Website\"\n  label \"Version 1\"\n"
    );
    assert_eq!(golden(&layout(Vec::new())), "", "no element, no line");
}

/// Verifies: R11.5. Technique: partition. Oracle: specification (the text
/// follows the children in the order the source gives them, its reading
/// order, whatever their roles or names).
#[test]
fn the_elements_are_written_in_reading_order() {
    let tree = element(
        Semantics::new(Role::TabList, ""),
        vec![
            leaf(Semantics::new(Role::Tab, "Zebra")),
            leaf(Semantics::new(Role::Tab, "Apple")),
            leaf(Semantics::new(Role::Tab, "\u{645}\u{644}\u{641}")),
        ],
    );
    assert_eq!(
        golden(&tree),
        "tab-list\n  tab \"Zebra\"\n  tab \"Apple\"\n  tab \"\u{645}\u{644}\u{641}\"\n"
    );
}

/// Verifies: R11.5. Technique: partition. Oracle: specification (no
/// password reaches a golden or a query's error: its field holds a mask).
#[test]
fn a_password_is_written_as_a_mask_and_never_as_its_text() {
    let window = preferences();
    let text = golden(&window);
    assert!(text.contains("\n  password-field \"Passphrase\" masked\n"));
    assert!(!text.contains("correct horse"));
    let error = find(&window, Role::PasswordField, "Passphrase ").unwrap_err();
    assert_eq!(
        error.to_string(),
        r#"no password-field "Passphrase " is there; the password-field elements there: window "Preferences" > password-field "Passphrase" masked; nothing else is named "Passphrase ""#
    );
}

/// What a generated element holds, as drawn.
#[derive(Debug, Clone)]
enum DrawnValue {
    /// A text.
    Text(String),
    /// A number and its range, each a whole number.
    Number(i16, i16, i16),
}

/// What of a generated element the test draws, and holds its text to.
#[derive(Debug, Clone)]
struct Drawn {
    /// Its role.
    role: Role,
    /// Its name.
    name: String,
    /// Its states, as drawn: in any order, a state twice among them.
    states: Vec<State>,
    /// What it holds, if anything.
    value: Option<DrawnValue>,
}

impl Drawn {
    /// The element's semantics, made of what was drawn.
    fn semantics(&self) -> Semantics {
        let made = Semantics::new(self.role, self.name.clone())
            .with_states(self.states.iter().copied().collect());
        match &self.value {
            None => made,
            Some(DrawnValue::Text(text)) => made.with_value(Value::Text(text.clone())),
            Some(DrawnValue::Number(current, minimum, maximum)) => made.with_value(Value::Number {
                current: f64::from(*current),
                minimum: f64::from(*minimum),
                maximum: f64::from(*maximum),
            }),
        }
    }
}

/// A generated node: an element, or a node only of layout.
#[derive(Debug, Clone)]
struct Shape {
    /// What is drawn of its element; none for a node only of layout.
    drawn: Option<Drawn>,
    /// Its children.
    children: Vec<Shape>,
}

/// The words a golden writes each state with, in the order it writes
/// them: the specification's, written here and not asked of the code.
const STATE_WORDS: [(State, &str); 8] = [
    (State::Focused, "focused"),
    (State::Checked, "checked"),
    (State::Selected, "selected"),
    (State::Expanded, "expanded"),
    (State::Disabled, "disabled"),
    (State::Busy, "busy"),
    (State::Invalid, "invalid"),
    (State::ReadOnly, "read-only"),
];

/// Any text, the controls, quotes, backslashes and bidirectional override
/// the quoted form escapes among its characters.
const ANY_TEXT: &str = "(\\PC|[\\x00-\\x1f\"\\\\\u{202e}])*";

/// Trees of up to five levels below their root and about 64 nodes, each
/// node an element or only layout. A name is empty, one of two that many
/// elements share, or any text, so that elements of one name and of other
/// roles stand side by side; an element holds nothing, a text, or a
/// number.
fn shapes() -> impl Strategy<Value = Shape> {
    let name = prop_oneof![
        Just(String::new()),
        Just("Equals".to_owned()),
        Just("Clear".to_owned()),
        ANY_TEXT,
    ];
    let value = prop_oneof![
        Just(None),
        ANY_TEXT.prop_map(|text| Some(DrawnValue::Text(text))),
        any::<(i16, i16, i16)>().prop_map(|(current, minimum, maximum)| {
            Some(DrawnValue::Number(current, minimum, maximum))
        }),
    ];
    let drawn = prop::option::weighted(
        0.75,
        (
            prop::sample::select(&Role::ALL[..]),
            name,
            prop::collection::vec(prop::sample::select(&State::ALL[..]), 0..4),
            value,
        )
            .prop_map(|(role, name, states, value)| Drawn {
                role,
                name,
                states,
                value,
            }),
    );
    let leaf = drawn.clone().prop_map(|drawn| Shape {
        drawn,
        children: Vec::new(),
    });
    leaf.prop_recursive(5, 64, 6, move |children| {
        (drawn.clone(), prop::collection::vec(children, 0..6))
            .prop_map(|(drawn, children)| Shape { drawn, children })
    })
}

/// The tree `shape` makes, an element whose role and name an earlier
/// element in reading order has made a node only of layout, so that every
/// element of the tree has a role and name of its own; and each element as
/// drawn, with its depth among elements, in reading order.
fn built(shape: &Shape, depth: usize, elements: &mut Vec<(Drawn, usize)>) -> Node {
    let drawn = shape.drawn.as_ref().filter(|drawn| {
        !elements
            .iter()
            .any(|(other, _)| other.role == drawn.role && other.name == drawn.name)
    });
    if let Some(drawn) = drawn {
        elements.push((drawn.clone(), depth));
    }
    let below = depth + usize::from(drawn.is_some());
    Node {
        semantics: drawn.map(Drawn::semantics),
        children: shape
            .children
            .iter()
            .map(|child| built(child, below, elements))
            .collect(),
    }
}

/// A golden's line, read by the form's grammar.
#[derive(Debug, PartialEq)]
struct Line<'a> {
    /// The spaces it is indented by.
    indent: usize,
    /// Its role's word.
    word: &'a str,
    /// Its name as quoted, if it is written.
    name: Option<&'a str>,
    /// Its states' words, if it is in any.
    states: Option<Vec<&'a str>>,
    /// Its value as written, if it holds one.
    value: Option<&'a str>,
}

/// The text quoted at the start of `text` -- double quotes around text in
/// which a backslash escapes the character after it -- and what follows
/// it. None where `text` does not start with one.
fn quoted_at_start(text: &str) -> Option<(&str, &str)> {
    let inside = text.strip_prefix('"')?;
    let mut escaped = false;
    let close = inside.char_indices().find_map(|(at, character)| {
        let closes = character == '"' && !escaped;
        escaped = character == '\\' && !escaped;
        closes.then_some(at)
    })?;
    let end = 1 + close + 1;
    Some((&text[..end], &text[end..]))
}

/// A golden's line read by the form's grammar, `role "name" [states]
/// value`, each part after the role's word optional. None where the line
/// is not one.
fn read_line(line: &str) -> Option<Line<'_>> {
    let text = line.trim_start_matches(' ');
    let indent = line.len() - text.len();
    let (word, mut rest) = text.split_at(text.find(' ').unwrap_or(text.len()));
    let mut name = None;
    if let Some(after) = rest.strip_prefix(' ')
        && let Some((quoted, after)) = quoted_at_start(after)
    {
        name = Some(quoted);
        rest = after;
    }
    let mut states = None;
    if let Some(after) = rest.strip_prefix(" [") {
        let (words, after) = after.split_once(']')?;
        states = Some(words.split(", ").collect());
        rest = after;
    }
    let value = match rest.strip_prefix(' ') {
        Some(value) => Some(value),
        None if rest.is_empty() => None,
        None => return None,
    };
    Some(Line {
        indent,
        word,
        name,
        states,
        value,
    })
}

/// A number as a golden writes it, with its range, `a (b to c)`, read
/// back. None where `text` is not one.
fn number(text: &str) -> Option<(f64, f64, f64)> {
    let (current, range) = text.split_once(" (")?;
    let (minimum, maximum) = range.strip_suffix(')')?.split_once(" to ")?;
    Some((
        current.parse().ok()?,
        minimum.parse().ok()?,
        maximum.parse().ok()?,
    ))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: R11.5. Technique: property. Oracle: invariant (in a tree
    /// whose elements differ by role or name -- elements of one name and
    /// other roles beside each other -- each is found by its role and name,
    /// below a node only of layout too, and found as itself).
    #[test]
    fn every_element_of_a_unique_role_and_name_is_found(shape in shapes()) {
        let mut elements = Vec::new();
        let tree = built(&shape, 0, &mut elements);
        for (drawn, _) in &elements {
            let found = find(&tree, drawn.role, &drawn.name);
            let said = found.as_ref().err().map(|error| atomos_error::said(error));
            let found = found
                .ok()
                .and_then(|node| node.semantics.as_ref())
                .map(|semantics| (semantics.role(), semantics.name()));
            prop_assert_eq!(
                found,
                Some((drawn.role, drawn.name.as_str())),
                "{}",
                said.unwrap_or_default()
            );
        }
    }

    /// Verifies: R11.5. Technique: property. Oracle: invariant (the golden
    /// has one line for each element, in reading order, indented by its
    /// depth among elements; its role's word (each word held to the naming
    /// rule by the role's own unit test), its name read back from the
    /// quoted form whole -- written where it is not empty, or a text
    /// follows --, its states once each in the order of their declaration,
    /// and its value read back: a text whole, a number with its range, a
    /// password field's mask).
    #[test]
    fn the_golden_has_one_line_for_each_element(shape in shapes()) {
        let mut elements = Vec::new();
        let tree = built(&shape, 0, &mut elements);
        let text = golden(&tree);
        prop_assert!(text.is_empty() || text.ends_with('\n'));
        let lines: Vec<&str> = text.lines().collect();
        prop_assert_eq!(lines.len(), elements.len());
        for (line, (drawn, depth)) in lines.iter().zip(&elements) {
            let read = read_line(line);
            prop_assert!(read.is_some(), "{:?} is no line of the form", line);
            let Some(read) = read else { continue };
            prop_assert_eq!(read.indent, depth * 2, "{:?}", line);
            prop_assert_eq!(read.word, drawn.role.word());

            let password = drawn.role == Role::PasswordField;
            let text = match &drawn.value {
                Some(DrawnValue::Text(text)) if !password => Some(text),
                _ => None,
            };
            let named = !drawn.name.is_empty() || text.is_some();
            prop_assert_eq!(read.name.is_some(), named, "{:?}", line);
            if let Some(name) = read.name {
                prop_assert_eq!(unquoted(name), Some(drawn.name.as_bytes().to_vec()));
            }

            let words: Vec<&str> = STATE_WORDS
                .iter()
                .filter(|(state, _)| drawn.states.contains(state))
                .map(|&(_, word)| word)
                .collect();
            prop_assert_eq!(read.states, (!words.is_empty()).then_some(words));

            match (&drawn.value, read.value) {
                (_, Some("masked")) if password => {}
                (None, None) if !password => {}
                (Some(DrawnValue::Text(_)), Some(value)) => {
                    prop_assert_eq!(unquoted(value), text.map(|text| text.as_bytes().to_vec()));
                }
                (&Some(DrawnValue::Number(current, minimum, maximum)), Some(value)) => {
                    prop_assert_eq!(
                        number(value),
                        Some((f64::from(current), f64::from(minimum), f64::from(maximum)))
                    );
                }
                (drawn_value, value) => {
                    prop_assert!(false, "{:?} written as {:?}", drawn_value, value);
                }
            }
        }
    }
}
