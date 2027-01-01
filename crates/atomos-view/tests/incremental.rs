// SPDX-License-Identifier: Apache-2.0

//! The central property of the runtime: whatever turns of edits a window
//! goes through, the tree its flushes' changes build shows what the same
//! state shows when it is shown from nothing, and holds no node more.

mod common;

use atomos_view::{Element, NodeElement, Runtime, StateContext};
use proptest::prelude::{Strategy, any, prop, prop_oneof, proptest};

use common::kinds::{Button, Column, Emphasis, Label, Text};
use common::mirror::{Mirror, Picture};

/// A row of the board.
#[derive(Debug, Clone, PartialEq)]
struct Row {
    key: u64,
    text: String,
    button: bool,
    nested: bool,
}

/// The window's state.
#[derive(Debug, Clone)]
struct Board {
    title: String,
    wide: bool,
    rows: Vec<Row>,
    next: u64,
}

/// The board: its title, its rows each in a scope of its own, keyed, and a
/// few unkeyed labels whose number follows the rows'.
fn board(view: &mut StateContext<'_, Board>) -> NodeElement {
    let title = view.select(|board: &Board| board.title.clone());
    let wide = view.select(|board: &Board| board.wide);
    let rows = view.select(|board: &Board| board.rows.clone());
    let notes = rows.len() % 3;
    let column = NodeElement::new(Column)
        .child(NodeElement::new(Label).set(Text, title).set(Emphasis, wide))
        .keyed(
            rows.into_iter()
                .map(|row| (row.key, view.scope((row, wide), board_row))),
        );
    (0..notes).fold(column, |column, note| {
        column.child(NodeElement::new(Label).set(Text, format!("note {note}")))
    })
}

/// A row: a button or a label, or a scope of its own around a label.
fn board_row(view: &mut StateContext<'_, Board, (Row, bool)>) -> Element {
    let (row, wide) = view.props();
    if row.nested {
        view.scope(row.text.clone(), nested)
    } else if row.button {
        NodeElement::new(Button).set(Text, row.text.clone()).into()
    } else {
        NodeElement::new(Label)
            .set(Text, row.text.clone())
            .set(Emphasis, *wide)
            .into()
    }
}

/// A nested row: its text, emphasised while the board is wide, which it
/// selects itself.
fn nested(view: &mut StateContext<'_, Board, String>) -> NodeElement {
    let text = view.props();
    let wide = view.select(|board: &Board| board.wide);
    if wide {
        NodeElement::new(Button).set(Text, text.clone())
    } else {
        NodeElement::new(Label).set(Text, text.clone())
    }
}

/// One edit of the board.
#[derive(Debug, Clone)]
enum Edit {
    Insert { at: usize, text: String },
    Remove { at: usize },
    Move { from: usize, to: usize },
    Retext { at: usize, text: String },
    Button { at: usize },
    Nested { at: usize },
    Wide,
    Title { text: String },
}

impl Edit {
    /// Applies the edit, its places taken modulo the rows there are.
    fn apply(&self, board: &mut Board) {
        let length = board.rows.len();
        match self {
            Self::Insert { at, text } => {
                let row = Row {
                    key: board.next,
                    text: text.clone(),
                    button: false,
                    nested: false,
                };
                board.next += 1;
                board.rows.insert(at % (length + 1), row);
            }
            Self::Title { text } => board.title.clone_from(text),
            Self::Wide => board.wide = !board.wide,
            _ if length == 0 => {}
            Self::Remove { at } => {
                board.rows.remove(at % length);
            }
            Self::Move { from, to } => {
                let row = board.rows.remove(from % length);
                board.rows.insert(to % length, row);
            }
            Self::Retext { at, text } => board.rows[at % length].text.clone_from(text),
            Self::Button { at } => board.rows[at % length].button ^= true,
            Self::Nested { at } => board.rows[at % length].nested ^= true,
        }
    }
}

/// Any edit.
fn edit() -> impl Strategy<Value = Edit> {
    let text = || prop::sample::select(vec!["a", "b", "c"]).prop_map(str::to_owned);
    prop_oneof![
        (any::<usize>(), text()).prop_map(|(at, text)| Edit::Insert { at, text }),
        any::<usize>().prop_map(|at| Edit::Remove { at }),
        (any::<usize>(), any::<usize>()).prop_map(|(from, to)| Edit::Move { from, to }),
        (any::<usize>(), text()).prop_map(|(at, text)| Edit::Retext { at, text }),
        any::<usize>().prop_map(|at| Edit::Button { at }),
        any::<usize>().prop_map(|at| Edit::Nested { at }),
        prop::strategy::Just(Edit::Wide),
        text().prop_map(|text| Edit::Title { text }),
    ]
}

/// What `board` shows, shown from nothing, and how many nodes it takes.
fn from_nothing(board: &Board) -> (Option<Picture>, usize) {
    let board = board.clone();
    let mut runtime = Runtime::new(move |_| board);
    let mut mirror = Mirror::default();
    mirror.apply(
        &runtime
            .mount((), self::board)
            .expect("nothing is refused")
            .changes,
    );
    (mirror.picture(), mirror.len())
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: R4.3. Technique: property. Oracle: invariant.
    #[test]
    fn the_tree_built_by_every_flush_shows_what_the_state_shows_from_nothing(
        turns in prop::collection::vec(prop::collection::vec(edit(), 1..4), 1..12),
    ) {
        let mut runtime = Runtime::new(|_| Board { title: "board".to_owned(), wide: false, rows: Vec::new(), next: 0 });
        let mut mirror = Mirror::default();
        mirror.apply(&runtime.mount((), board).expect("nothing is refused").changes);
        for turn in turns {
            for edit in &turn {
                runtime.handle(|board| edit.apply(board)).expect("nothing is refused");
            }
            mirror.apply(&runtime.flush().expect("nothing is refused").changes);
            let (picture, nodes) = from_nothing(runtime.state());
            proptest::prop_assert_eq!(mirror.picture(), picture);
            proptest::prop_assert_eq!((mirror.len(), runtime.nodes()), (nodes, nodes));
        }
    }
}
