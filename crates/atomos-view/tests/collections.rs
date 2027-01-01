// SPDX-License-Identifier: Apache-2.0

//! Collections (the desktop's rulebook, R4.3, rule 7; the brief
//! uicomponentmodel1's item 4): an order and items, each item read on its
//! own, so a write of one item runs again only the rows that read it, and
//! a list's rows follow their items' identities.

mod common;

use std::cell::RefCell;

use atomos_view::{
    Change, Checking, Collection, Error, Key, NodeElement, Runtime, Signal, Signals, StateContext,
};

use common::kinds::{Column, Label, Text};

/// A library: its books by their keys, a signal nothing reads, and the
/// keys of the rows run, in the order they ran.
struct Library {
    books: Collection<String>,
    unread: Signal<u64>,
    ran: RefCell<Vec<Key>>,
}

impl Library {
    /// A library of the books `a`, `b` and `c`.
    fn new(signals: &mut Signals) -> Self {
        let books = [("a", "Emma"), ("b", "Persuasion"), ("c", "Sanditon")]
            .map(|(key, title)| (Key::from(key), String::from(title)));
        Self {
            books: signals.collection(books).expect("each key is given once"),
            unread: signals.add(0),
            ran: RefCell::new(Vec::new()),
        }
    }

    /// The keys of the rows run since the last time they were taken.
    fn rows_run(&self) -> Vec<Key> {
        self.ran.take()
    }
}

/// The library: a row per book, in the collection's order.
fn library(view: &mut StateContext<'_, Library>) -> Result<NodeElement, Error> {
    let books = view.state().books;
    let order = view.order(books)?.to_vec();
    Ok(NodeElement::new(Column).keyed(
        order
            .into_iter()
            .map(|key| (key.clone(), view.scope(key, book))),
    ))
}

/// A book's row: its title, the one item it reads.
fn book(view: &mut StateContext<'_, Library, Key>) -> Result<NodeElement, Error> {
    let key = view.props().clone();
    let library = view.state();
    library.ran.borrow_mut().push(key.clone());
    let title = view.item(library.books, &key)?.clone();
    Ok(NodeElement::new(Label).set(Text, title))
}

/// A runtime showing the library, each view run once.
fn library_shown() -> Runtime<Library> {
    let mut runtime = Runtime::new(Library::new).checking(Checking::Once);
    runtime.mount((), library).expect("nothing is refused");
    assert_eq!(runtime.state().rows_run().len(), 3);
    runtime
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
/// A write of one item runs its row alone; a write of a signal no row
/// reads runs none.
#[test]
fn a_write_of_one_item_runs_only_its_reader_and_an_unrelated_write_none() {
    let mut runtime = library_shown();
    let books = runtime.state().books;
    runtime
        .handle(|state| -> Result<(), Error> {
            state
                .items(books)?
                .get_mut(&Key::from("b"))
                .expect("b is there")
                .push_str(" (1817)");
            Ok(())
        })
        .expect("nothing is refused")
        .expect("the collection is the runtime's");
    let flushed = runtime.flush().expect("nothing is refused");
    assert_eq!(flushed.counts.ran, 1);
    assert_eq!(runtime.state().rows_run(), [Key::from("b")]);
    assert!(matches!(flushed.changes.as_slice(), [Change::Set { .. }]));
    let unread = runtime.state().unread;
    runtime
        .handle(|state| state.write(unread).map(|value| *value += 1))
        .expect("nothing is refused")
        .expect("the signal is the runtime's");
    let flushed = runtime.flush().expect("nothing is refused");
    assert_eq!((flushed.counts.ran, flushed.changes.len()), (0, 0));
    assert_eq!(runtime.state().rows_run(), Vec::<Key>::new());
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
/// An item put in runs the list and the new row; one moved runs the list
/// and moves its row's node; one taken out runs the list, and a write of
/// it after runs nothing.
#[test]
fn a_list_of_a_collection_follows_its_items_by_their_keys() {
    let mut runtime = library_shown();
    let books = runtime.state().books;
    runtime
        .handle(|state| {
            state
                .items(books)?
                .insert(1, Key::from("d"), String::from("Lady Susan"))
        })
        .expect("nothing is refused")
        .expect("d is new");
    let flushed = runtime.flush().expect("nothing is refused");
    assert_eq!((flushed.counts.ran, flushed.counts.skipped), (2, 3));
    assert_eq!(runtime.state().rows_run(), [Key::from("d")]);
    let moved = runtime
        .handle(|state| {
            state
                .items(books)
                .map(|mut items| items.move_to(&Key::from("a"), 3))
        })
        .expect("nothing is refused");
    assert_eq!(moved, Ok(true));
    let flushed = runtime.flush().expect("nothing is refused");
    assert_eq!(flushed.counts.ran, 1);
    assert!(matches!(flushed.changes.as_slice(), [Change::Move { .. }]));
    let order: Vec<Key> = ["d", "b", "c", "a"].map(Key::from).to_vec();
    assert_eq!(runtime.order(books).map(<[Key]>::to_vec), Ok(order));
    let taken = runtime
        .handle(|state| {
            state
                .items(books)
                .map(|mut items| items.remove(&Key::from("b")))
        })
        .expect("nothing is refused")
        .expect("the collection is the runtime's");
    assert_eq!(taken.as_deref(), Some("Persuasion"));
    let flushed = runtime.flush().expect("nothing is refused");
    assert_eq!(flushed.counts.ran, 1);
    assert!(matches!(
        flushed.changes.as_slice(),
        [Change::Remove { .. }]
    ));
    assert_eq!(runtime.state().rows_run(), Vec::<Key>::new());
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
/// A key given twice, and an item read or changed under a
/// key the collection has not, are refused or found absent.
#[test]
fn a_key_given_twice_is_refused_and_an_absent_one_is_told_so() {
    let mut runtime = library_shown();
    let books = runtime.state().books;
    let twice = runtime
        .handle(|state| {
            state
                .items(books)?
                .push(Key::from("a"), String::from("Emma"))
        })
        .expect("nothing is refused");
    assert_eq!(
        twice,
        Err(Error::Present {
            key: Key::from("a"),
            value: "alloc::string::String"
        })
    );
    assert_eq!(
        runtime.item(books, &Key::from("z")),
        Err(Error::Absent {
            key: Key::from("z"),
            value: "alloc::string::String"
        })
    );
    let absent = runtime
        .handle(|state| {
            state
                .items(books)
                .map(|mut items| items.get_mut(&Key::from("z")).is_none())
        })
        .expect("nothing is refused");
    assert_eq!(absent, Ok(true));
    let made =
        Runtime::new(|signals| signals.collection([(Key::from(1_u64), 1), (Key::from(1_u64), 2)]));
    assert!(matches!(
        made.state(),
        Err(Error::Present { value: "i32", .. })
    ));
    assert_eq!(
        runtime.flush().expect("nothing is refused").changes.len(),
        0
    );
}

/// A pane of the book under `d`, which the library may not have yet.
fn pane(view: &mut StateContext<'_, Library>) -> NodeElement {
    let books = view.state().books;
    let title = view
        .item(books, &Key::from("d"))
        .map_or_else(|_| String::from("none yet"), Clone::clone);
    NodeElement::new(Label).set(Text, title)
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
/// A view that reads an item not there yet runs again when it comes, and
/// then on each write of it.
#[test]
fn a_view_of_an_absent_item_runs_again_when_the_item_comes() {
    let mut runtime = Runtime::new(Library::new);
    runtime.mount((), pane).expect("nothing is refused");
    let books = runtime.state().books;
    runtime
        .handle(|state| {
            state
                .items(books)?
                .push(Key::from("d"), String::from("Lady Susan"))
        })
        .expect("nothing is refused")
        .expect("d is new");
    assert_eq!(runtime.flush().expect("nothing is refused").counts.ran, 1);
    runtime
        .handle(|state| -> Result<(), Error> {
            state
                .items(books)?
                .get_mut(&Key::from("d"))
                .expect("d is there")
                .push('!');
            Ok(())
        })
        .expect("nothing is refused")
        .expect("the collection is the runtime's");
    assert_eq!(runtime.flush().expect("nothing is refused").counts.ran, 1);
}
