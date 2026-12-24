// SPDX-License-Identifier: GPL-3.0-or-later

//! The document's page set: pages added, copied, moved and deleted; the
//! reorderings upstream offers for a feeder that scans one side, each a
//! permutation that puts fronts and backs together; and whether the
//! document changed since it was saved.

#[expect(
    dead_code,
    reason = "the pages the other test targets make, which this one does not need"
)]
mod common {
    pub(crate) mod pages;
}

use atomos_document_scanner_model::book::{Book, Every};
use atomos_document_scanner_model::page::Page;
use atomos_document_scanner_model::pixels::{Colour, Rotation};
use proptest::prelude::{prop, prop_assert, prop_assert_eq, proptest};

use common::pages::{page_of, pattern};

/// Page `number`: a page told apart from the others by its resolution.
fn numbered(number: u32) -> Page {
    page_of(&pattern(2, 1, Colour::Grey), number + 1)
}

/// A document of the pages `numbers`, saved.
fn book_of(numbers: &[u32]) -> Book {
    let mut book = Book::new();
    for number in numbers {
        book.append(numbered(*number));
    }
    book.saved(book.version());
    book
}

/// The numbers of `book`'s pages, in order.
fn numbers(book: &Book) -> Vec<u32> {
    book.pages()
        .iter()
        .map(|page| page.scan().resolution() - 1)
        .collect()
}

#[test]
fn a_new_document_has_no_pages_and_no_change() {
    let book = Book::new();
    assert!(book.is_empty());
    assert_eq!(book.len(), 0);
    assert!(!book.changed());
    assert_eq!(book.page(0), None);
    assert_eq!(book, Book::default());
}

#[test]
fn a_page_added_moved_and_deleted_changes_the_document() {
    let mut book = Book::new();
    book.append(numbered(0));
    assert!(book.changed());
    book.saved(book.version());
    assert!(!book.changed());
    book.append(numbered(1));
    book.append(numbered(2));
    assert_eq!(numbers(&book), [0, 1, 2]);
    assert_eq!(book.len(), 3);
    assert!(!book.is_empty());
    assert_eq!(book.page(1), Some(&numbered(1)));
    book.saved(book.version());
    book.move_page(0, 2);
    assert_eq!(numbers(&book), [1, 2, 0]);
    assert!(book.changed());
    book.saved(book.version());
    assert_eq!(book.delete(1), Some(numbered(2)));
    assert_eq!(numbers(&book), [1, 0]);
    assert!(book.changed());
    book.clear();
    assert!(book.is_empty());
    assert!(!book.changed(), "cleared, it is a new document");
}

#[test]
fn a_change_made_while_a_save_runs_is_still_a_change_after_it() {
    let mut book = book_of(&[0]);
    book.append(numbered(1));
    let saving = book.version();
    book.change(0, Page::rotate_right);
    book.saved(saving);
    assert!(book.changed(), "the turn came after the version saved");
    book.saved(book.version());
    assert!(!book.changed());
    // A save that ends after a later one does not undo it.
    book.saved(saving);
    assert!(!book.changed());
}

#[test]
fn an_index_out_of_the_set_changes_nothing() {
    let mut book = book_of(&[0, 1]);
    assert_eq!(book.delete(2), None);
    book.move_page(0, 2);
    book.move_page(2, 0);
    book.move_page(1, 1);
    assert!(book.page_mut(2).is_none());
    book.change(2, |_| panic!("no page is changed past the last"));
    assert_eq!(numbers(&book), [0, 1]);
    assert!(!book.changed());
}

#[test]
fn a_page_taken_to_change_changes_the_document() {
    let mut book = book_of(&[0, 1]);
    book.page_mut(1).expect("a page").rotate_right();
    assert!(book.changed());
    assert_eq!(book.page(1).map(Page::rotation), Some(Rotation::Right));
    let mut book = book_of(&[0, 1]);
    book.change(0, Page::rotate_left);
    assert!(book.changed());
    assert_eq!(book.page(0).map(Page::rotation), Some(Rotation::Left));
}

#[test]
fn fronts_and_backs_are_put_together_in_either_order_of_the_backs() {
    // Fronts 0, 1, 2, then their backs 10, 11, 12.
    let mut book = book_of(&[0, 1, 2, 10, 11, 12]);
    book.combine_sides();
    assert_eq!(numbers(&book), [0, 10, 1, 11, 2, 12]);
    assert!(book.changed());
    // The stack turned over: the backs come last first.
    let mut book = book_of(&[0, 1, 2, 12, 11, 10]);
    book.combine_sides_reverse();
    assert_eq!(numbers(&book), [0, 10, 1, 11, 2, 12]);
    assert!(book.changed());
    // One front more than backs.
    let mut book = book_of(&[0, 1, 2, 10, 11]);
    book.combine_sides();
    assert_eq!(numbers(&book), [0, 10, 1, 11, 2]);
    // A page or none: nothing to put together, and no change.
    for pages in [&[][..], &[0][..]] {
        let mut book = book_of(pages);
        book.combine_sides();
        book.combine_sides_reverse();
        book.reverse();
        assert_eq!(numbers(&book), pages);
        assert!(!book.changed());
    }
}

#[test]
fn the_order_reversed_is_a_change_where_there_are_two_pages() {
    let mut book = book_of(&[0, 1, 2]);
    book.reverse();
    assert_eq!(numbers(&book), [2, 1, 0]);
    assert!(book.changed());
}

#[test]
fn every_second_page_is_turned_upside_down_from_the_first_or_the_second() {
    let mut book = book_of(&[0, 1, 2]);
    book.flip_every_second(Every::Odd);
    let turns: Vec<Rotation> = book.pages().iter().map(Page::rotation).collect();
    assert_eq!(turns, [Rotation::Half, Rotation::Upright, Rotation::Half]);
    assert!(book.changed());
    let mut book = book_of(&[0, 1, 2]);
    book.flip_every_second(Every::Even);
    let turns: Vec<Rotation> = book.pages().iter().map(Page::rotation).collect();
    assert_eq!(
        turns,
        [Rotation::Upright, Rotation::Half, Rotation::Upright]
    );
    let mut book = book_of(&[0]);
    book.flip_every_second(Every::Even);
    assert!(!book.changed(), "no second page");
}

/// Whether `after` holds the pages of `before`, each once.
fn permutation(before: &[u32], after: &[u32]) -> bool {
    let mut before = before.to_vec();
    let mut after = after.to_vec();
    before.sort_unstable();
    after.sort_unstable();
    before == after
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn every_reordering_is_a_permutation_of_the_pages(
        count in 0..24_u32,
        reorderings in prop::collection::vec(0..4_u8, 1..6),
    ) {
        let pages: Vec<u32> = (0..count).collect();
        let mut book = book_of(&pages);
        for reordering in reorderings {
            match reordering {
                0 => book.combine_sides(),
                1 => book.combine_sides_reverse(),
                2 => book.reverse(),
                _ => book.move_page(0, usize::try_from(count).expect("a count").saturating_sub(1)),
            }
            prop_assert!(permutation(&pages, &numbers(&book)), "{:?}", numbers(&book));
        }
    }

    #[test]
    fn fronts_then_backs_put_together_alternate_front_and_back(
        fronts in 0..12_u32,
        backs_fewer in 0..2_u32,
    ) {
        // As many backs as fronts, or one fewer: the last sheet's back blank.
        let backs = fronts.saturating_sub(backs_fewer);
        let pages: Vec<u32> = (0..fronts).chain((0..backs).map(|back| 100 + back)).collect();
        let mut book = book_of(&pages);
        book.combine_sides();
        let combined = numbers(&book);
        let mut reversed = book_of(
            &(0..fronts).chain((0..backs).rev().map(|back| 100 + back)).collect::<Vec<u32>>(),
        );
        reversed.combine_sides_reverse();
        prop_assert_eq!(&numbers(&reversed), &combined);
        let expected: Vec<u32> = (0..fronts + backs)
            .map(|index| if index % 2 == 0 { index / 2 } else { 100 + index / 2 })
            .collect();
        prop_assert_eq!(combined, expected);
    }

    #[test]
    fn reversed_twice_a_document_is_as_it_was(count in 0..24_u32) {
        let pages: Vec<u32> = (0..count).collect();
        let mut book = book_of(&pages);
        book.reverse();
        book.reverse();
        prop_assert_eq!(numbers(&book), pages);
    }
}
