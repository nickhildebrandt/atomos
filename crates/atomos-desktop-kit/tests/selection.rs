// SPDX-License-Identifier: Apache-2.0

//! Selection and undoable deletion, on a headless display: a list's
//! selection -- each joined row's check in place of its delete button
//! while the list selects, the count that follows the items' `selected`
//! property, Select All, a change of the list recounted, nothing selected
//! as a selection starts or ends, a row's activation -- the items taken
//! out and put back where they were (decision 0267, "Selection" and
//! "Deletion with Undo"), and the Undo toast, which calls its undo once on
//! its button, its gone once without it, and shows its title as text (the
//! desktop's rulebook, R23.5: a destructive action that can be undone is an
//! Undo toast, not a confirmation).

#[path = "common/app.rs"]
mod app;
#[path = "common/line.rs"]
mod line;
#[path = "common/widgets.rs"]
mod widgets;

use std::cell::Cell;
use std::process::ExitCode;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::program::{self, Keyboard, Licence, Origin, Program, WindowState};
use atomos_desktop_kit::selection::{self, Selection};
use atomos_desktop_kit::toast;
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::wait::{drained, until_undrained};
use atomos_error::said;
use atomos_gettext::Message;

use app::{in_window, unwarned};
use item::Item;
use widgets::descendants;

/// The program the tests make an app of, whose start puts the kit's
/// stylesheet on the display.
static PROGRAM: Program = Program {
    identifier: "de.ts13.atomos.SelectionTest",
    name: "Selection Test",
    summary: "Tests the kit's selection and Undo toast",
    about: Label::new("_About Selection Test"),
    domain: "atomos-selection-test",
    stylesheet: "",
    licence: Licence::Apache20,
    origin: Origin {
        project: "libadwaita",
        version: "1.7",
        copyright: "Copyright The libadwaita Authors",
        authors: &["Alice Mikhaylenko"],
        licence: Licence::Lgpl21OrLater,
    },
    sources: &[],
    manual: "desktop/selection-test",
    preferences: None,
    close: program::CLOSE_WINDOW,
    keys: &[],
    keyboard: Keyboard::Application,
    window_state: WindowState::Settings,
    command_line: &line::LINE,
};

/// The Undo button's label, as an app gives it in its own words.
const UNDO: Label = Label::new("_Undo");

/// The Undo button's label as the button shows it: its own words, which
/// the tests' program does not translate.
const UNDO_SHOWN: &str = "_Undo";

/// A label's text as the tests' program says it: untranslated.
fn untranslated(message: Message) -> String {
    message.identifier.to_owned()
}

fn main() -> ExitCode {
    let tests = vec![
        Test::new(
            "a_joined_row_shows_its_check_in_place_of_its_delete_button_while_the_list_selects",
            rows_joined,
        ),
        Test::new(
            "the_count_follows_the_items_selected_property",
            count_followed,
        ),
        Test::new("select_all_selects_every_item_and_none", all_selected),
        Test::new("a_change_of_the_list_is_recounted", store_recounted),
        Test::new(
            "starting_and_ending_a_selection_unselects_every_item",
            selecting_unselects,
        ),
        Test::new(
            "an_activated_row_toggles_its_item_while_selecting_and_opens_it_otherwise",
            rows_activated,
        ),
        Test::new(
            "items_taken_out_are_put_back_where_they_were_unselected",
            taken_and_put_back,
        ),
        Test::new(
            "the_undo_toast_s_button_calls_undo_once_and_gone_never",
            toast_undone,
        ),
        Test::new(
            "the_undo_toast_dismissed_without_undo_calls_gone_once",
            toast_gone,
        ),
        Test::new("the_undo_toast_s_title_is_text", toast_text),
        Test::new(
            "an_undo_toast_outside_a_window_calls_gone_at_once",
            toast_windowless,
        ),
    ];
    Harness::new(tests)
        .run()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The item of the tests' lists: an object with a boolean `selected`
/// property, as every item of a list the kit's selection selects holds.
mod item {
    glib::wrapper! {
        /// An item of a list.
        pub struct Item(ObjectSubclass<imp::Item>);
    }

    impl Default for Item {
        fn default() -> Self {
            glib::Object::new()
        }
    }

    /// The item's subclass.
    mod imp {
        use std::cell::Cell;

        use glib::prelude::*;
        use glib::subclass::prelude::*;

        /// The item's subclass.
        #[derive(Debug, Default, glib::Properties)]
        #[properties(wrapper_type = super::Item)]
        pub struct Item {
            /// Whether the item is selected.
            #[property(get, set)]
            selected: Cell<bool>,
        }

        #[glib::object_subclass]
        impl ObjectSubclass for Item {
            const NAME: &'static str = "AtomosKitSelectionTestItem";
            type Type = super::Item;
        }

        #[glib::derived_properties]
        impl ObjectImpl for Item {}
    }
}

/// A list of `count` items, unselected, its rows joined to the selection
/// that follows it: each row a check and a delete button, as an app's row
/// holds them.
fn listed(count: usize) -> (Selection, gio::ListStore, gtk::ListBox) {
    let store = gio::ListStore::new::<Item>();
    for _ in 0..count {
        store.append(&Item::default());
    }
    let selection = Selection::default();
    let list = gtk::ListBox::new();
    list.bind_model(
        Some(&store),
        glib::clone!(
            #[strong]
            selection,
            move |item| {
                let check = gtk::CheckButton::new();
                let delete = gtk::Button::from_icon_name("edit-delete-symbolic");
                let content = gtk::Box::new(gtk::Orientation::Horizontal, 6);
                content.append(&check);
                content.append(&delete);
                selection.join(item, &check, &delete);
                gtk::ListBoxRow::builder().child(&content).build().upcast()
            }
        ),
    );
    selection.follow(&store);
    (selection, store, list)
}

/// Each row's check and delete button, in the list's order.
fn controls(list: &gtk::ListBox) -> Vec<(gtk::CheckButton, gtk::Button)> {
    let mut all = Vec::new();
    let mut child = list.first_child();
    while let Some(row) = child {
        child = row.next_sibling();
        let content = row
            .downcast_ref::<gtk::ListBoxRow>()
            .and_then(gtk::ListBoxRow::child)
            .unwrap_or_else(|| panic!("a row holds its content"));
        let check = content
            .first_child()
            .and_downcast::<gtk::CheckButton>()
            .unwrap_or_else(|| panic!("a row's check comes first"));
        let delete = content
            .last_child()
            .and_downcast::<gtk::Button>()
            .unwrap_or_else(|| panic!("a row's delete button comes last"));
        all.push((check, delete));
    }
    all
}

/// Whether each row's check and delete button are visible, in the list's
/// order.
fn faces_shown(list: &gtk::ListBox) -> Vec<(bool, bool)> {
    controls(list)
        .iter()
        .map(|(check, delete)| (check.is_visible(), delete.is_visible()))
        .collect()
}

/// The store's items.
fn stored(store: &gio::ListStore) -> Vec<Item> {
    store.iter::<Item>().flatten().collect()
}

/// Whether each item of the store is selected, in its order.
fn marks(store: &gio::ListStore) -> Vec<bool> {
    stored(store).iter().map(Item::selected).collect()
}

/// Decision 0267, "Selection": while the list selects, every row shows
/// its check in place of its delete button; otherwise its delete button.
fn rows_joined() {
    let (selection, _store, list) = listed(3);
    assert_eq!(faces_shown(&list), vec![(false, true); 3]);
    selection.set_selecting(true);
    assert_eq!(faces_shown(&list), vec![(true, false); 3]);
    selection.set_selecting(false);
    assert_eq!(faces_shown(&list), vec![(false, true); 3]);
    unwarned();
}

/// Decision 0267, "Selection": each item holds whether it is selected,
/// its row's check shows it and sets it, and the selection counts it,
/// whichever of the two changed -- the count the header's "N Selected"
/// shows.
fn count_followed() {
    let (selection, store, list) = listed(3);
    selection.set_selecting(true);
    let counted = Rc::new(Cell::new(0));
    selection.connect_count_notify(glib::clone!(
        #[strong]
        counted,
        move |_| counted.set(counted.get() + 1)
    ));
    let all = stored(&store);
    let rows = controls(&list);
    all[0].set_selected(true);
    assert!(rows[0].0.is_active(), "the check follows its item");
    assert_eq!(selection.count(), 1);
    rows[2].0.set_active(true);
    assert!(all[2].selected(), "the item follows its check");
    assert_eq!(selection.count(), 2);
    assert_eq!(
        selection::selected::<Item>(&store),
        vec![all[0].clone(), all[2].clone()]
    );
    assert_eq!(counted.get(), 2, "each change is notified once");
    unwarned();
}

/// Decision 0267, "Selection": Select All (Ctrl+A) selects every item and
/// the count is all of them; none selected, the count is nought.
fn all_selected() {
    let (selection, store, _list) = listed(4);
    selection.set_selecting(true);
    selection::select_all(&store, true);
    assert_eq!(marks(&store), vec![true; 4]);
    assert_eq!((selection.count(), selection.items()), (4, 4));
    assert_eq!(selection::selected::<Item>(&store), stored(&store));
    selection::select_all(&store, false);
    assert_eq!(marks(&store), vec![false; 4]);
    assert_eq!(selection.count(), 0);
    unwarned();
}

/// Decision 0267, "Selection": an item added or taken away -- by the
/// app, a deletion or its Undo -- is counted at once: how many items the
/// list has, and how many of them are selected.
fn store_recounted() {
    let (selection, store, _list) = listed(2);
    selection.set_selecting(true);
    assert_eq!((selection.count(), selection.items()), (0, 2));
    let added = Item::default();
    added.set_selected(true);
    store.append(&added);
    assert_eq!((selection.count(), selection.items()), (1, 3));
    store.remove(2);
    assert_eq!((selection.count(), selection.items()), (0, 2));
    store.remove_all();
    assert_eq!((selection.count(), selection.items()), (0, 0));
    unwarned();
}

/// Decision 0267, "Selection": a selection begins with nothing selected,
/// and leaves nothing selected as it ends -- Escape, the toggle, another
/// view, a deletion.
fn selecting_unselects() {
    let (selection, store, _list) = listed(3);
    selection::select_all(&store, true);
    assert_eq!(selection.count(), 3);
    selection.set_selecting(true);
    assert_eq!(marks(&store), vec![false; 3]);
    assert_eq!(selection.count(), 0);
    stored(&store)[1].set_selected(true);
    assert_eq!(selection.count(), 1);
    selection.set_selecting(false);
    assert_eq!(marks(&store), vec![false; 3]);
    assert_eq!(selection.count(), 0);
    unwarned();
}

/// Decision 0267, "Selection": activating a row opens its item, and while
/// the list selects toggles its check instead.
fn rows_activated() {
    let (selection, store, _list) = listed(2);
    let item = stored(&store)[0].clone();
    let opened = Cell::new(0);
    selection.activated(&item, || opened.set(opened.get() + 1));
    assert_eq!((opened.get(), item.selected()), (1, false));
    selection.set_selecting(true);
    selection.activated(&item, || opened.set(opened.get() + 1));
    assert_eq!((opened.get(), item.selected()), (1, true));
    assert_eq!(selection.count(), 1);
    selection.activated(&item, || opened.set(opened.get() + 1));
    assert_eq!((opened.get(), item.selected()), (1, false));
    assert_eq!(selection.count(), 0);
    unwarned();
}

/// Decision 0267, "Deletion with Undo": the items deleted go at once,
/// each with the place it had, and their Undo puts them back there,
/// unselected; where the list has become shorter since, at its end. An
/// item the list does not hold is not taken.
fn taken_and_put_back() {
    let (selection, store, _list) = listed(5);
    selection.set_selecting(true);
    let all = stored(&store);
    all[1].set_selected(true);
    all[3].set_selected(true);
    let elsewhere = Item::default();
    let taken = selection::take_out(&store, &[all[3].clone(), elsewhere, all[1].clone()]);
    assert_eq!(taken, vec![(1, all[1].clone()), (3, all[3].clone())]);
    assert_eq!(
        stored(&store),
        vec![all[0].clone(), all[2].clone(), all[4].clone()]
    );
    assert_eq!(selection.items(), 3);
    selection::put_back(&store, &taken);
    assert_eq!(stored(&store), all);
    assert_eq!(marks(&store), vec![false; 5]);
    assert_eq!((selection.count(), selection.items()), (0, 5));
    // Put back into a list that lost items meanwhile: at its end.
    let last = selection::take_out(&store, &[all[4].clone()]);
    store.remove_all();
    selection::put_back(&store, &last);
    assert_eq!(stored(&store), vec![all[4].clone()]);
    unwarned();
}

/// A window whose content is a toast overlay at its root, as every
/// window of the desktop has it (R23.1), and the widget inside it a view
/// would hand the toast.
fn toasting_window() -> (adw::ApplicationWindow, gtk::Label) {
    let view = gtk::Label::new(Some("A list"));
    let overlay = adw::ToastOverlay::new();
    overlay.set_child(Some(&view));
    let window = in_window(&PROGRAM, &overlay, 360, 294);
    (window, view)
}

/// The Undo button of the toast `window` shows, as a person sees it.
fn undo_button(window: &adw::ApplicationWindow) -> Option<gtk::Button> {
    descendants(window.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| button.label().as_deref() == Some(UNDO_SHOWN))
}

/// A counter the toast's two ends add to: how often each was called.
fn counter() -> (Rc<Cell<u32>>, impl Fn() + 'static) {
    let count = Rc::new(Cell::new(0));
    let add = glib::clone!(
        #[strong]
        count,
        move || count.set(count.get() + 1)
    );
    (count, add)
}

/// Whether `toast` was dismissed, followed from now on.
fn dismissal(toast: &adw::Toast) -> Rc<Cell<bool>> {
    let dismissed = Rc::new(Cell::new(false));
    toast.connect_dismissed(glib::clone!(
        #[strong]
        dismissed,
        move |_| dismissed.set(true)
    ));
    dismissed
}

/// R23.5, Results, and decision 0267, "Deletion with Undo": the toast of
/// items deleted offers the app's Undo, and its button -- as a person
/// clicks it -- calls the undo once and ends the toast, which then calls
/// nothing more.
fn toast_undone() {
    let (window, view) = toasting_window();
    let (undone, undo) = counter();
    let (gone, went) = counter();
    let toast = toast::undoable(&view, "2 alarms deleted", UNDO, untranslated, undo, went)
        .unwrap_or_else(|| panic!("the window has a toast overlay"));
    assert_eq!(toast.button_label().as_deref(), Some(UNDO_SHOWN));
    let dismissed = dismissal(&toast);
    until_undrained("the toast shows its Undo", || {
        undo_button(&window).is_some()
    });
    undo_button(&window)
        .unwrap_or_else(|| panic!("the toast shows its Undo"))
        .emit_clicked();
    until_undrained("the toast ends", || dismissed.get());
    drained();
    assert_eq!((undone.get(), gone.get()), (1, 0));
    window.destroy();
    unwarned();
}

/// R23.5, Results: a toast that ends without its Undo -- dismissed, as
/// its time out and a newer toast dismiss it -- calls its gone once, and
/// its undo never.
fn toast_gone() {
    let (window, view) = toasting_window();
    let (undone, undo) = counter();
    let (gone, went) = counter();
    let toast = toast::undoable(&view, "1 timer deleted", UNDO, untranslated, undo, went)
        .unwrap_or_else(|| panic!("the window has a toast overlay"));
    toast.dismiss();
    until_undrained("the toast gone", || gone.get() == 1);
    drained();
    assert_eq!((undone.get(), gone.get()), (0, 1));
    window.destroy();
    unwarned();
}

/// R23.5 and the kit's toasts: the title is text, never markup -- a name
/// or a translation with an `&` or a `<` in it is shown as it is.
fn toast_text() {
    let (window, view) = toasting_window();
    let (_undone, undo) = counter();
    let (_gone, went) = counter();
    let title = "Tom & Jerry <deleted>";
    let toast = toast::undoable(&view, title, UNDO, untranslated, undo, went)
        .unwrap_or_else(|| panic!("the window has a toast overlay"));
    assert_eq!(
        (toast.title().as_deref(), toast.uses_markup()),
        (Some(title), false)
    );
    until_undrained("the title drawn as it is", || {
        descendants(window.upcast_ref())
            .into_iter()
            .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
            .any(|label| label.text() == title)
    });
    window.destroy();
    unwarned();
}

/// R23.5, Results: where no window can show the toast -- a view outside
/// a window -- what was deleted is gone at once, as no toast can offer
/// Undo.
fn toast_windowless() {
    let view = gtk::Label::new(Some("A list"));
    let (undone, undo) = counter();
    let (gone, went) = counter();
    let toast = toast::undoable(&view, "1 stopwatch deleted", UNDO, untranslated, undo, went);
    assert_eq!(toast, None);
    assert_eq!((undone.get(), gone.get()), (0, 1));
    unwarned();
}
