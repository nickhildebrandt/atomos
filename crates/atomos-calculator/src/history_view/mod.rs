// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-history.vala`; ported to Rust, the tape above the
//! display become the kit's utility pane beside the keys, with a search.
//!
//! The history pane beside the keys: a window's calculations, newest
//! first, each a row that inserts its answer at the display's cursor, and
//! a search over them (GNOME Calculator's `HistoryView`,
//! `src/math-history.vala`, the tape above the display).
//!
//! A row is used by a click, Enter or Space, through the window's
//! `win.insert-answer`; its menu opens on a secondary click, a long press,
//! the Menu key and Shift+F10. Typing while the pane has the focus searches
//! it (`key-capture-widget`), and Escape ends the search. Once the history
//! holds more than a screenful the search bar shows by itself and stays:
//! Escape then clears the query, and the bar shows without taking the
//! focus (R23.4). Ctrl+F is upstream's Factorize, and a search toggle
//! beside the history's own would cut the mode's title in the header. The
//! rows, the search's results and the page shown are the window's
//! [`History`]'s; the pane binds them.

mod imp;

use atomos_calculator_model::form::{self, Shown};
use atomos_calculator_model::history::Calculation;
use gtk::gdk::{Key, ModifierType};
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::history::History;
use crate::history_entry::HistoryEntry;
use crate::history_item::HistoryItem;

/// The left-to-right mark upstream puts before a tooltip, so that an
/// equation reads left to right in a right-to-left language.
const LEFT_TO_RIGHT: &str = "\u{200e}";

glib::wrapper! {
    /// The history pane.
    pub struct HistoryView(ObjectSubclass<imp::HistoryView>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl HistoryView {
    /// Shows a window's history: the calculations its search keeps, in a
    /// selection the keys move, the page it derives, and the search bar
    /// it shows once it is searched; the search entry's text is its query.
    pub fn attach(&self, history: &History) {
        let imp = self.imp();
        let selection = gtk::SingleSelection::builder()
            .model(&history.found())
            .autoselect(false)
            .can_unselect(true)
            .build();
        imp.list.set_model(Some(&selection));
        history
            .bind_property("page", &*imp.pages, "visible-child-name")
            .sync_create()
            .build();
        history.connect_searchable_notify(glib::clone!(
            #[weak(rename_to = view)]
            self,
            move |history| view.show_search(history.searchable())
        ));
        // Escape, the entry's `stop-search`, is answered before the search
        // bar's own handler, which hides the bar and clears the query: the
        // bar, which connects to the entry it is given, is given it anew
        // after this handler. Beyond a screenful the bar stays, and Escape
        // only clears the query.
        imp.search_bar.set_child(None::<&gtk::Widget>);
        imp.search_entry.connect_stop_search(glib::clone!(
            #[weak]
            history,
            move |entry| {
                if history.searchable() {
                    entry.set_text("");
                    entry.stop_signal_emission_by_name("stop-search");
                }
            }
        ));
        imp.search_bar.set_child(Some(&*imp.search_entry));
        imp.search_entry
            .bind_property("text", history, "query")
            .sync_create()
            .build();
        self.show_search(history.searchable());
    }

    /// Shows or hides the search bar, and leaves the window's focus where
    /// it was: GTK's search bar, shown, gives its entry the focus, which
    /// would take what is typed from the display.
    fn show_search(&self, shown: bool) {
        let root = self.root();
        let focus = root.as_ref().and_then(gtk::prelude::RootExt::focus);
        self.imp().search_bar.set_search_mode(shown);
        if let Some(root) = root {
            root.set_focus(focus.as_ref());
        }
    }

    /// The item of the row that has the window's focus, where one has.
    #[must_use]
    pub fn focused(&self) -> Option<HistoryItem> {
        self.focused_row()?.1.item()
    }

    /// The row that has the window's focus, where one has: the list's
    /// child the focus is in, and the entry it shows.
    fn focused_row(&self) -> Option<(gtk::Widget, HistoryEntry)> {
        let list = self.imp().list.upcast_ref::<gtk::Widget>().clone();
        let focus = self.root()?.focus()?;
        let row = std::iter::successors(Some(focus), gtk::Widget::parent)
            .find(|widget| widget.parent().as_ref() == Some(&list))?;
        let entry = row.first_child().and_downcast::<HistoryEntry>()?;
        Some((row, entry))
    }

    /// Uses the row at `position` of the list, as a click, Enter or Space
    /// does: its answer goes in at the display's cursor as a calculation
    /// takes it back ([`form::insertable`]), through the window's action,
    /// which closes an overlaid pane.
    fn activated(&self, position: u32) {
        let item = self
            .imp()
            .list
            .model()
            .and_then(|model| model.item(position))
            .and_downcast::<HistoryItem>();
        if let Some(item) = item {
            // A pane in no window has no action to run, and chooses nothing.
            let answer = form::insertable(&item.answer(), item.form());
            let _ = self.activate_action("win.insert-answer", Some(&answer.to_variant()));
        }
    }

    /// The list's own keys, before its rows take them: Space activates the
    /// focused row, as Enter does, and the Menu key and Shift+F10 open its
    /// menu.
    fn list_key(&self, key: Key, modifiers: ModifierType) -> glib::Propagation {
        let menu = key == Key::Menu || (key == Key::F10 && modifiers == ModifierType::SHIFT_MASK);
        let space = key == Key::space && modifiers.is_empty();
        let Some((row, entry)) = self.focused_row().filter(|_| menu || space) else {
            return glib::Propagation::Proceed;
        };
        if menu {
            entry.show_menu(None);
        } else {
            row.activate();
        }
        glib::Propagation::Stop
    }
}

/// Makes a row of the list: a [`HistoryEntry`] bound to the list item's
/// calculation, its tooltip and the item's accessible name the whole
/// calculation, `equation = answer`, or `equation \u{2248} answer` where the
/// answer is marked approximate.
fn set_up(list_item: &glib::Object) {
    let entry = HistoryEntry::default();
    list_item.set_property("child", &entry);
    let item = gtk::PropertyExpression::new(
        gtk::ListItem::static_type(),
        None::<&gtk::Expression>,
        "item",
    );
    item.bind(&entry, "item", Some(list_item));
    let line = gtk::ClosureExpression::new::<String>(
        [
            item.chain_property::<HistoryItem>("equation"),
            item.chain_property::<HistoryItem>("answer"),
            item.chain_property::<HistoryItem>("approximate"),
        ],
        glib::closure_local!(|_: Option<glib::Object>,
                              equation: &str,
                              answer: &str,
                              approximate: bool| {
            let shown = Shown {
                text: answer.to_owned(),
                approximate,
                ..Shown::default()
            };
            Calculation::new(equation, shown, None).to_string()
        }),
    );
    line.bind(list_item, "accessible-label", Some(list_item));
    let tooltip = gtk::ClosureExpression::new::<String>(
        [line],
        glib::closure_local!(|_: Option<glib::Object>, line: &str| format!(
            "{LEFT_TO_RIGHT}{line}"
        )),
    );
    tooltip.bind(&entry, "tooltip-text", Some(list_item));
}
