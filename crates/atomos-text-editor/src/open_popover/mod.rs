// SPDX-License-Identifier: GPL-3.0-or-later

//! The open popover: the recent documents, searched as a person types, and
//! the button that opens a file (GNOME Text Editor 51.0's
//! `EditorOpenPopover`, `src/editor-open-popover.c`, with its
//! `EditorSearchModel`, `src/editor-search-model.c`).
//!
//! The popover lists the session's recent documents (its `model`, which the
//! session keeps in its order). A search ranks them as the model crate
//! ranks entries ([`fuzzy::ranked`]): those that match, best first, those
//! of one score in the session's order. The ranked documents are set into
//! one list store in a single change, as upstream's search model does
//! rather than a sorted and filtered model (#713): the ranking is the
//! model's decision, whole, and a list view rebinds only the rows it shows.
//!
//! Upstream said "No Recent Documents" where a search matched nothing,
//! though there were recent documents; here that is "No Results Found". The
//! search's matches are highlighted in each row. Choosing a document emits
//! `recent-activated` for the window to open it; Down moves from the
//! search into the list, Up from the list's first row back to the search,
//! and Enter in the search chooses the best match.

mod imp;

use atomos_text_editor_model::fuzzy::{self, LONGEST_KEYWORD, Search, casefold};
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::messages::Message;
use crate::recent::Recent;
use crate::recent_row::RecentRow;

/// The state shown where a search matches no recent document (new in the
/// port: upstream said "No Recent Documents").
pub const NO_RESULTS: Message = Message::new("No Results Found");

/// The messages of this module's interface that upstream's has not, for
/// the translation template.
#[must_use]
pub(crate) fn messages() -> Vec<Message> {
    vec![NO_RESULTS]
}

glib::wrapper! {
    /// The open popover.
    pub struct OpenPopover(ObjectSubclass<imp::OpenPopover>)
        @extends gtk::Popover, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Native, gtk::ShortcutManager;
}

impl Default for OpenPopover {
    fn default() -> Self {
        Self::new()
    }
}

impl OpenPopover {
    /// An open popover without documents; the window sets its `model`.
    #[must_use]
    pub fn new() -> Self {
        glib::Object::new()
    }

    /// Connects `f` to a person choosing a recent document.
    pub fn connect_recent_activated<F: Fn(&Self, &Recent) + 'static>(
        &self,
        f: F,
    ) -> glib::SignalHandlerId {
        self.connect_closure(
            "recent-activated",
            false,
            glib::closure_local!(move |popover: &Self, recent: &Recent| f(popover, recent)),
        )
    }

    /// Joins the list to its documents and the search to the list.
    fn set_up(&self) {
        let imp = self.imp();
        let factory = gtk::SignalListItemFactory::new();
        factory.connect_setup(glib::clone!(
            #[weak(rename_to = popover)]
            self,
            move |_, object| {
                if let Some(list_item) = object.downcast_ref::<gtk::ListItem>() {
                    popover.set_up_row(list_item);
                }
            }
        ));
        imp.list_view.set_factory(Some(&factory));
        imp.list_view
            .set_model(Some(&gtk::NoSelection::new(Some(imp.shown.clone()))));
        imp.list_view.connect_activate(glib::clone!(
            #[weak(rename_to = popover)]
            self,
            move |_, position| {
                if let Some(recent) = popover.imp().shown.item(position).and_downcast::<Recent>() {
                    popover.activated(&recent);
                }
            }
        ));
        imp.shown.connect_items_changed(glib::clone!(
            #[weak(rename_to = popover)]
            self,
            move |_, _, _, _| popover.update_state()
        ));
        imp.search_entry.connect_changed(glib::clone!(
            #[weak(rename_to = popover)]
            self,
            move |_| popover.rank()
        ));
        imp.search_entry.connect_activate(glib::clone!(
            #[weak(rename_to = popover)]
            self,
            move |_| {
                if let Some(best) = popover.imp().shown.item(0).and_downcast::<Recent>() {
                    popover.activated(&best);
                }
            }
        ));
        imp.search_entry.connect_stop_search(glib::clone!(
            #[weak(rename_to = popover)]
            self,
            move |_| popover.popdown()
        ));
        let keys = gtk::EventControllerKey::new();
        keys.set_propagation_phase(gtk::PropagationPhase::Capture);
        keys.connect_key_pressed(glib::clone!(
            #[weak(rename_to = popover)]
            self,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |_, key, _, _| {
                if matches!(key, gtk::gdk::Key::Down | gtk::gdk::Key::KP_Down)
                    && popover.enter_list()
                {
                    glib::Propagation::Stop
                } else {
                    glib::Propagation::Proceed
                }
            }
        ));
        imp.search_entry.add_controller(keys);
        self.connect_show(Self::reset);
        self.update_state();
    }

    /// Makes a row for `list_item`, bound to its item and to the search.
    fn set_up_row(&self, list_item: &gtk::ListItem) {
        let row = RecentRow::new();
        row.set_list_item(Some(list_item));
        // Weakly: the row is the list item's child, and a strong reference
        // to the list item from its child's binding would keep both.
        let item = list_item.property_expression_weak("item");
        item.bind(&row, "item", gtk::Widget::NONE);
        item.chain_property::<Recent>("title").bind(
            list_item,
            "accessible-label",
            gtk::Widget::NONE,
        );
        item.chain_property::<Recent>("directory").bind(
            list_item,
            "accessible-description",
            gtk::Widget::NONE,
        );
        self.bind_property("query", &row, "query")
            .sync_create()
            .build();
        list_item.set_child(Some(&row));
    }

    /// Follows `model`, ranking the list again whenever it changes.
    fn follow_model(&self, model: &gio::ListModel) -> glib::SignalHandlerId {
        model.connect_items_changed(glib::clone!(
            #[weak(rename_to = popover)]
            self,
            move |_, _, _, _| popover.rank()
        ))
    }

    /// Ranks the model's documents by the search and shows those that
    /// match, in one change, and only where the list differs.
    fn rank(&self) {
        let imp = self.imp();
        let text = imp.search_entry.text();
        let search = Search::new(&text);
        let recents = self.recents();
        // Without a search every document is shown in its order, and no
        // keyword is folded.
        let ranked = match &search {
            None => recents,
            Some(search) => {
                let keywords: Vec<fuzzy::Keywords> = recents.iter().map(Recent::keywords).collect();
                fuzzy::ranked(recents.iter().cloned().zip(keywords.iter()), Some(search))
            }
        };
        let shown: Vec<Recent> = (0..imp.shown.n_items())
            .filter_map(|position| imp.shown.item(position).and_downcast())
            .collect();
        let query = if text.len() > LONGEST_KEYWORD {
            String::new()
        } else {
            casefold(&text)
        };
        if *imp.query.borrow() != query {
            imp.query.replace(query);
            self.notify_query();
        }
        if shown != ranked {
            imp.shown.splice(0, imp.shown.n_items(), &ranked);
        }
        self.update_state();
    }

    /// The model's documents, in its order.
    fn recents(&self) -> Vec<Recent> {
        let model = self.imp().model.borrow();
        let Some(model) = model.as_ref() else {
            return Vec::new();
        };
        (0..model.n_items())
            .filter_map(|position| model.item(position).and_downcast())
            .collect()
    }

    /// Shows the list, or why it is empty: no recent documents, or none
    /// that matches the search; the search can be typed into only where
    /// there are documents.
    //
    // A mirror function (R4.5): the model is any `gio::ListModel`, whose
    // interface has no `n-items` property a binding could follow.
    fn update_state(&self) {
        let imp = self.imp();
        let documents = imp.model.borrow().as_ref().map_or(0, ListModelExt::n_items);
        let child = match (documents, imp.shown.n_items()) {
            (0, _) => "empty",
            (_, 0) => "no-results",
            _ => "recent",
        };
        if imp.stack.visible_child_name().as_deref() != Some(child) {
            imp.stack.set_visible_child_name(child);
        }
        imp.search_entry.set_sensitive(documents > 0);
    }

    /// The popover opens: scrolled to the top, the search empty and
    /// focused, and every age said anew, for time has passed (upstream's
    /// `show`).
    fn reset(&self) {
        let imp = self.imp();
        imp.recent.vadjustment().set_value(0.0);
        imp.search_entry.set_text("");
        if imp.shown.n_items() > 0 {
            imp.list_view.scroll_to(0, gtk::ListScrollFlags::NONE, None);
        }
        for recent in self.recents() {
            recent.notify_age();
        }
        imp.search_entry.grab_focus();
    }

    /// A person chose `recent`: the search is emptied, the window told, and
    /// the popover closed.
    fn activated(&self, recent: &Recent) {
        self.imp().search_entry.set_text("");
        self.emit_by_name::<()>("recent-activated", &[recent]);
        self.popdown();
    }

    /// Moves the focus from the search to the list's first row, where the
    /// list has one; whether it moved. The list view focuses a row on
    /// `scroll_to` only while it holds the focus already, so the list is
    /// given the focus after (upstream left that to the entry's own Down
    /// failing to move and passing the focus on).
    fn enter_list(&self) -> bool {
        let imp = self.imp();
        if imp.shown.n_items() == 0 {
            return false;
        }
        imp.list_view.scroll_to(
            0,
            gtk::ListScrollFlags::FOCUS | gtk::ListScrollFlags::SELECT,
            None,
        );
        imp.list_view.grab_focus()
    }

    /// Moves the focus up one row, and from the first row to the search.
    fn move_up(&self) {
        let imp = self.imp();
        let Some(focus) = self.root().and_then(|root| root.focus()) else {
            return;
        };
        let Some(position) = focused_row(&focus).and_then(|row| row.position()) else {
            return;
        };
        if position == 0 {
            imp.search_entry.grab_focus();
        } else {
            imp.list_view
                .scroll_to(position - 1, gtk::ListScrollFlags::FOCUS, None);
        }
    }
}

/// The row that `focus` is, is inside, or holds: the focus rests on the
/// list's own widget for a row, which holds it. A widget is its own
/// ancestor to `gtk_widget_get_ancestor`, so the first look finds the row
/// itself as well.
fn focused_row(focus: &gtk::Widget) -> Option<RecentRow> {
    if let Some(row) = focus.ancestor(RecentRow::static_type()).and_downcast() {
        return Some(row);
    }
    let mut child = focus.first_child();
    while let Some(widget) = child {
        if let Some(row) = widget.downcast_ref::<RecentRow>() {
            return Some(row.clone());
        }
        child = widget.next_sibling();
    }
    None
}
