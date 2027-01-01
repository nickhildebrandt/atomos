// SPDX-License-Identifier: GPL-3.0-or-later

//! A tab of Files's window: the place it shows with its own history and
//! search, the banners over it, and its items in the grid or the list, or
//! the page that says why there are none (GNOME Files 52.alpha's
//! `NautilusWindowSlot` with its `NautilusFilesView`,
//! `src/nautilus-window-slot.c` and `src/nautilus-files-view.c`).
//!
//! What the person does to the items -- open them, their context menu, an
//! operation -- is the window's ([`crate::window`]), which acts on its
//! selected tab; a tab finds its window as the window it lies in, so that a
//! tab moved into another window works there. A tab that is not selected
//! keeps its place, its items and its selection, and is read again as its
//! folder changes, as upstream's slots are; it never takes the keyboard.

mod imp;

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::motion::{self, Reload};
use atomos_desktop_kit::operations::DELAY;
use atomos_files_model::location::Location;
use atomos_system_clock::SystemClock;

use crate::browser::{Browser, State};
use crate::item::Item;
use crate::messages::{self, filled, translated};
use crate::settings::{SortColumn, View, keys};
use crate::thumbnails::Queue;
use crate::window::Window;

/// The name of the key controller that opens the location entry on `/`
/// and `~` typed in a view.
pub const TYPED_KEYS: &str = "typed-keys";

/// The name of the page that says why a place shows no items, in the
/// template's stack of pages.
const EMPTY_PAGE: &str = "empty";

glib::wrapper! {
    /// A tab of Files's window.
    pub struct Slot(ObjectSubclass<imp::Slot>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl Slot {
    /// A tab of the person's home folder's files, its views following
    /// `settings`, its thumbnails asked of `thumbnails`, its trash's other
    /// file systems found by `mount_table`, its dates written by `clock`; it
    /// shows nothing until it is sent somewhere ([`Browser::go`],
    /// [`Browser::resume`]).
    #[must_use]
    pub fn new(
        settings: &gio::Settings,
        thumbnails: &Queue,
        mount_table: &Path,
        clock: SystemClock,
    ) -> Self {
        let slot: Self = glib::Object::builder()
            .property("settings", settings)
            .property(
                "browser",
                Browser::new(&glib::home_dir(), mount_table, clock),
            )
            .build();
        slot.set_thumbnails(thumbnails);
        slot
    }

    /// Asks the thumbnails of its items of `thumbnails` from now on: the
    /// queue of the window it lies in.
    pub(crate) fn set_thumbnails(&self, thumbnails: &Queue) {
        self.imp().thumbnails.replace(thumbnails.clone());
    }

    /// Builds what the template cannot: the pages' motion, the views over
    /// the browser's items, the bindings and the keys.
    fn made(&self) {
        let imp = self.imp();
        let browser = self.browser();
        let settings = self.settings();
        // The grid, the list and the pages that say why there are no items
        // are states of one view: they crossfade.
        motion::content(&imp.pages);
        imp.selection.0.set_model(Some(&browser.items()));
        imp.grid.set_model(Some(&imp.selection.0));
        imp.list.set_model(Some(&imp.selection.0));
        self.keeps_chosen();
        browser.set_show_hidden(settings.boolean(keys::SHOW_HIDDEN));
        browser.set_sort(SortColumn::of(&settings), settings.boolean(keys::REVERSED));
        self.bound();
        self.activations();
        self.view_keys();
        self.menus();
        self.typed();
        self.viewed(View::of(&settings));
    }

    /// The window it lies in; none while it lies in none.
    #[must_use]
    pub fn window(&self) -> Option<Window> {
        self.root().and_downcast::<Window>()
    }

    /// Whether it is the tab its window shows.
    fn shown(&self) -> bool {
        self.window()
            .and_then(|window| window.slot())
            .is_some_and(|slot| slot == *self)
    }

    /// Binds its parts to the browser's properties.
    fn bound(&self) {
        let imp = self.imp();
        let browser = self.browser();
        // The banner says what the place shown leaves out, in the browser's
        // words, over its items; the page of a search without results says
        // it in the banner's place.
        browser
            .bind_property("incompleteness", &*imp.incomplete_banner, "title")
            .sync_create()
            .build();
        browser.connect_incompleteness_notify(glib::clone!(
            #[weak(rename_to = slot)]
            self,
            move |browser| {
                if browser.state() == State::NoResults {
                    slot.paged();
                }
            }
        ));
        browser.connect_incomplete_notify(glib::clone!(
            #[weak(rename_to = slot)]
            self,
            move |_| slot.bannered()
        ));
        browser.connect_state_notify(glib::clone!(
            #[weak(rename_to = slot)]
            self,
            move |_| slot.paged()
        ));
        browser.connect_title_notify(glib::clone!(
            #[weak(rename_to = slot)]
            self,
            move |_| slot.placed()
        ));
        // Another place's items are the same view with new data: they fade
        // in as they arrive, the place left staying whole while the new one
        // is read. Every change of place names the place anew -- going to
        // it, back, forward or up -- and a read of the same place again or
        // a search does not.
        let moved = Rc::new(Cell::new(false));
        browser.connect_title_notify({
            let moved = Rc::clone(&moved);
            move |_| moved.set(true)
        });
        let reload = Reload::new(&*imp.pages);
        browser.connect_state_notify(move |browser| {
            if moved.get() && browser.state() != State::Loading {
                moved.set(false);
                reload.play();
            }
        });
        browser.items().connect_items_changed(glib::clone!(
            #[weak(rename_to = slot)]
            self,
            move |items, position, _, added| slot.thumbnailed(items, position, added)
        ));
        self.placed();
        self.paged();
    }

    /// Shows the banner of what the place leaves out over its items: not
    /// over the page of a search without results, which says it.
    fn bannered(&self) {
        let browser = self.browser();
        self.imp()
            .incomplete_banner
            .set_revealed(browser.incomplete() && browser.state() != State::NoResults);
    }

    /// Shows the list's location column where it lists files of many
    /// folders, unless the window is narrow.
    fn placed(&self) {
        let imp = self.imp();
        let browser = self.browser();
        imp.location_column.set_visible(
            (!matches!(browser.place(), Location::Folder(_)) || !browser.query().is_empty())
                && !self.narrow(),
        );
    }

    /// Whether the window it lies in is narrow.
    fn narrow(&self) -> bool {
        self.window().is_some_and(|window| window.narrow())
    }

    /// Shows the items in the view chosen, or the page that says why there
    /// are none; a read is shown as loading only past a second (R22.11).
    fn paged(&self) {
        let imp = self.imp();
        if let Some(source) = imp.loading.take() {
            source.remove();
        }
        let browser = self.browser();
        let view = View::of(&self.settings());
        // The page shown that holds the keyboard hands it to the page shown
        // in its place: an item come to an empty folder, the last gone.
        let kept = self.holds_keyboard();
        match browser.state() {
            State::Loading => {
                let source = glib::timeout_add_local_once(
                    DELAY,
                    glib::clone!(
                        #[weak(rename_to = slot)]
                        self,
                        move || {
                            slot.imp().loading.replace(None);
                            slot.loaded();
                        }
                    ),
                );
                imp.loading.replace(Some(source));
            }
            State::Items => {
                imp.pages.set_visible_child_name(view_page(view));
                self.keyboard_handed(kept);
            }
            State::Empty | State::NoResults | State::Failed => {
                let (icon, title, description) = self.emptiness(browser.state());
                imp.empty_page.set_icon_name(Some(icon));
                imp.empty_page.set_title(&title);
                imp.empty_page.set_description(description.as_deref());
                imp.pages.set_visible_child_name(EMPTY_PAGE);
                self.keyboard_handed(kept);
            }
        }
        self.bannered();
        self.placed();
    }

    /// Shows the loading page, where the read still runs a second after it
    /// began; what it found so far stays shown where it found anything.
    fn loaded(&self) {
        let imp = self.imp();
        let browser = self.browser();
        // The timeout is removed at every change of state: it fires only
        // while the read still runs.
        if browser.items().n_items() > 0 {
            imp.pages
                .set_visible_child_name(view_page(View::of(&self.settings())));
            return;
        }
        let searching = !browser.query().is_empty();
        imp.loading_page.set_title(&translated(if searching {
            messages::SEARCHING
        } else {
            messages::LOADING
        }));
        imp.pages.set_visible_child_name("loading");
    }

    /// What the page of a place without items shows: its icon, its
    /// title and what to do. A search that left something out says what,
    /// never that it found nothing.
    fn emptiness(&self, state: State) -> (&'static str, String, Option<String>) {
        let browser = self.browser();
        match (state, browser.place()) {
            (State::NoResults, _) => {
                let mut gaps = browser.gaps().into_iter();
                let title = gaps
                    .next()
                    .unwrap_or_else(|| translated(atomos_desktop_kit::translation::NO_RESULTS));
                let rest: Vec<String> = gaps.collect();
                ("edit-find-symbolic", title, markup(&rest))
            }
            (State::Failed, _) => (
                "dialog-error-symbolic",
                filled(messages::UNABLE_TO_ACCESS, &[&browser.title()]),
                markup(&[browser.failure()]),
            ),
            (_, Location::Trash) => (
                "user-trash-symbolic",
                translated(messages::TRASH_EMPTY),
                None,
            ),
            (_, Location::Starred) => ("starred-symbolic", translated(messages::NO_STARRED), None),
            (_, Location::Recent) => (
                "document-open-recent-symbolic",
                translated(messages::NO_RECENT),
                None,
            ),
            (_, Location::Folder(_)) => {
                ("folder-symbolic", translated(messages::FOLDER_EMPTY), None)
            }
        }
    }

    /// Shows the items in `view`.
    pub(crate) fn viewed(&self, view: View) {
        if self.browser().state() == State::Items {
            self.imp().pages.set_visible_child_name(view_page(view));
        }
    }

    /// Shows the list's columns, or folds them into the line under each
    /// name where the window is `narrow`.
    pub(crate) fn columned(&self, narrow: bool) {
        let imp = self.imp();
        imp.size_column.set_visible(!narrow);
        imp.modified_column.set_visible(!narrow);
        self.placed();
    }

    /// Opens what a view's item activated is: a folder in the tab, a file
    /// with its app.
    fn activations(&self) {
        let imp = self.imp();
        imp.grid.connect_activate(glib::clone!(
            #[weak(rename_to = slot)]
            self,
            move |_, position| slot.activated(position)
        ));
        imp.list.connect_activate(glib::clone!(
            #[weak(rename_to = slot)]
            self,
            move |_, position| slot.activated(position)
        ));
    }

    /// The views' own keys (`keys::VIEW_KEYS`): where the focus is in the
    /// grid or the list, as upstream binds them to its view. They are bound
    /// on the host of the context menus around the views, as upstream's
    /// view is both: GTK shows an item's key in a menu from the keys bound
    /// on the menu's holder and the widgets around it
    /// (`gtkshortcutcontroller.c`, `gtk_action_muxer_set_primary_accel`).
    fn view_keys(&self) {
        let controller = gtk::ShortcutController::new();
        for (key, action) in crate::keys::VIEW_KEYS {
            controller.add_shortcut(gtk::Shortcut::new(
                gtk::ShortcutTrigger::parse_string(key),
                Some(gtk::NamedAction::new(action)),
            ));
        }
        self.imp().menu_host.add_controller(controller);
    }

    /// Opens the item at `position` of the views.
    fn activated(&self, position: u32) {
        if let (Some(item), Some(window)) = (
            self.browser().items().item(position).and_downcast::<Item>(),
            self.window(),
        ) {
            window.open(&[item]);
        }
    }

    /// The context menus, on a secondary click: the selection's on an
    /// item, the place's on the background -- and on the pages shown in the
    /// views' place, the one that says why a place shows no items and the
    /// one of a read still running, which are that place's background too:
    /// a folder with nothing in it is where a person makes the first folder
    /// or pastes the first file.
    fn menus(&self) {
        let imp = self.imp();
        for view in [
            imp.grid.upcast_ref::<gtk::Widget>(),
            imp.list.upcast_ref(),
            imp.empty_page.upcast_ref(),
            imp.loading_page.upcast_ref(),
        ] {
            let click = gtk::GestureClick::builder()
                .button(gtk::gdk::BUTTON_SECONDARY)
                .build();
            click.connect_pressed(glib::clone!(
                #[weak(rename_to = slot)]
                self,
                #[weak]
                view,
                move |click, _, x, y| {
                    click.set_state(gtk::EventSequenceState::Claimed);
                    if let Some(window) = slot.window() {
                        window.context_menu(&slot, &view, Some((x, y)));
                    }
                }
            ));
            view.add_controller(click);
        }
    }

    /// `/` and `~` open the window's location entry at the root and at
    /// home, as upstream's location bar does.
    fn typed(&self) {
        let keys = gtk::EventControllerKey::new();
        // Named, beside the path bar's own controller on the same pages,
        // which takes what is typed to search.
        keys.set_name(Some(TYPED_KEYS));
        keys.connect_key_pressed(glib::clone!(
            #[weak(rename_to = slot)]
            self,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |_, key, _, modifiers| slot.key(key, modifiers)
        ));
        self.imp().pages.add_controller(keys);
    }

    /// What a key pressed in the views does, beyond the actions' keys.
    fn key(&self, key: gtk::gdk::Key, modifiers: gtk::gdk::ModifierType) -> glib::Propagation {
        if !(modifiers - gtk::gdk::ModifierType::SHIFT_MASK).is_empty() {
            return glib::Propagation::Proceed;
        }
        let start = match key {
            gtk::gdk::Key::slash | gtk::gdk::Key::KP_Divide => "/",
            gtk::gdk::Key::asciitilde | gtk::gdk::Key::dead_tilde => "~/",
            _ => return glib::Propagation::Proceed,
        };
        match self.window() {
            Some(window) => {
                window.edit_location_from(start);
                glib::Propagation::Stop
            }
            None => glib::Propagation::Proceed,
        }
    }

    /// Whether the views or the pages in their place hold the keyboard --
    /// or a widget the window no longer holds does: the row of an item the
    /// view let go of as the item went keeps the window's focus, which
    /// nothing has then.
    fn holds_keyboard(&self) -> bool {
        let pages = self.imp().pages.get();
        pages
            .root()
            .and_then(|root| root.focus())
            .is_some_and(|focus| focus.is_ancestor(&pages) || focus.root().is_none())
    }

    /// Gives the page now shown the keyboard where the one before held it
    /// (`kept`) and the tab is the one shown, else once for each place
    /// ([`Self::view_focused`]).
    fn keyboard_handed(&self, kept: bool) {
        if kept && self.shown() {
            // The place counts as given the keyboard: a read of it again
            // leaves the keyboard where the person moves it next.
            self.imp().focused_for.replace(Some(self.browser().place()));
            // Within the page shown -- an item of the view, a read again --
            // the keyboard stays where it is.
            let owner = self.menu_owner();
            let within = owner
                .root()
                .and_then(|root| root.focus())
                .is_some_and(|focus| focus == owner || focus.is_ancestor(&owner));
            if !within {
                owner.grab_focus();
            }
        } else {
            self.view_focused();
        }
    }

    /// Gives the view shown the keyboard once its items are there, or the
    /// page that says why the place shows none, as upstream's slot gives
    /// its view the focus when a place loads, so that the view's keys --
    /// `Ctrl+A`, `Ctrl+O`, `Ctrl+V`, the arrows -- work at once;
    /// unless a text entry, the location's or the search's, has it, where
    /// the person is typing, or the tab is not the one shown. Once for each
    /// place shown: a place read again -- a file changed in it, a reload --
    /// leaves the keyboard where the person moved it.
    fn view_focused(&self) {
        if !self.shown() {
            return;
        }
        let place = self.browser().place();
        if self.imp().focused_for.replace(Some(place.clone())).as_ref() == Some(&place) {
            return;
        }
        let typing = self
            .window()
            .and_then(|window| GtkWindowExt::focus(&window))
            .is_some_and(|focus| focus.dynamic_cast::<gtk::Editable>().is_ok());
        if !typing {
            self.menu_owner().grab_focus();
        }
    }

    /// Gives the keyboard to the view shown, or to the page that says why
    /// the place shows no items, as a tab selected takes it.
    pub(crate) fn focus_view(&self) {
        if self.browser().state() != State::Loading {
            self.menu_owner().grab_focus();
        }
    }

    /// The view shown: the grid or the list.
    #[must_use]
    pub fn view_widget(&self) -> gtk::Widget {
        let imp = self.imp();
        match View::of(&self.settings()) {
            View::Grid => imp.grid.clone().upcast(),
            View::List => imp.list.clone().upcast(),
        }
    }

    /// What a context menu asked for from the keyboard points at: the view
    /// shown, or the page that says why the place shows no items where
    /// that page is shown in its place.
    #[must_use]
    pub fn menu_owner(&self) -> gtk::Widget {
        let imp = self.imp();
        if imp.pages.visible_child_name().as_deref() == Some(EMPTY_PAGE) {
            imp.empty_page.clone().upcast()
        } else {
            self.view_widget()
        }
    }

    /// The host of the context menus around the views
    /// ([`atomos_desktop_kit::menu::Host`]).
    pub(crate) fn menu_host(&self) -> adw::Bin {
        self.imp().menu_host.get()
    }

    /// The page the views and the pages of no items lie on: the widget the
    /// path bar's typing is caught from.
    #[expect(
        clippy::disallowed_types,
        reason = "the template's stack, whose motion the slot gives as it is made (rulebook R20.8), handed to the window that catches the path bar's typing on it"
    )]
    pub(crate) fn pages(&self) -> adw::ViewStack {
        self.imp().pages.get()
    }

    /// The views' selection.
    pub(crate) fn selection(&self) -> gtk::MultiSelection {
        self.imp().selection.0.clone()
    }

    /// The items selected, in the views' order.
    #[must_use]
    pub fn selected(&self) -> Vec<Item> {
        let selection = &self.imp().selection.0;
        let chosen = selection.selection();
        (0..chosen.size())
            .filter_map(|index| Some(chosen.nth(u32::try_from(index).ok()?)))
            .filter_map(|position| selection.item(position).and_downcast::<Item>())
            .collect()
    }

    /// Selects the items whose paths are `paths`, and nothing else: those
    /// listed now at once, and one not listed yet -- what an operation
    /// just placed, before the place is read again -- as a reading lists
    /// it, unless the person chooses otherwise first or the tab goes to
    /// another place. What is selected stays so across a reading by the
    /// reading itself, which keeps its items (`atomos_files_model::reread`).
    pub fn select_paths(&self, paths: &[PathBuf]) {
        let imp = self.imp();
        imp.chosen
            .replace((Some(self.browser().place()), paths.to_vec()));
        imp.choosing.set(true);
        imp.selection.0.unselect_all();
        imp.choosing.set(false);
        self.chosen_again();
    }

    /// Selects what a selection awaits ([`Slot::select_paths`]) as a
    /// reading of its place lists it; a choice of the person's, or another
    /// place, ends what it still awaits.
    fn keeps_chosen(&self) {
        let imp = self.imp();
        imp.selection.0.connect_selection_changed(glib::clone!(
            #[weak(rename_to = slot)]
            self,
            move |_, _, _| {
                let imp = slot.imp();
                if !imp.choosing.get() {
                    imp.chosen
                        .replace((Some(slot.browser().place()), Vec::new()));
                }
            }
        ));
        self.browser().connect_state_notify(glib::clone!(
            #[weak(rename_to = slot)]
            self,
            move |browser| {
                let place = browser.place();
                let chosen_in = slot.imp().chosen.borrow().0.clone();
                if chosen_in.as_ref() != Some(&place) {
                    // Another place: nothing of it is awaited.
                    slot.imp().chosen.replace((Some(place), Vec::new()));
                } else if browser.state() != State::Loading {
                    slot.chosen_again();
                }
            }
        ));
    }

    /// Selects, of the items listed now, those whose files a selection
    /// awaits, beside what it holds, and awaits them no more: in one change
    /// of the selection, however many.
    fn chosen_again(&self) {
        let imp = self.imp();
        let mut awaited = imp.chosen.borrow().1.clone();
        let items = self.browser().items();
        let selected = gtk::Bitset::new_empty();
        for position in 0..items.n_items() {
            let Some(path) = items
                .item(position)
                .and_downcast::<Item>()
                .map(|item| item.path())
            else {
                continue;
            };
            if let Some(found) = awaited.iter().position(|waiting| *waiting == path) {
                awaited.swap_remove(found);
                selected.add(position);
            }
        }
        if selected.is_empty() {
            return;
        }
        imp.chosen.borrow_mut().1 = awaited;
        imp.choosing.set(true);
        imp.selection.0.set_selection(&selected, &selected);
        imp.choosing.set(false);
    }

    /// The trash's banner, revealed where the trash shown holds items.
    pub(crate) fn trash_banner(&self) -> adw::Banner {
        self.imp().trash_banner.get()
    }

    /// The banner of an earlier version of a folder.
    pub(crate) fn version_banner(&self) -> adw::Banner {
        self.imp().version_banner.get()
    }

    /// What the folder shown is to earlier versions, as last read.
    pub(crate) fn versions_seen(&self) -> &std::cell::RefCell<Option<crate::window::Seen>> {
        &self.imp().versions_seen
    }

    /// Makes the thumbnails of the items `added` at `position` of `items`.
    fn thumbnailed(&self, items: &gio::ListModel, position: u32, added: u32) {
        let settings = self.settings();
        if !settings.boolean(keys::THUMBNAILS) {
            return;
        }
        let limit = settings
            .uint64(keys::THUMBNAIL_LIMIT)
            .saturating_mul(1_000_000);
        // Made for the sharpest monitor, as upstream makes them.
        let monitors = WidgetExt::display(self).monitors();
        let scale = (0..monitors.n_items())
            .filter_map(|index| monitors.item(index).and_downcast::<gtk::gdk::Monitor>())
            .map(|monitor| monitor.scale_factor())
            .max()
            .unwrap_or(1);
        let size = atomos_files_model::thumbnail::size_for_scale(u32::try_from(scale).unwrap_or(1));
        let queue = self.imp().thumbnails.borrow().clone();
        let added = (position..position.saturating_add(added))
            .filter_map(|position| items.item(position).and_downcast::<Item>());
        for item in added {
            queue.ask(&item, limit, size);
        }
    }
}

/// The page of `view`.
const fn view_page(view: View) -> &'static str {
    match view {
        View::Grid => "grid",
        View::List => "list",
    }
}

/// The markup of the description of the page of a place without items:
/// `sentences`, joined -- a search's after its title, or why a place could not
/// be read. `AdwStatusPage` reads its description as Pango markup, and a
/// sentence names a folder passed over, or a place, by its own name, so the
/// text is escaped: a name holding `<` or `&` is said as it is written, never
/// taken for markup nor left unsaid for markup that does not parse.
fn markup(sentences: &[String]) -> Option<String> {
    (!sentences.is_empty()).then(|| glib::markup_escape_text(&sentences.join(" ")).to_string())
}

#[cfg(test)]
mod tests {
    use super::markup;

    /// Verifies: R23.6. Technique: partition. Oracle: specification.
    ///
    /// A folder's name in a sentence of the page's description is said as
    /// written: no markup of it is parsed, and the sentences are joined by
    /// a space; no sentence, no description. Inputs: no sentence; two, the
    /// first naming a folder `<b>a & b</b>`. Judged by: Pango's own parse of
    /// the description, which gives the sentences back as written.
    #[test]
    fn a_folder_s_name_in_the_page_s_description_is_said_as_written() {
        assert_eq!(markup(&[]), None);
        let sentences = [
            "1 folder could not be searched: \u{201c}<b>a & b</b>\u{201d}.".to_owned(),
            "The search stopped after 0 seconds.".to_owned(),
        ];
        let written = markup(&sentences).expect("a description");
        assert_eq!(
            written,
            "1 folder could not be searched: \u{201c}&lt;b&gt;a &amp; b&lt;/b&gt;\u{201d}. \
             The search stopped after 0 seconds."
        );
        let (_, text, _) = gtk::pango::parse_markup(&written, '\0').expect("markup");
        assert_eq!(text, sentences.join(" "));
    }
}
