// SPDX-License-Identifier: GPL-3.0-or-later

//! Files's window: the places sidebar, the path bar that becomes the
//! search, the grid and the list of the place's items, and what the
//! person does to them (GNOME Files 52.alpha's `NautilusWindow`,
//! `NautilusWindowSlot` and `NautilusFilesView`, `src/nautilus-window.c`,
//! `src/nautilus-window-slot.c` and `src/nautilus-files-view.c`).

mod actions;
mod imp;
mod work;

use std::cell::Cell;
use std::path::PathBuf;
use std::rc::Rc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::empty_state::Kind;
use atomos_desktop_kit::location::Mode;
use atomos_desktop_kit::motion::{self, Reload};
use atomos_desktop_kit::operations::{DELAY, Operations};
use atomos_desktop_kit::{toast, translation};
use atomos_files_model::location::{self, Location};

use crate::application::Machine;
use crate::browser::{Browser, State};
use crate::history::History;
use crate::item::Item;
use crate::messages::{self, filled, translated};
use crate::places;
use crate::settings::{SortColumn, View, keys};

glib::wrapper! {
    /// Files's window.
    pub struct Window(ObjectSubclass<imp::Window>)
        @extends adw::ApplicationWindow, gtk::ApplicationWindow, gtk::Window, gtk::Widget,
        @implements gio::ActionGroup, gio::ActionMap, gtk::Accessible, gtk::Buildable,
            gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

impl Window {
    /// A window of `application` showing `place`, with its `settings`, the
    /// application's undo `history`, reading the files of `machine`.
    #[must_use]
    pub fn new(
        application: &adw::Application,
        settings: &gio::Settings,
        history: &History,
        machine: &Machine,
        place: Location,
    ) -> Self {
        let home = glib::home_dir();
        let window: Self = glib::Object::builder()
            .property("application", application)
            .property("settings", settings)
            .property("history", history)
            .property(
                "browser",
                Browser::new(&home, &Operations::for_windows(application)),
            )
            .build();
        window.imp().thumbnails.set_helper(&machine.thumbnailer);
        window
            .imp()
            .mount_table
            .replace(machine.mount_table.clone());
        window.imp().installed.replace(machine.installed.clone());
        crate::file_actions::follow(&machine.installed);
        places::drives(&window);
        window.browser().go(place);
        window
    }

    /// Builds what the template cannot: the pages' motion, the views over
    /// the browser's items, the bindings, the sidebar and the keys.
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
        browser.set_show_hidden(settings.boolean(keys::SHOW_HIDDEN));
        browser.set_sort(SortColumn::of(&settings), settings.boolean(keys::REVERSED));
        self.bound();
        places::filled(self, &imp.sidebar);
        self.activations();
        self.view_keys();
        self.menus();
        self.typed();
        self.viewed(View::of(&settings));
        self.split();
        actions::follow(self);
    }

    /// Binds the window's parts to the browser's properties.
    fn bound(&self) {
        let imp = self.imp();
        let browser = self.browser();
        let bar = &*imp.path_bar;
        for (source, target) in [
            ("location", "location"),
            ("root-label", "root-label"),
            ("root-icon-name", "root-icon-name"),
        ] {
            browser
                .bind_property(source, bar, target)
                .sync_create()
                .build();
        }
        browser
            .bind_property("query", bar, "query")
            .sync_create()
            .bidirectional()
            .build();
        browser
            .bind_property("title", self, "title")
            .sync_create()
            .build();
        browser
            .bind_property("incomplete", &*imp.incomplete_banner, "revealed")
            .sync_create()
            .build();
        browser.connect_state_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.paged()
        ));
        // The loading page follows the read's operation from its start,
        // and shows it past a second.
        browser.connect_operation_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |browser| {
                if let Some(operation) = browser.operation() {
                    window.imp().loading_page.follow(&operation);
                }
            }
        ));
        browser.connect_title_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.placed()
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
        bar.connect_navigate(glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or]
            false,
            move |bar, location| window.navigated(bar.mode() == Mode::Location, location)
        ));
        bar.set_key_capture_widget(Some(&*imp.pages));
        browser.items().connect_items_changed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |items, position, _, added| window.thumbnailed(items, position, added)
        ));
        self.placed();
        self.paged();
    }

    /// Goes where the path bar asks: a crumb's location, or a location
    /// `typed` in its entry; answers whether it went.
    fn navigated(&self, typed: bool, location: &str) -> bool {
        let browser = self.browser();
        let place = if typed {
            let current = browser.folder().unwrap_or_else(|| browser.home());
            // A folder that is not there is said by the view's page, as
            // upstream says it; only text that names no place stays in
            // the entry.
            match location::read(location, &current, &browser.home()) {
                Ok(place) => place,
                Err(_) => return false,
            }
        } else {
            browser.crumb(location)
        };
        browser.go(place);
        true
    }

    /// Says the place in the path bar's entry and the sidebar, and which
    /// columns the list shows for it.
    fn placed(&self) {
        let imp = self.imp();
        let browser = self.browser();
        let place = browser.place();
        imp.path_bar.set_typed_location(match &place {
            Location::Folder(folder) => folder.to_string_lossy().into_owned(),
            other => location::uri(other),
        });
        imp.location_column
            .set_visible(!matches!(place, Location::Folder(_)) || !browser.query().is_empty());
        places::marked(self, &imp.sidebar, &place);
        self.columned();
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
        match browser.state() {
            State::Loading => {
                let source = glib::timeout_add_local_once(
                    DELAY,
                    glib::clone!(
                        #[weak(rename_to = window)]
                        self,
                        move || {
                            window.imp().loading.replace(None);
                            window.loaded();
                        }
                    ),
                );
                imp.loading.replace(Some(source));
            }
            State::Items => {
                imp.pages.set_visible_child_name(view_page(view));
                self.view_focused();
            }
            State::Empty | State::NoResults | State::Failed | State::Cancelled => {
                let state = browser.state();
                let (kind, icon, title, description) = self.emptiness(state);
                let page = &imp.empty_page;
                page.set_kind(kind);
                page.set_icon_name(icon);
                page.set_title(title.as_str());
                page.set_description(description.as_str());
                // A read cancelled is read again by the page's one button.
                let cancelled = state == State::Cancelled;
                page.set_label(if cancelled {
                    translated(messages::RELOAD.message())
                } else {
                    String::new()
                });
                page.set_action_name(cancelled.then_some("win.reload"));
                imp.pages.set_visible_child_name("empty");
            }
        }
        self.placed();
    }

    /// Shows the loading page, where the read still runs a second after it
    /// began: the read's operation, "Loading..." or "Searching...", which
    /// it follows, as the operations indicator shows it. What it found so
    /// far stays shown where it found anything.
    fn loaded(&self) {
        let imp = self.imp();
        // The timeout is removed at every change of state: it fires only
        // while the read still runs.
        if self.browser().items().n_items() > 0 {
            imp.pages
                .set_visible_child_name(view_page(View::of(&self.settings())));
            return;
        }
        imp.pages.set_visible_child_name("loading");
    }

    /// What the page of a place without items shows: the kind of empty
    /// state, its icon -- the search's for a search, the kit's own -- its
    /// title and what to do. Only a read cancelled has a button, Reload:
    /// an empty place has none, as upstream's has none -- the header's New
    /// Folder and the background's menu add to a place.
    fn emptiness(&self, state: State) -> (Kind, &'static str, String, String) {
        let browser = self.browser();
        match (state, browser.place()) {
            (State::NoResults, _) => (
                Kind::NoResults,
                "",
                translated(messages::NO_RESULTS),
                String::new(),
            ),
            (State::Failed, _) => (
                Kind::Failed,
                "dialog-error-symbolic",
                filled(messages::UNABLE_TO_ACCESS, &[&browser.title()]),
                browser.failure(),
            ),
            // In the kit's word the operations indicator says it by.
            (State::Cancelled, _) => (
                Kind::Failed,
                "process-stop-symbolic",
                translated(translation::CANCELLED),
                String::new(),
            ),
            (_, Location::Trash) => (
                Kind::Empty,
                "user-trash-symbolic",
                translated(messages::TRASH_EMPTY),
                String::new(),
            ),
            (_, Location::Starred) => (
                Kind::Empty,
                "starred-symbolic",
                translated(messages::NO_STARRED),
                String::new(),
            ),
            (_, Location::Recent) => (
                Kind::Empty,
                "document-open-recent-symbolic",
                translated(messages::NO_RECENT),
                String::new(),
            ),
            (_, Location::Folder(_)) => (
                Kind::Empty,
                "folder-symbolic",
                translated(messages::FOLDER_EMPTY),
                String::new(),
            ),
        }
    }

    /// Shows the items in `view`, and offers the other one.
    pub(crate) fn viewed(&self, view: View) {
        let imp = self.imp();
        let (icon, tooltip) = match view {
            View::Grid => ("view-list-symbolic", "List View"),
            View::List => ("view-grid-symbolic", "Grid View"),
        };
        imp.view_button.set_icon_name(icon);
        let tooltip = atomos_desktop_kit::translation::text(messages::DOMAIN, tooltip);
        imp.view_button.set_tooltip_text(Some(&tooltip));
        imp.view_button
            .update_property(&[gtk::accessible::Property::Label(&tooltip)]);
        if self.browser().state() == State::Items {
            imp.pages.set_visible_child_name(view_page(view));
        }
    }

    /// Shows the list's columns, or folds them into the line under each
    /// name in a narrow window.
    pub(crate) fn columned(&self) {
        let imp = self.imp();
        let narrow = self.narrow();
        imp.size_column.set_visible(!narrow);
        imp.modified_column.set_visible(!narrow);
        if narrow {
            imp.location_column.set_visible(false);
        }
    }

    /// The sidebar's toggle, and what sits above the content while the
    /// sidebar is not shown (R23.1).
    fn split(&self) {
        let imp = self.imp();
        let split = &*imp.split_view;
        // Not yet sized, the window is wide: the breakpoints hide the
        // sidebar of a narrow one.
        split.set_show_sidebar(self.settings().boolean(keys::SIDEBAR));
        split
            .bind_property("show-sidebar", self, "sidebar-shown")
            .sync_create()
            .bidirectional()
            .build();
        for property in ["show-sidebar", "collapsed"] {
            split.connect_notify_local(
                Some(property),
                glib::clone!(
                    #[weak(rename_to = window)]
                    self,
                    move |_, _| window.sided()
                ),
            );
        }
        self.sided();
    }

    /// Shows the primary menu and the header's indicator above the content
    /// while the sidebar is hidden; a sidebar shown or hidden by hand on a
    /// wide window is kept.
    fn sided(&self) {
        let imp = self.imp();
        let split = &*imp.split_view;
        let shown = split.shows_sidebar();
        imp.unsided.set_visible(!shown || split.is_collapsed());
        if !split.is_collapsed() && self.settings().boolean(keys::SIDEBAR) != shown {
            self.kept(keys::SIDEBAR, &shown.to_variant());
        }
    }

    /// Keeps the sidebar's section of `drives`, after `count` places.
    pub(crate) fn keep_drives(
        &self,
        drives: atomos_desktop_kit::sidebar::SidebarSection,
        count: usize,
    ) {
        self.imp().drives.replace(Some((drives, count)));
    }

    /// The sidebar's section of drives, and how many places come before.
    pub(crate) fn drive_section(
        &self,
    ) -> Option<(atomos_desktop_kit::sidebar::SidebarSection, usize)> {
        self.imp().drives.borrow().clone()
    }

    /// The mount table the drives come from.
    pub(crate) fn mount_table(&self) -> PathBuf {
        self.imp().mount_table.borrow().clone()
    }

    /// Where the apps that offer actions on files are installed.
    pub(crate) fn installed(&self) -> PathBuf {
        self.imp().installed.borrow().clone()
    }

    /// The sidebar's places, in its order.
    pub(crate) fn places(&self) -> &std::cell::RefCell<Vec<crate::places::Place>> {
        &self.imp().places
    }

    /// Keeps `handler`, connected to `object`, which outlives the window,
    /// and `object` with it, until the window goes.
    pub(crate) fn hold(&self, object: &impl IsA<glib::Object>, handler: glib::SignalHandlerId) {
        self.imp()
            .connected
            .borrow_mut()
            .push((object.clone().upcast(), handler));
    }

    /// Gives the content its place back where the sidebar lies over it,
    /// once a place was chosen there.
    pub(crate) fn sidebar_chosen(&self) {
        let split = &self.imp().split_view;
        if split.is_collapsed() {
            split.set_show_sidebar(false);
        }
    }

    /// Opens what a view's item activated is: a folder in the window, a
    /// file with its app.
    fn activations(&self) {
        let imp = self.imp();
        imp.grid.connect_activate(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, position| window.activated(position)
        ));
        imp.list.connect_activate(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, position| window.activated(position)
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
        if let Some(item) = self.browser().items().item(position).and_downcast::<Item>() {
            self.open(&[item]);
        }
    }

    /// Opens `items`: the first folder in the window; the files with their
    /// apps.
    pub(crate) fn open(&self, items: &[Item]) {
        if let Some(folder) = items.iter().find(|item| item.folder()) {
            self.browser().go(Location::Folder(folder.path()));
            return;
        }
        for item in items {
            crate::launcher::open(self, item);
        }
    }

    /// The context menus: the selection's on an item, the place's on the
    /// background, on a secondary click and on `Shift+F10` or the Menu key.
    fn menus(&self) {
        let imp = self.imp();
        for view in [imp.grid.upcast_ref::<gtk::Widget>(), imp.list.upcast_ref()] {
            let click = gtk::GestureClick::builder()
                .button(gtk::gdk::BUTTON_SECONDARY)
                .build();
            click.connect_pressed(glib::clone!(
                #[weak(rename_to = window)]
                self,
                #[weak]
                view,
                move |click, _, x, y| {
                    click.set_state(gtk::EventSequenceState::Claimed);
                    window.context_menu(&view, Some((x, y)));
                }
            ));
            view.add_controller(click);
        }
    }

    /// Shows the context menu of the selection, or of the place where
    /// nothing is selected, at `at` in `view`, or at its middle, with the
    /// actions apps offer on what it is for ([`crate::file_actions`]).
    pub(crate) fn context_menu(&self, view: &gtk::Widget, at: Option<(f64, f64)>) {
        let imp = self.imp();
        let own = if self.selected().is_empty() {
            &*imp.background_menu
        } else {
            &*imp.selection_menu
        };
        let model = crate::file_actions::with_actions(self, own);
        let at = at.unwrap_or((
            f64::from(view.width()) / 2.0,
            f64::from(view.height()) / 2.0,
        ));
        let menu = atomos_desktop_kit::menu::context(&*imp.menu_host, view, &model, Some(at));
        atomos_desktop_kit::menu::open(&menu);
    }

    /// The window's own context menus: the selection's and the
    /// background's, as its template makes them.
    #[must_use]
    pub fn own_menus(&self) -> (gio::MenuModel, gio::MenuModel) {
        let imp = self.imp();
        (imp.selection_menu.get(), imp.background_menu.get())
    }

    /// `/` and `~` open the location entry at the root and at home, as
    /// upstream's location bar does.
    fn typed(&self) {
        let imp = self.imp();
        let keys = gtk::EventControllerKey::new();
        keys.connect_key_pressed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |_, key, _, modifiers| window.key(key, modifiers)
        ));
        imp.pages.add_controller(keys);
    }

    /// What a key pressed in the views does, beyond the actions' keys.
    fn key(&self, key: gtk::gdk::Key, modifiers: gtk::gdk::ModifierType) -> glib::Propagation {
        let imp = self.imp();
        if !(modifiers - gtk::gdk::ModifierType::SHIFT_MASK).is_empty() {
            return glib::Propagation::Proceed;
        }
        let start = match key {
            gtk::gdk::Key::slash | gtk::gdk::Key::KP_Divide => "/".to_owned(),
            gtk::gdk::Key::asciitilde | gtk::gdk::Key::dead_tilde => "~/".to_owned(),
            _ => return glib::Propagation::Proceed,
        };
        imp.path_bar.set_typed_location(start.as_str());
        imp.path_bar.edit_location();
        self.placed_entry_end();
        glib::Propagation::Stop
    }

    /// Puts the location entry's cursor at its end, after a start typed:
    /// the entry has just taken the focus, which selects its text.
    fn placed_entry_end(&self) {
        let _ = GtkWindowExt::focus(self)
            .and_then(|focus| focus.dynamic_cast::<gtk::Editable>().ok())
            .inspect(|editable| editable.set_position(-1));
    }

    /// Gives the view shown the keyboard once its items are there, as
    /// upstream's slot gives its view the focus when a place loads, so that
    /// the view's keys -- `Ctrl+A`, `Ctrl+O`, the arrows -- work at once;
    /// unless a text entry, the location's or the search's, has it, where
    /// the person is typing. Once for each place shown: a place read again
    /// -- a file changed in it, a reload -- leaves the keyboard where the
    /// person moved it.
    fn view_focused(&self) {
        let place = self.browser().place();
        if self.imp().focused_for.replace(Some(place.clone())).as_ref() == Some(&place) {
            return;
        }
        let typing = GtkWindowExt::focus(self)
            .is_some_and(|focus| focus.dynamic_cast::<gtk::Editable>().is_ok());
        if !typing {
            self.view_widget().grab_focus();
        }
    }

    /// The view shown: the grid or the list.
    #[must_use]
    pub(crate) fn view_widget(&self) -> gtk::Widget {
        let imp = self.imp();
        match View::of(&self.settings()) {
            View::Grid => imp.grid.clone().upcast(),
            View::List => imp.list.clone().upcast(),
        }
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

    /// The paths of the items selected.
    #[must_use]
    pub fn selected_paths(&self) -> Vec<PathBuf> {
        self.selected().iter().map(Item::path).collect()
    }

    /// Selects the items whose paths are `paths`, the first scrolled to.
    pub fn select_paths(&self, paths: &[PathBuf]) {
        let imp = self.imp();
        let items = self.browser().items();
        let positions: Vec<u32> = (0..items.n_items())
            .filter(|&position| {
                items
                    .item(position)
                    .and_downcast::<Item>()
                    .is_some_and(|item| paths.contains(&item.path()))
            })
            .collect();
        imp.selection.0.unselect_all();
        for position in &positions {
            imp.selection.0.select_item(*position, false);
        }
    }

    /// Shows `text` in a toast, as text -- a file's name in it is never
    /// read as markup; a newer toast takes the place of the one shown
    /// (R23.5).
    pub fn toast(&self, text: &str) {
        let toast = adw::Toast::builder().title(text).use_markup(false).build();
        self.imp().toasts.add_toast(toast.clone());
        self.replaced(Some(toast));
    }

    /// Shows `text` in the kit's Undo toast (`toast::undoable`, R23.19),
    /// whose Undo takes back the last change, as Ctrl+Z does; a newer
    /// toast takes the place of the one shown (R23.5).
    pub(super) fn undoable(&self, text: &str) {
        let toast = toast::undoable(
            self,
            text,
            messages::UNDO,
            messages::translated,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move || window.undo_last()
            ),
            || (),
        );
        self.replaced(toast);
    }

    /// Makes `toast` the one shown, the one shown before dismissed.
    fn replaced(&self, toast: Option<adw::Toast>) {
        if let Some(shown) = self.imp().toast.replace(toast) {
            shown.dismiss();
        }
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
        let queue = &self.imp().thumbnails;
        let added = (position..position.saturating_add(added))
            .filter_map(|position| items.item(position).and_downcast::<Item>());
        for item in added {
            queue.ask(&item, limit, size);
        }
    }

    /// Writes the setting `key` of the window's settings.
    pub(crate) fn kept(&self, key: &str, value: &glib::Variant) {
        // A key the schema has, with a value of its type: never refused.
        let _ = self.settings().set_value(key, value);
    }
}

/// The page of `view`.
const fn view_page(view: View) -> &'static str {
    match view {
        View::Grid => "grid",
        View::List => "list",
    }
}
