// SPDX-License-Identifier: GPL-3.0-or-later

//! Files's window: the places sidebar, the path bar that becomes the
//! search, and the tabs, each a place with its grid or list of items
//! ([`Slot`]), and what the person does to them (GNOME Files 52.alpha's
//! `NautilusWindow`, `NautilusWindowSlot` and `NautilusFilesView`,
//! `src/nautilus-window.c`, `src/nautilus-window-slot.c` and
//! `src/nautilus-files-view.c`).
//!
//! The header, the sidebar and the window's actions follow the selected
//! tab: the path bar and the title are bound to its place, what is enabled
//! to its place and its selection, and the window's actions act on it. The
//! tabs follow the rulebook's R23.3 as upstream's do: a new tab opens the
//! selected tab's place beside it; folders opened together each open in a
//! tab of their own; a tab closed keeps its history in the window, the
//! newest [`MOST_CLOSED_TABS`] of them by the kit's one policy for every
//! tabbed app, for Restore Closed Tab; a tab moves into a window of its
//! own from its menu or by dragging it out; and the window closes with its
//! last tab. The tabs are this window's, and kept no longer than it lives,
//! as upstream keeps them.
//!
//! [`MOST_CLOSED_TABS`]: atomos_desktop_kit::tabs::MOST_CLOSED_TABS

mod actions;
mod imp;
mod work;

use std::cell::OnceCell;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::label::{self, Label};
use atomos_desktop_kit::location::Mode;
use atomos_files_model::hidden::Said;
use atomos_files_model::location::{self, Location};
use atomos_files_model::navigation::Navigation;

use crate::application::Machine;
use crate::browser::{Browser, State};
use crate::history::History;
use crate::item::Item;
use crate::messages::{self, counted};
use crate::places;
use crate::settings::{View, keys};
use crate::slot::Slot;

pub(crate) use actions::Seen;

/// How many tabs and windows a person opens at once without being asked
/// first: upstream's `SILENT_OPEN_LIMIT`.
pub const SILENT_OPEN_LIMIT: usize = 5;

glib::wrapper! {
    /// Files's window.
    pub struct Window(ObjectSubclass<imp::Window>)
        @extends adw::ApplicationWindow, gtk::ApplicationWindow, gtk::Window, gtk::Widget,
        @implements gio::ActionGroup, gio::ActionMap, gtk::Accessible, gtk::Buildable,
            gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

/// Whether a tab opened is shown. Either way it opens as libadwaita
/// places a page opened from the tab shown -- after the tabs opened from
/// it before, so that folders opened together keep their order -- as
/// upstream opens it (`adw_tab_view_add_page`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Opened {
    /// Shown.
    Shown,
    /// Behind the tab shown, which stays shown.
    Behind,
}

impl Window {
    /// A window of `application` with one tab, showing `place`, with its
    /// `settings`, the application's undo `history`, reading the files of
    /// `machine`, a `.hidden` list past its bound said where `said`, the
    /// application's for its run, has not said its place.
    #[must_use]
    pub fn new(
        application: &adw::Application,
        settings: &gio::Settings,
        history: &History,
        machine: &Machine,
        said: &Arc<Said>,
        place: Location,
    ) -> Self {
        let window = Self::without_tabs(application, settings, history, machine, said);
        window.add_slot(Navigation::new(place), Opened::Shown);
        window
    }

    /// A window of `application` without a tab yet, for a tab moved into
    /// it.
    fn without_tabs(
        application: &adw::Application,
        settings: &gio::Settings,
        history: &History,
        machine: &Machine,
        said: &Arc<Said>,
    ) -> Self {
        let window: Self = glib::Object::builder()
            .property("application", application)
            .property("settings", settings)
            .property("history", history)
            .build();
        window.imp().thumbnails.set_helper(&machine.thumbnailer);
        let _ = window.imp().machine.set(machine.clone());
        let _ = window.imp().said.set(Arc::clone(said));
        crate::file_actions::follow(&machine.installed);
        places::drives(&window);
        window.view_options_folded();
        window
    }

    /// A window like this one -- its application, settings, history,
    /// machine and places said -- without a tab yet; none where the window
    /// has left its application.
    fn sibling(&self) -> Option<Self> {
        let application = self.application().and_downcast::<adw::Application>()?;
        let machine = self.imp().machine.get()?.clone();
        Some(Self::without_tabs(
            &application,
            &self.settings(),
            &self.history(),
            &machine,
            &self.said(),
        ))
    }

    /// Builds what the template cannot: the header's bindings to the
    /// selected tab, the sidebar, the tabs' signals and the keys.
    fn made(&self) {
        self.bound();
        places::filled(self, &self.imp().sidebar);
        self.viewed(View::of(&self.settings()));
        self.split();
        self.tabs_followed();
        actions::follow(self);
    }

    /// Binds the header to the selected tab's place, and follows the path
    /// bar's navigation.
    fn bound(&self) {
        let imp = self.imp();
        let bar = &*imp.path_bar;
        let followed = &imp.followed;
        for (source, target) in [
            ("location", "location"),
            ("root-label", "root-label"),
            ("root-icon-name", "root-icon-name"),
        ] {
            followed.bind(source, bar, target).sync_create().build();
        }
        followed
            .bind("query", bar, "query")
            .sync_create()
            .bidirectional()
            .build();
        followed.bind("title", self, "title").sync_create().build();
        imp.browser_signals.connect_notify_local(
            Some("title"),
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_, _| window.placed()
            ),
        );
        bar.connect_navigate(glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or]
            false,
            move |bar, location| window.navigated(bar.mode() == Mode::Location, location)
        ));
        // A folder of the crumbs has the place menu, as a place of the
        // sidebar has.
        bar.set_menu_model(Some(&*imp.place_menu));
        bar.connect_setup_menu(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, location| {
                let place = location
                    .zip(window.browser())
                    .map(|(location, browser)| browser.crumb(location));
                window.set_menu_place(place);
            }
        ));
    }

    /// Goes where the path bar asks: a crumb's location, or a location
    /// `typed` in its entry; answers whether it went.
    fn navigated(&self, typed: bool, location: &str) -> bool {
        let Some(browser) = self.browser() else {
            return false;
        };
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

    /// Says the selected tab's place in the path bar's entry and the
    /// sidebar.
    fn placed(&self) {
        let Some(browser) = self.browser() else {
            return;
        };
        let imp = self.imp();
        imp.path_bar.set_typed_location(browser.address());
        places::marked(self, &imp.sidebar, &browser.place());
    }

    /// The tab view's and the overview's signals: the selected tab
    /// followed, a tab attached given to the window, a tab closed kept, a tab
    /// dragged out given a window, and the window closed with its last
    /// tab.
    fn tabs_followed(&self) {
        let imp = self.imp();
        let view = &*imp.tab_view;
        // Ctrl+Home and Ctrl+End, with Shift or without, are the grid's,
        // the list's and the location entry's: to the first item and the
        // last, the selection with them (`crate::keys`), as the
        // Calculator's display and the Console's terminal keep theirs
        // (R23.3).
        view.remove_shortcuts(
            adw::TabViewShortcuts::CONTROL_HOME
                | adw::TabViewShortcuts::CONTROL_END
                | adw::TabViewShortcuts::CONTROL_SHIFT_HOME
                | adw::TabViewShortcuts::CONTROL_SHIFT_END,
        );
        view.connect_selected_page_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.tab_selected()
        ));
        view.connect_page_attached(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, page, _| window.attached(page)
        ));
        view.connect_close_page(glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |_, page| {
                // The history is kept, and libadwaita's own handler closes
                // the page.
                if let Ok(slot) = page.child().downcast::<Slot>() {
                    window
                        .imp()
                        .closed
                        .borrow_mut()
                        .closed(slot.browser().navigation());
                }
                glib::Propagation::Proceed
            }
        ));
        view.connect_create_window(glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or]
            None,
            move |_| window.torn_off()
        ));
        view.connect_setup_menu(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, page| {
                window.imp().menu_page.replace(page.cloned());
                actions::tabs_enabled(&window);
            }
        ));
        view.connect_n_pages_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.counted()
        ));
    }

    /// Closes the window once its last tab has gone, unless the overview
    /// is open, which shows that no tab is left and opens one anew, as the
    /// Calculator's and libadwaita's own demonstration do; shows or hides
    /// the tab button; and enables what acts on several tabs.
    fn counted(&self) {
        let imp = self.imp();
        self.tab_button_shown();
        actions::tabs_enabled(self);
        if imp.tab_view.n_pages() == 0 && self.is_visible() && !imp.tab_overview.is_open() {
            self.close();
        }
    }

    /// Shows the tab button where the tab bar gives way to it, at every
    /// width below the narrow one (R23.3), and only with two tabs or more,
    /// as the bar shows itself (the Calculator's rule): with one, New Tab
    /// is in the menu and Ctrl+T. Hidden, not merely empty, so that it
    /// takes none of the header's spacing.
    pub(crate) fn tab_button_shown(&self) {
        let imp = self.imp();
        imp.tab_button
            .set_visible(self.compact() && imp.tab_view.n_pages() > 1);
    }

    /// Gives a tab attached to the window -- opened in it, or moved into
    /// it -- to the window: its thumbnails are the window's to make, and its
    /// list folds as the window is narrow.
    fn attached(&self, page: &adw::TabPage) {
        let Ok(slot) = page.child().downcast::<Slot>() else {
            return;
        };
        slot.set_thumbnails(&self.imp().thumbnails);
        slot.columned(self.narrow());
    }

    /// Follows the tab selected: the header, the sidebar and what is
    /// enabled show its place; the path bar's typing goes to its views,
    /// and its view takes the keyboard. Where none is left, nothing is
    /// followed, and nothing that acts on a tab is enabled.
    fn tab_selected(&self) {
        let imp = self.imp();
        let slot = self.slot();
        let browser = slot.as_ref().map(Slot::browser);
        imp.followed.set_source(browser.as_ref());
        imp.browser_signals.set_target(browser.as_ref());
        imp.selection_signals
            .set_target(slot.as_ref().map(Slot::selection).as_ref());
        imp.path_bar
            .set_key_capture_widget(slot.as_ref().map(Slot::pages).as_ref());
        self.placed();
        actions::followed(self);
        if let Some(slot) = slot {
            slot.focus_view();
        }
    }

    /// The tab shown; none while the window has none.
    #[must_use]
    pub fn slot(&self) -> Option<Slot> {
        self.imp()
            .tab_view
            .selected_page()
            .and_then(|page| page.child().downcast::<Slot>().ok())
    }

    /// Every tab, in their order.
    #[must_use]
    pub fn slots(&self) -> Vec<Slot> {
        let view = &self.imp().tab_view;
        (0..view.n_pages())
            .filter_map(|index| view.nth_page(index).child().downcast::<Slot>().ok())
            .collect()
    }

    /// The tabs.
    #[must_use]
    pub fn tab_view(&self) -> adw::TabView {
        self.imp().tab_view.get()
    }

    /// The place the tab shown shows, its items and its history; none
    /// while the window has no tab.
    #[must_use]
    pub fn browser(&self) -> Option<Browser> {
        self.slot().map(|slot| slot.browser())
    }

    /// Runs `act` on the tab shown; nothing where the window has no tab.
    pub(crate) fn in_slot(&self, act: impl FnOnce(&Slot)) {
        if let Some(slot) = self.slot() {
            act(&slot);
        }
    }

    /// Says which place the place menu -- a place of the sidebar's, a
    /// folder of the path bar's -- is for, as it is about to open, or that
    /// it is for none once it has closed: what it offers follows. Empty
    /// Trash is offered on the trash while it holds a file.
    pub(crate) fn set_menu_place(&self, place: Option<Location>) {
        for action in [
            "place.open",
            "place.open-in-new-tab",
            "place.open-in-new-window",
        ] {
            self.action_set_enabled(action, place.is_some());
        }
        let trash = place.as_ref() == Some(&Location::Trash)
            && self.person_trash().directories().iter().any(|directory| {
                directory
                    .files()
                    .read_dir()
                    .is_ok_and(|mut files| files.next().is_some())
            });
        self.action_set_enabled("place.empty-trash", trash);
        self.imp().menu_place.replace(place);
    }

    /// Opens the place the place menu is for: in the tab shown where
    /// `opened` is none, the sidebar giving the content its place back
    /// where it lies over it; else in a tab behind the tab shown, or shown
    /// in a window of its own.
    fn menu_place_opened(&self, opened: Option<Opened>) {
        // The actions are enabled only while the menu is for a place.
        self.menu_place()
            .into_iter()
            .for_each(|place| self.place_opened(place, opened));
    }

    /// The place the place menu is for ([`Self::set_menu_place`]).
    fn menu_place(&self) -> Option<Location> {
        self.imp().menu_place.borrow().clone()
    }

    /// Opens `place` as [`Self::menu_place_opened`] tells; a window has a
    /// tab and an application while its menus are open.
    fn place_opened(&self, place: Location, opened: Option<Opened>) {
        match opened {
            None => self.browser().into_iter().for_each(|browser| {
                browser.go(place.clone());
                self.sidebar_chosen();
            }),
            Some(Opened::Behind) => {
                self.add_slot(Navigation::new(place), Opened::Behind);
            }
            Some(Opened::Shown) => self.sibling().into_iter().for_each(|window| {
                window.add_slot(Navigation::new(place.clone()), Opened::Shown);
                window.present();
            }),
        }
    }

    /// Runs `act` on the tab the tab menu acts on ([`Self::menu_page`]);
    /// nothing where the window has no tab.
    pub(crate) fn in_menu_page(&self, act: impl FnOnce(&adw::TabPage)) {
        if let Some(page) = self.menu_page() {
            act(&page);
        }
    }

    /// Opens a tab at the place of `navigation`, its history with it,
    /// where `opened` says.
    fn add_slot(&self, navigation: Navigation, opened: Opened) -> Slot {
        let imp = self.imp();
        let slot = Slot::new(
            &self.settings(),
            &imp.thumbnails,
            &self.mount_table(),
            &self.said(),
        );
        let view = &*imp.tab_view;
        let page = view.add_page(&slot, view.selected_page().as_ref());
        // The page's title, loading and tooltip follow the tab's place,
        // bound once: a tab moved to another window keeps its page.
        let browser = slot.browser();
        browser
            .bind_property("title", &page, "title")
            .sync_create()
            .build();
        browser
            .bind_property("state", &page, "loading")
            .transform_to(|_, state: State| Some(state == State::Loading))
            .sync_create()
            .build();
        // Upstream's tooltip: where the tab is, written out.
        browser
            .bind_property("address", &page, "tooltip")
            .sync_create()
            .build();
        if opened == Opened::Shown {
            view.set_selected_page(&page);
        }
        browser.resume(navigation);
        slot
    }

    /// Opens a tab at the selected tab's place beside it, as upstream's
    /// New Tab does; at the home folder where the window has no tab.
    pub(crate) fn new_tab(&self) -> Slot {
        let place = self.browser().map_or_else(
            || Location::Folder(glib::home_dir()),
            |browser| browser.place(),
        );
        self.add_slot(Navigation::new(place), Opened::Shown)
    }

    /// Opens the tab closed last again, with its history, beside the
    /// selected one; what the tabs enable follows from their count
    /// (`counted`).
    pub(crate) fn reopen_tab(&self) {
        let reopened = self.imp().closed.borrow_mut().reopened();
        if let Some(navigation) = reopened {
            self.add_slot(navigation, Opened::Shown);
        }
    }

    /// Whether a closed tab can be opened again.
    pub(crate) fn can_reopen(&self) -> bool {
        !self.imp().closed.borrow().is_empty()
    }

    /// The tabs of a window of their own, where a tab dragged out of this
    /// one goes: shown, without a tab of its own.
    fn torn_off(&self) -> Option<adw::TabView> {
        let opened = self.sibling()?;
        opened.present();
        Some(opened.tab_view())
    }

    /// Moves the tab of `page` into a window of its own.
    pub(crate) fn move_to_new_window(&self, page: &adw::TabPage) {
        if let Some(view) = self.torn_off() {
            self.imp().tab_view.transfer_page(page, &view, 0);
        }
    }

    /// The tab whose menu is open, else the tab shown: what the tab
    /// menu's actions act on.
    fn menu_page(&self) -> Option<adw::TabPage> {
        let imp = self.imp();
        imp.menu_page
            .borrow()
            .clone()
            .or_else(|| imp.tab_view.selected_page())
    }

    /// Opens `items`: a folder in the tab shown, several in a tab each
    /// beside it, the first of them shown, and the files with their apps
    /// -- asked first where that opens more than [`SILENT_OPEN_LIMIT`]
    /// tabs and windows, as upstream asks.
    pub(crate) fn open(&self, items: &[Item]) {
        let (folders, files): (Vec<Item>, Vec<Item>) =
            items.iter().cloned().partition(Item::folder);
        let folders: Vec<PathBuf> = folders.iter().map(Item::path).collect();
        let tabs = if folders.len() > 1 { folders.len() } else { 0 };
        self.confirmed_open(tabs, files.len(), move |window| {
            match folders.as_slice() {
                [] => {}
                [folder] => window.in_slot(|slot| {
                    slot.browser().go(Location::Folder(folder.clone()));
                }),
                [first, rest @ ..] => {
                    // Upstream opens each tab shown in turn, the first
                    // last: the first is shown.
                    let first = window.behind(first);
                    window.opened_behind(rest);
                    let view = &window.imp().tab_view;
                    view.set_selected_page(&view.page(&first));
                }
            }
            for file in &files {
                crate::launcher::open(window, file);
            }
        });
    }

    /// Opens the folders of `items` each in a tab of its own beside the
    /// tab shown, which stays shown, as upstream's Open in New Tab does.
    pub(crate) fn open_in_new_tabs(&self, items: &[Item]) {
        let folders = folders_of(items);
        self.confirmed_open(folders.len(), 0, move |window| {
            window.opened_behind(&folders);
        });
    }

    /// Opens the folders of `items` each in a window of its own, as
    /// upstream's Open in New Window does.
    pub(crate) fn open_in_new_windows(&self, items: &[Item]) {
        let folders = folders_of(items);
        self.confirmed_open(0, folders.len(), move |window| {
            for folder in &folders {
                if let Some(opened) = window.sibling() {
                    opened.add_slot(
                        Navigation::new(Location::Folder(folder.clone())),
                        Opened::Shown,
                    );
                    opened.present();
                }
            }
        });
    }

    /// Opens `folders` in tabs behind the tab shown, in their order.
    fn opened_behind(&self, folders: &[PathBuf]) {
        for folder in folders {
            self.behind(folder);
        }
    }

    /// Opens `folder` in a tab behind the tab shown, after those opened
    /// so; the tab opened.
    fn behind(&self, folder: &Path) -> Slot {
        self.add_slot(
            Navigation::new(Location::Folder(folder.to_path_buf())),
            Opened::Behind,
        )
    }

    /// Runs `open`, which opens `tabs` tabs and `windows` windows, at
    /// once where they are no more than [`SILENT_OPEN_LIMIT`], else once
    /// the person agreed to open them all (upstream's
    /// `show_confirm_multiple`).
    fn confirmed_open<F>(&self, tabs: usize, windows: usize, open: F)
    where
        F: FnOnce(&Self) + 'static,
    {
        if tabs + windows <= SILENT_OPEN_LIMIT {
            open(self);
            return;
        }
        let count = u64::try_from(tabs + windows).unwrap_or(u64::MAX);
        let detail = match (tabs, windows) {
            (0, _) => counted(messages::OPEN_WINDOWS, count, &[]),
            (_, 0) => counted(messages::OPEN_TABS, count, &[]),
            _ => counted(messages::OPEN_TABS_AND_WINDOWS, count, &[]),
        };
        let dialog = adw::AlertDialog::new(
            Some(&messages::translated(messages::OPEN_ALL_QUESTION)),
            Some(&detail),
        );
        label::add_responses(
            &dialog,
            &[
                ("cancel", messages::CANCEL),
                ("open-all", messages::OPEN_ALL),
            ],
            messages::translated,
        );
        dialog.set_default_response(Some("open-all"));
        dialog.set_close_response("cancel");
        let open = std::cell::Cell::new(Some(open));
        dialog.connect_response(
            None,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_, response| {
                    if response == "open-all"
                        && let Some(open) = open.take()
                    {
                        open(&window);
                    }
                }
            ),
        );
        dialog.present(Some(self));
    }

    /// Shows the items in `view` in every tab, and offers the other one.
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
        for slot in self.slots() {
            slot.viewed(view);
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
        self.imp()
            .machine
            .get()
            .map_or_default(|machine| machine.mount_table.clone())
    }

    /// The places the application has said a `.hidden` list past its bound
    /// for in its run; a value of the window's own where it was made
    /// without one, made once and kept for every tab and sibling it makes.
    pub(crate) fn said(&self) -> Arc<Said> {
        said_held(&self.imp().said)
    }

    /// Where the backup's files say what it keeps of the datasets.
    pub(crate) fn backup(&self) -> PathBuf {
        self.imp()
            .machine
            .get()
            .map_or_default(|machine| machine.backup.clone())
    }

    /// The person's trash: the home trash and every other file system's,
    /// found by the window's mount table.
    pub(crate) fn person_trash(&self) -> atomos_trash::Trash {
        atomos_trash::Trash::of_this_process(&glib::user_data_dir(), &self.mount_table())
    }

    /// Where the apps that offer actions on files are installed.
    pub(crate) fn installed(&self) -> PathBuf {
        self.imp()
            .machine
            .get()
            .map_or_default(|machine| machine.installed.clone())
    }

    /// How many readings of the mount table have ended -- one as the
    /// window is made, one at each change the mount monitor says -- a table
    /// that could not be read too, whose reading lists no drive.
    #[must_use]
    pub fn drives_read(&self) -> u32 {
        self.imp().drives_read.get()
    }

    /// Counts a reading of the mount table ended.
    pub(crate) fn drives_read_ended(&self) {
        let imp = self.imp();
        imp.drives_read.set(imp.drives_read.get().saturating_add(1));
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

    /// Shows the context menu of the selection, or of the place where
    /// nothing is selected, at `at` in `view` of the tab `slot` -- opened
    /// from the keyboard, at the first item selected that the view shows
    /// ([`selected_in`]), or else at its middle -- with the actions apps
    /// offer on what it is for ([`crate::file_actions`]), presented by the
    /// tab's host of the context menus ([`atomos_desktop_kit::menu::Host`]).
    pub(crate) fn context_menu(&self, slot: &Slot, view: &gtk::Widget, at: Option<(f64, f64)>) {
        let imp = self.imp();
        let selected = !self.selected().is_empty();
        let own = if selected {
            &*imp.selection_menu
        } else {
            &*imp.background_menu
        };
        let model = crate::file_actions::with_actions(self, own);
        let at = at
            .or_else(|| selected.then(|| selected_in(view)).flatten())
            .unwrap_or((
                f64::from(view.width()) / 2.0,
                f64::from(view.height()) / 2.0,
            ));
        let menu = atomos_desktop_kit::menu::context(&slot.menu_host(), view, &model, Some(at));
        atomos_desktop_kit::menu::open(&menu);
    }

    /// The context menu of a place of the sidebar and of a folder of the
    /// path bar.
    #[must_use]
    pub(crate) fn place_menu(&self) -> gio::MenuModel {
        self.imp().place_menu.get()
    }

    /// The window's own context menus: the selection's and the
    /// background's, as its template makes them.
    #[must_use]
    pub fn own_menus(&self) -> (gio::MenuModel, gio::MenuModel) {
        let imp = self.imp();
        (imp.selection_menu.get(), imp.background_menu.get())
    }

    /// Opens the location entry with `start` typed, its cursor at its end:
    /// `/` or `~/` typed in a view.
    pub(crate) fn edit_location_from(&self, start: &str) {
        let bar = &self.imp().path_bar;
        bar.set_typed_location(start);
        bar.edit_location();
        // The entry has just taken the focus, which selects its text.
        let _ = GtkWindowExt::focus(self)
            .and_then(|focus| focus.dynamic_cast::<gtk::Editable>().ok())
            .inspect(|editable| editable.set_position(-1));
    }

    /// The items selected in the tab shown, in the views' order.
    #[must_use]
    pub fn selected(&self) -> Vec<Item> {
        self.slot().map_or_default(|slot| slot.selected())
    }

    /// The paths of the items selected in the tab shown.
    #[must_use]
    pub fn selected_paths(&self) -> Vec<PathBuf> {
        self.selected().iter().map(Item::path).collect()
    }

    /// Selects the items of the tab shown whose paths are `paths`.
    pub fn select_paths(&self, paths: &[PathBuf]) {
        self.in_slot(|slot| slot.select_paths(paths));
    }

    /// Shows `text` in a toast, with `action` as its button where it has
    /// one; a newer toast takes the place of the one shown (R23.5).
    pub fn toast(&self, text: &str, action: Option<(Label, &str)>) {
        let imp = self.imp();
        let toast = adw::Toast::new(text);
        if let Some((label, name)) = action {
            label::set_toast_button(&toast, label, messages::translated);
            toast.set_action_name(Some(name));
        }
        if let Some(shown) = imp.toast.replace(Some(toast.clone())) {
            shown.dismiss();
        }
        imp.toasts.add_toast(toast);
    }

    /// Writes the setting `key` of the window's settings.
    pub(crate) fn kept(&self, key: &str, value: &glib::Variant) {
        // A key the schema has, with a value of its type: never refused.
        let _ = self.settings().set_value(key, value);
    }
}

#[gtk::template_callbacks]
impl Window {
    /// Shows the View Options' button, or folds it into the primary menu
    /// at the narrowest width: the menu's View Options is offered there
    /// alone.
    pub(crate) fn view_options_folded(&self) {
        let folded = self.folded();
        self.imp().view_options.set_visible(!folded);
        self.action_set_enabled("win.view-options", folded);
    }

    /// Shows the View Options' menu from the primary menu's button, as
    /// their own button shows it: the same menu, its sort and Show Hidden
    /// Files, beside the content still.
    pub(crate) fn view_options_shown(&self) {
        let imp = self.imp();
        let menu = gtk::PopoverMenu::from_model(Some(&*imp.view_menu));
        menu.set_parent(&*imp.unsided);
        menu.connect_closed(|menu| {
            let menu = menu.clone();
            glib::idle_add_local_once(move || menu.unparent());
        });
        menu.popup();
    }

    /// The tab the overview's New Tab asks for (its `create-tab`, bound in
    /// the window's template with the window as its object, so that no
    /// closure holds the window: R6.4), as New Tab opens it.
    #[template_callback]
    fn overview_tab_created(&self, _overview: &adw::TabOverview) -> adw::TabPage {
        let slot = self.new_tab();
        self.imp().tab_view.page(&slot)
    }
}

/// The paths of the folders among `items`, in their order.
fn folders_of(items: &[Item]) -> Vec<PathBuf> {
    items
        .iter()
        .filter(|item| item.folder())
        .map(Item::path)
        .collect()
}

/// The middle of the first item selected that `view` shows, in `view`'s
/// coordinates: where the selection's menu opened from the keyboard
/// points, at the item, as GNOME Files's does
/// (`src/nautilus-list-base.c`, `real_reveal_for_selection_context_menu`)
/// -- not at the view's middle, nor where the pointer happens to rest.
/// The view marks each item's widget selected as it lays it out; none is
/// where the selection lies out of sight.
fn selected_in(view: &gtk::Widget) -> Option<(f64, f64)> {
    let item = first_selected(view)?;
    let bounds = item.compute_bounds(view)?;
    Some((
        f64::from(bounds.x() + bounds.width() / 2.0),
        f64::from(bounds.y() + bounds.height() / 2.0),
    ))
}

/// The first widget under `widget`, in the order the view lays them out,
/// that is shown and marked selected.
fn first_selected(widget: &gtk::Widget) -> Option<gtk::Widget> {
    let mut child = widget.first_child();
    while let Some(here) = child {
        if here.is_mapped() && here.state_flags().contains(gtk::StateFlags::SELECTED) {
            return Some(here);
        }
        if let Some(found) = first_selected(&here) {
            return Some(found);
        }
        child = here.next_sibling();
    }
    None
}

/// The places said that `cell` holds: the application's where it was given
/// one, else one made the first time it is asked and kept in it, so that
/// every ask of one window answers the same value -- never a new one at
/// each, which would say a place again for every tab.
fn said_held(cell: &OnceCell<Arc<Said>>) -> Arc<Said> {
    Arc::clone(cell.get_or_init(Arc::default))
}

#[cfg(test)]
mod tests {
    use std::cell::OnceCell;
    use std::sync::Arc;

    use atomos_files_model::hidden::Said;

    use super::said_held;

    /// Verifies: REQ-SEC-288. Technique: partition. Oracle: specification.
    ///
    /// A window's places said are one value for all it asks of them: the
    /// application's where it was given them, and where not one of its own,
    /// made once and kept, so that its tabs and the windows it makes say a
    /// place once between them (hiddenlists interdiff review 2, finding 1).
    /// Inputs: equivalence partitioning -- a cell given a value, and one
    /// empty, each asked twice. Judged by: the values' identity.
    #[test]
    fn a_window_asked_twice_for_its_places_said_answers_one_value() {
        let given = Arc::new(Said::new());
        let held = OnceCell::from(Arc::clone(&given));
        assert!(Arc::ptr_eq(&said_held(&held), &given));
        assert!(Arc::ptr_eq(&said_held(&held), &given));
        let empty = OnceCell::new();
        let first = said_held(&empty);
        assert!(
            Arc::ptr_eq(&first, &said_held(&empty)),
            "kept, not made anew"
        );
        assert!(!Arc::ptr_eq(&first, &given));
    }
}
