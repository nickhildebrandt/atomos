// SPDX-License-Identifier: GPL-3.0-or-later

//! The Calculator's window: tabs, each a workspace ([`Sheet`]), the view
//! picker of the selected tab in the header, and the history pane of the
//! selected tab beside them (GNOME Calculator 51.1's `MathWindow`,
//! `src/math-window.vala`; the tabs and the picker are the roadmap's M12.53
//! and M12.54).
//!
//! The header acts on the selected tab: its title is the picker of the
//! tab's view, with the switch that shows or hides its keys; Undo, Redo,
//! Copy, Paste and Clear History are the tab's. A view chosen from the
//! picker or a view's key gives the window the view's default width, as
//! upstream's modes did; selecting a tab of another view does not resize
//! the window. A view chosen on the command line is chosen as the person
//! would.
//!
//! The history pane sits beside the tabs from the two-column width up,
//! shown unless the person hid it there, which the settings keep
//! (`show-history`); below that width it overlays the tabs, starts hidden
//! and closes once a row is used. Only the person's toggle -- the header's
//! button or F9, `win.show-history` -- writes the setting, and only where
//! the pane sits beside the tabs: the width hiding it writes nothing. The
//! Conversion view, which has no display to insert an answer into, has no
//! pane, as upstream's tape was the display's.
//!
//! The tabs follow the HIG and the rulebook's R23.3: the bar shows while
//! there are two or more, the overview and the tab button take its place
//! below the narrow width; a tab's menu moves it to a new window or closes
//! it, and a tab is dragged into another window or out into a new one.
//! Ctrl+W closes the selected tab, and on a window's only tab the window,
//! as its close button does, so that the last window's tab stays in the
//! session (upstream's Ctrl+W closed the window); the last tab closed in
//! the overview leaves it open, to open a tab anew. Shift+Ctrl+T opens the
//! window's last closed tab again, of the [`MOST_CLOSED_TABS`] newest it
//! keeps. Each window and its tabs are kept in the [`Session`], which
//! holds at most [`MOST_TABS`] of them: a tab past them is not opened, the
//! window says why, and the overview offers no new tab.
//!
//! Copy, Paste, Undo and Redo, the window's actions, are a text entry's
//! own while one has the focus -- the history's search, a popover's name:
//! the application's keys are taken before the entry sees them.

mod actions;
mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_calculator_model::text::Text;
use atomos_calculator_model::workspace::worksheet::{
    KeptWindow, LARGEST_SIDE, MOST_TABS, Worksheet,
};
use atomos_desktop_kit::journal;
use atomos_journal::Priority;
use gtk::gdk::Key;

use crate::messages::{self, translated};
use crate::session::Session;
use crate::settings::{View, keys};
use crate::sheet::Sheet;

/// A narrow view's default width, in scale-independent pixels, as upstream.
const NARROW: f64 = 360.0;

/// The most closed tabs a window keeps to open again, each with its whole
/// worksheet: Firefox's default for its own
/// (`browser.sessionstore.max_tabs_undo`).
pub const MOST_CLOSED_TABS: usize = 25;

/// The history pane's width, in scale-independent pixels: the template's
/// `min-sidebar-width` and `max-sidebar-width`.
const PANE: f64 = 280.0;
/// A wide view's default width: its keys wider than the kit's two-column
/// width (`layout::TWO_COLUMN`, 720sp), at which the panels of the wide
/// views set their keys in two columns, and the history pane beside them,
/// so that a wide view opens with its keys side by side, as upstream's 700
/// opened wider than its 699px. The sheet's clamp lets the keys grow to
/// 740.
const WIDE: f64 = 740.0 + PANE;

/// Whether a view turns a part's property on.
type ViewTest = fn(View) -> bool;

glib::wrapper! {
    /// The Calculator's window.
    pub struct Window(ObjectSubclass<imp::Window>)
        @extends adw::ApplicationWindow, gtk::ApplicationWindow, gtk::Window, gtk::Widget,
        @implements gio::ActionGroup, gio::ActionMap, gtk::Accessible, gtk::Buildable,
            gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

impl Window {
    /// A window of the application with one new tab, kept in `session`.
    #[must_use]
    pub fn new(
        application: &adw::Application,
        settings: &gio::Settings,
        session: &Session,
    ) -> Self {
        let window = Self::empty(Some(application.upcast_ref()), settings, session);
        window.open_tab(&Worksheet::default());
        window.set_default_width(default_width(window.view()));
        window
    }

    /// A window of the application with one new tab, kept in `session`,
    /// where the session has room for a tab; none where it has not, which
    /// its first window says.
    #[must_use]
    pub fn added(
        application: &adw::Application,
        settings: &gio::Settings,
        session: &Session,
    ) -> Option<Self> {
        if session.has_room() {
            Some(Self::new(application, settings, session))
        } else {
            session.said_full();
            None
        }
    }

    /// A window as the session kept it: its size, and its tabs.
    #[must_use]
    pub fn restored(
        application: &adw::Application,
        settings: &gio::Settings,
        session: &Session,
        kept: &KeptWindow,
    ) -> Self {
        let window = Self::empty(Some(application.upcast_ref()), settings, session);
        for worksheet in &kept.sheets {
            window.open_tab(worksheet);
        }
        let tab_view = &window.imp().tab_view;
        if let Ok(selected) = i32::try_from(kept.selected)
            && selected < tab_view.n_pages()
        {
            tab_view.set_selected_page(&tab_view.nth_page(selected));
        }
        window.set_default_size(kept.width, kept.height);
        window.set_maximized(kept.maximised);
        window
    }

    /// A window without a tab, for a tab moved into it.
    fn empty(
        application: Option<&gtk::Application>,
        settings: &gio::Settings,
        session: &Session,
    ) -> Self {
        let window: Self = glib::Object::builder()
            .property("application", application)
            .property("settings", settings)
            .build();
        window.imp().session.replace(session.clone());
        session.adopt(&window);
        window.made();
        window
    }

    /// Connects the window's parts: the picker, the tabs, the actions and
    /// the keys.
    fn made(&self) {
        let imp = self.imp();
        name_toggle(&imp.primary_menu);
        self.fill_picker();
        self.follow_tabs();
        actions::add(self);
        self.bind_view();
        self.add_keys();
        imp.split_view.connect_collapsed_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.place_history()
        ));
        for property in ["default-width", "default-height", "maximized"] {
            self.connect_notify_local(Some(property), |window, _| window.session_changed());
        }
        self.view_changed();
        self.tabs_counted();
    }

    /// Fills the view picker: a row per view, with its icon, its name and
    /// what it is for, under its group's heading, which the template
    /// holds.
    fn fill_picker(&self) {
        let imp = self.imp();
        for view in View::ALL {
            let row = adw::ActionRow::builder()
                .title(translated(view_name(view)))
                .subtitle(translated(view_description(view)))
                .activatable(true)
                .action_name("win.view")
                .action_target(&view.word().to_variant())
                .build();
            row.add_prefix(&gtk::Image::from_icon_name(view_icon(view)));
            let chosen = gtk::Image::from_icon_name("object-select-symbolic");
            chosen.set_accessible_role(gtk::AccessibleRole::Presentation);
            self.bind_property("view", &chosen, "opacity")
                .transform_to(move |_, shown: View| Some(if shown == view { 1.0 } else { 0.0 }))
                .sync_create()
                .build();
            row.add_suffix(&chosen);
            imp.view_list.append(&row);
        }
        imp.view_list.connect_row_activated(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, _| window.imp().view_popover.popdown()
        ));
    }

    /// Follows the tabs: the selected one, their titles, closing, moving
    /// between windows and their menu.
    fn follow_tabs(&self) {
        let tab_view = &self.imp().tab_view;
        // Alt with a digit writes a subscript digit, and Ctrl+Home and
        // Ctrl+End move in the display (`crate::keys`).
        tab_view.remove_shortcuts(
            adw::TabViewShortcuts::ALT_DIGITS
                | adw::TabViewShortcuts::ALT_ZERO
                | adw::TabViewShortcuts::CONTROL_HOME
                | adw::TabViewShortcuts::CONTROL_END
                | adw::TabViewShortcuts::CONTROL_SHIFT_HOME
                | adw::TabViewShortcuts::CONTROL_SHIFT_END,
        );
        tab_view.connect_selected_page_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.selected_changed()
        ));
        tab_view.connect_page_attached(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |tab_view, page, _| {
                titled(tab_view, page);
                if let Ok(sheet) = page.child().downcast::<Sheet>() {
                    window.imp().history_stack.add_child(&sheet.history_view());
                }
                window.tabs_counted();
                window.session_changed();
            }
        ));
        tab_view.connect_page_detached(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |tab_view, page, _| {
                if let Ok(sheet) = page.child().downcast::<Sheet>() {
                    let pane = sheet.history_view();
                    if pane.parent().as_ref() == Some(window.imp().history_stack.upcast_ref()) {
                        window.imp().history_stack.remove(&pane);
                    }
                }
                window.tabs_counted();
                // A window being destroyed detaches its tabs too: only an
                // open window closes with its last tab, and not while its
                // overview is open, which shows that no tab is left and
                // opens one anew, as libadwaita's own demonstration does.
                if tab_view.n_pages() > 0 {
                    window.session_changed();
                } else if window.is_visible() && !window.imp().tab_overview.is_open() {
                    window.close();
                }
            }
        ));
        tab_view.connect_page_reordered(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, _, _| window.session_changed()
        ));
        tab_view.connect_close_page(glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |_, page| {
                if let Ok(sheet) = page.child().downcast::<Sheet>() {
                    window.keep_closed(sheet.worksheet());
                }
                glib::Propagation::Proceed
            }
        ));
        tab_view.connect_create_window(glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or]
            None,
            move |_| {
                let created = window.emptied();
                created.present();
                Some(created.imp().tab_view.get())
            }
        ));
        tab_view.connect_setup_menu(|tab_view, page| {
            // The tab menu acts on the tab it was opened on.
            if let Some(page) = page {
                tab_view.set_selected_page(page);
            }
        });
        let tab_view = self.imp().tab_view.get();
        let settings = self.settings();
        let session = self.imp().session.borrow().clone();
        // The overview offers a new tab only where one may open; a window
        // made while others were not yet shown asks again as it opens.
        self.imp().tab_overview.connect_open_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.room_changed(window.imp().session.borrow().has_room())
        ));
        self.imp().tab_overview.connect_create_tab(move |_| {
            let sheet = opened_in(&tab_view, &settings, &session, &Worksheet::default());
            tab_view.page(&sheet)
        });
    }

    /// Follows the number of tabs: a window's only tab has no other window
    /// to move to, and no tab button to show, as the bar hides itself.
    fn tabs_counted(&self) {
        let imp = self.imp();
        let several = imp.tab_view.n_pages() > 1;
        self.action_set_enabled("win.move-tab-to-new-window", several);
        imp.tab_button.set_visible(several);
        // The session counts the shown windows' tabs, this one's among
        // them once it is shown.
        let session = imp.session.borrow().clone();
        session.tabs_counted();
        self.room_changed(session.has_room());
    }

    /// Offers a new tab in the overview where `room` says one may open.
    pub(crate) fn room_changed(&self, room: bool) {
        self.imp().tab_overview.set_enable_new_tab(room);
    }

    /// Says that no tab opens, as the windows hold as many as a session
    /// keeps.
    pub(crate) fn said_full(&self) {
        self.toast(&messages::text(&Text::with(
            messages::TABS_TOO_MANY,
            &[&MOST_TABS.to_string()],
        )));
    }

    /// A new window without a tab, of the window's application, settings
    /// and session.
    fn emptied(&self) -> Self {
        Self::empty(
            GtkWindowExt::application(self).as_ref(),
            &self.settings(),
            &self.imp().session.borrow(),
        )
    }

    /// Opens a tab of a workspace after the selected one, and selects it;
    /// where the session holds as many tabs as it keeps, says so instead.
    pub fn open_tab(&self, worksheet: &Worksheet) {
        if self.imp().session.borrow().has_room() {
            self.opened(worksheet);
        } else {
            self.said_full();
        }
    }

    /// Opens a tab of a workspace after the selected one, selects it, and
    /// returns it.
    fn opened(&self, worksheet: &Worksheet) -> Sheet {
        let imp = self.imp();
        opened_in(
            &imp.tab_view,
            &self.settings(),
            &imp.session.borrow(),
            worksheet,
        )
    }

    /// Keeps a closed tab's worksheet to open again, the oldest let go past
    /// [`MOST_CLOSED_TABS`].
    fn keep_closed(&self, worksheet: Worksheet) {
        let mut closed = self.imp().closed.borrow_mut();
        if closed.len() == MOST_CLOSED_TABS {
            closed.remove(0);
        }
        closed.push(worksheet);
    }

    /// Opens the window's last closed tab again, as Shift+Ctrl+T does.
    /// Where the session holds as many tabs as it keeps, the closed tab
    /// stays kept, and the window says so.
    fn reopen_tab(&self) {
        let imp = self.imp();
        let room = imp.session.borrow().has_room();
        let closed = imp.closed.borrow_mut().pop_if(|_| room);
        match closed {
            Some(worksheet) => {
                self.opened(&worksheet);
            }
            None if !imp.closed.borrow().is_empty() => self.said_full(),
            None => {}
        }
    }

    /// Closes the selected tab, as Ctrl+W does; a window's only tab closes
    /// the window, as its close button does, so that the last window's
    /// stays in the session.
    fn close_tab(&self) {
        let tab_view = &self.imp().tab_view;
        match tab_view.selected_page() {
            Some(page) if tab_view.n_pages() > 1 => tab_view.close_page(&page),
            _ => self.close(),
        }
    }

    /// Moves the selected tab into a new window.
    fn move_tab_to_new_window(&self) {
        // The action is enabled with two tabs or more, one of them selected.
        let tab_view = &self.imp().tab_view;
        let created = tab_view.selected_page().map(|page| {
            let created = self.emptied();
            tab_view.transfer_page(&page, &created.imp().tab_view, 0);
            created
        });
        created.iter().for_each(GtkWindowExt::present);
    }

    /// The selected tab; none where the window has none -- its last closed
    /// in the overview, which stays open for a new one -- and then every
    /// action and key on the tab does nothing.
    #[must_use]
    pub fn sheet(&self) -> Option<Sheet> {
        self.imp()
            .tab_view
            .selected_page()
            .and_then(|page| page.child().downcast::<Sheet>().ok())
    }

    /// The tabs, in their order.
    #[must_use]
    pub fn sheets(&self) -> Vec<Sheet> {
        let tab_view = &self.imp().tab_view;
        (0..tab_view.n_pages())
            .filter_map(|position| tab_view.nth_page(position).child().downcast::<Sheet>().ok())
            .collect()
    }

    /// The tabs' view.
    #[must_use]
    pub fn tab_view(&self) -> adw::TabView {
        self.imp().tab_view.get()
    }

    /// The window as the session keeps it; none without a tab.
    #[must_use]
    pub fn kept(&self) -> Option<KeptWindow> {
        let sheets: Vec<Worksheet> = self.sheets().iter().map(Sheet::worksheet).collect();
        if sheets.is_empty() {
            return None;
        }
        let tab_view = &self.imp().tab_view;
        let selected = tab_view
            .selected_page()
            .and_then(|page| usize::try_from(tab_view.page_position(&page)).ok())
            .unwrap_or(0);
        Some(KeptWindow {
            width: self.default_width().clamp(1, LARGEST_SIDE),
            height: self.default_height().clamp(1, LARGEST_SIDE),
            maximised: self.is_maximized(),
            selected,
            sheets,
        })
    }

    /// Tells the session that the window changed.
    fn session_changed(&self) {
        self.imp().session.borrow().changed();
    }

    /// Writes the session as the window closes.
    fn closing(&self) {
        let session = self.imp().session.borrow().clone();
        session.closing(self);
    }

    /// Follows the selected tab: the view, the keypad's switch, undo and
    /// redo, and its history pane.
    fn selected_changed(&self) {
        let imp = self.imp();
        for binding in imp.bound.take() {
            binding.unbind();
        }
        for (object, handler) in imp.followed.take() {
            object.disconnect(handler);
        }
        let Some(sheet) = imp
            .tab_view
            .selected_page()
            .and_then(|page| page.child().downcast::<Sheet>().ok())
        else {
            return;
        };
        let equation = sheet.equation();
        let bound = vec![
            sheet
                .bind_property("keypad", self, "keypad")
                .bidirectional()
                .sync_create()
                .build(),
            equation
                .bind_property("can-undo", self, "can-undo")
                .sync_create()
                .build(),
            equation
                .bind_property("can-redo", self, "can-redo")
                .sync_create()
                .build(),
        ];
        imp.bound.replace(bound);
        let handler = sheet.connect_view_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |sheet| window.mirror_view(sheet.view())
        ));
        imp.followed
            .replace(vec![(sheet.clone().upcast(), handler)]);
        imp.history_stack.set_visible_child(&sheet.history_view());
        self.mirror_view(sheet.view());
        self.session_changed();
    }

    /// Shows the selected tab's view without choosing it.
    fn mirror_view(&self, view: View) {
        let imp = self.imp();
        imp.mirroring.set(true);
        self.set_view(view);
        imp.mirroring.set(false);
    }

    /// Follows a view the person chose: the selected tab shows it, and the
    /// window takes its default width.
    fn view_chosen(&self, view: View) {
        if let Some(sheet) = self.sheet() {
            sheet.set_view(view);
            self.set_default_width(default_width(view));
        }
    }

    /// Binds the parts of the header each view shows to the view: the
    /// picker's title, undo, redo and the history's toggle.
    fn bind_view(&self) {
        let imp = self.imp();
        self.bind_property("view", &*imp.view_button, "label")
            .transform_to(|_, view: View| Some(translated(view_name(view))))
            .sync_create()
            .build();
        let shown: [(&glib::Object, ViewTest); 3] = [
            (imp.undo_button.upcast_ref(), |view| {
                view != View::Conversion
            }),
            (imp.redo_slot.upcast_ref(), |view| view != View::Conversion),
            (imp.history_button.upcast_ref(), |view| {
                view != View::Conversion
            }),
        ];
        for (target, shown) in shown {
            self.bind_property("view", target, "visible")
                .transform_to(move |_, view: View| Some(shown(view)))
                .sync_create()
                .build();
        }
    }

    /// Follows the view where no binding can: the history pane's place,
    /// and the actions the Conversion view has not (upstream's
    /// `mode_changed_cb`, whose other parts are bindings).
    //
    // A mirror, not a binding: the pane's place follows the width and the
    // settings too, and an action the class installs is enabled by the
    // widget, not by a property.
    fn view_changed(&self) {
        let converting = self.view() == View::Conversion;
        self.place_history();
        self.action_set_enabled("win.insert-answer", !converting);
    }

    /// Shows the history pane as the view and the settings say: beside the
    /// tabs as the person last chose, over them hidden until asked for,
    /// and in the Conversion view not at all.
    ///
    /// libadwaita hides the pane at once as the width collapses it, and
    /// shows it as the width lets it beside the tabs again; a pane the
    /// person or the view hid is pinned, so that the width leaves it
    /// hidden.
    fn place_history(&self) {
        let split_view = &self.imp().split_view;
        let beside = self.view() != View::Conversion && self.settings().boolean(keys::SHOW_HISTORY);
        split_view.set_pin_sidebar(!beside);
        split_view.set_show_sidebar(beside && !split_view.is_collapsed());
    }

    /// Shows or hides the history pane as the person asked, and keeps the
    /// choice where the pane sits beside the tabs.
    fn show_history(&self, shown: bool) {
        let split_view = &self.imp().split_view;
        if split_view.is_collapsed() {
            split_view.set_show_sidebar(shown);
        } else {
            written(self.settings().set_boolean(keys::SHOW_HISTORY, shown));
            self.place_history();
        }
    }

    /// Adds the keys the window takes before its children, and hands them
    /// to the selected tab.
    fn add_keys(&self) {
        let keys = gtk::EventControllerKey::new();
        keys.connect_key_pressed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |_, keyval, _, state| {
                if window
                    .sheet()
                    .is_some_and(|sheet| sheet.key_pressed(keyval, state))
                {
                    glib::Propagation::Stop
                } else {
                    glib::Propagation::Proceed
                }
            }
        ));
        keys.connect_key_released(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, keyval, _, _| {
                if let Some(sheet) = window.sheet()
                    && (keyval == Key::Shift_L || keyval == Key::Shift_R)
                {
                    sheet.set_inverse(false);
                }
            }
        ));
        self.add_controller(keys);
    }

    /// Says a failed action in a toast.
    pub(crate) fn toast(&self, message: &str) {
        self.imp().toasts.add_toast(adw::Toast::new(message));
    }

    /// Puts an equation in the selected tab's display, as `--equation`
    /// does.
    pub fn enter(&self, equation: Option<&str>) {
        if let (Some(text), Some(sheet)) = (equation, self.sheet()) {
            sheet.equation().set_text(text);
        }
    }

    /// Shows a view the command line asked for, as the person would choose
    /// it.
    pub fn show_view(&self, view: Option<View>) {
        if let Some(view) = view {
            self.set_view(view);
        }
    }

    /// Gives the window its content's height while the person has not
    /// sized it: the content's natural height at `width`, taken as a window
    /// is mapped, at the width it opens at ([`Self::fit_as_mapped`]), and
    /// after every layout of a window still of its content's height, at the
    /// width it was laid out at -- a view chosen among them. A window the
    /// person sized, or one the session opened at its kept size, keeps its
    /// height, and its keys scroll where they need more (`keys`).
    ///
    /// After every layout, since the parts take the style and the
    /// breakpoints of their width only when they are laid out at it -- the
    /// clamp's size class, which sets the margins, among them: a view's
    /// height is known then, and the window is laid out at it in the next
    /// frame.
    ///
    /// Upstream's window is never shorter than 616 (`height-request` in
    /// `src/ui/math-window.blp`), which its history tape fills: the tape is
    /// a scrolled list above the display that expands
    /// (`src/ui/history-view.blp`). Here the history is the pane beside the
    /// keys, and nothing would fill a window of upstream's height, which
    /// left a quarter of it empty below the keys.
    fn follow_content(&self, width: i32) {
        if !self.untouched() {
            return;
        }
        let (_, natural, _, _) = self.measure(gtk::Orientation::Vertical, width);
        if self.imp().fitted.get() != Some(natural) {
            self.imp().fitted.set(Some(natural));
            self.set_default_height(natural);
        }
    }

    /// Gives a window the person has not sized its content's height as it
    /// is mapped, before its first frame, at the width it opens at -- its
    /// view's, the command line's among them, or, for a window a tab was
    /// moved into, which has none of its own, its natural width, at which
    /// GTK opens it: laid out once there, as its first frame will be, its
    /// parts take that width's style -- the clamp's size class, which sets
    /// the display's margins, and the breakpoint that folds the history
    /// pane -- and the window takes their height in that layout
    /// ([`Self::follow_content`]). Measured before, the Basic window asked
    /// for 12 more than its parts then needed, was drawn at that height in
    /// its first frame and refitted in the next: a compositor centres a
    /// window by its first frame, so it stood 6 above its place, or not, as
    /// the frames fell (effectred's cause G).
    pub(super) fn fit_as_mapped(&self) {
        if !self.untouched() {
            return;
        }
        let width = match self.default_width() {
            width if width > 0 => width,
            _ => self.measure(gtk::Orientation::Horizontal, -1).1,
        };
        let (_, natural, _, _) = self.measure(gtk::Orientation::Vertical, width);
        self.allocate(width, natural, -1, None);
    }

    /// Whether the window is as high as it last took from its content, or,
    /// before it first did, opens at no height of its own: a window the
    /// person has not sized.
    fn untouched(&self) -> bool {
        let height = self.default_height();
        self.imp()
            .fitted
            .get()
            .map_or(height <= 0, |fitted| fitted == height)
    }

    /// Runs one of the own actions of the text entry with the focus, where
    /// one has it; whether one had.
    fn in_text(&self, action: &str) -> bool {
        let Some(text) = GtkWindowExt::focus(self).and_downcast::<gtk::Text>() else {
            return false;
        };
        // Every text entry has the action; disabled, as Copy without a
        // selection is, it does nothing, as the entry's own key would.
        let _ = text.activate_action(action, None);
        true
    }

    /// Copies what has the focus: a text entry's selection, a row of the
    /// history's answer, or the display.
    fn copy(&self) {
        if self.in_text("clipboard.copy") {
            return;
        }
        let Some(sheet) = self.sheet() else {
            return;
        };
        match sheet.history_view().focused() {
            Some(item) => self.clipboard().set_text(&item.answer()),
            None => sheet.equation().copy(&self.clipboard()),
        }
    }

    /// Inserts a history row's answer at the cursor, and gives the display
    /// the focus; the pane, where it overlays the tabs, closes.
    fn insert_answer(&self, answer: &str) {
        let imp = self.imp();
        let Some(sheet) = self.sheet() else {
            return;
        };
        sheet.insert_answer(answer);
        if imp.split_view.is_collapsed() {
            imp.split_view.set_show_sidebar(false);
        }
    }

    /// Pastes into the text entry with the focus, or the display, or the
    /// converter in the Conversion view.
    fn paste(&self) {
        if self.in_text("clipboard.paste") {
            return;
        }
        let Some(sheet) = self.sheet() else {
            return;
        };
        if self.view() == View::Conversion {
            sheet.converter().paste();
        } else {
            sheet.equation().paste(&self.clipboard());
        }
    }

    /// Undoes in the text entry with the focus, or the display outside the
    /// Conversion view.
    fn undo(&self) {
        if !self.in_text("text.undo")
            && self.view() != View::Conversion
            && let Some(sheet) = self.sheet()
        {
            sheet.equation().undo();
        }
    }

    /// Redoes in the text entry with the focus, or the display outside the
    /// Conversion view.
    fn redo(&self) {
        if !self.in_text("text.redo")
            && self.view() != View::Conversion
            && let Some(sheet) = self.sheet()
        {
            sheet.equation().redo();
        }
    }

    /// Empties the selected tab's history.
    fn clear_history(&self) {
        if let Some(sheet) = self.sheet() {
            sheet.clear_history();
        }
    }

    /// Shows the preferences over the window, as `app.preferences` does.
    pub fn show_preferences(&self) {
        let imp = self.imp();
        let dialog = imp
            .preferences
            .get_or_init(|| crate::preferences::Preferences::new(&self.settings()));
        dialog.pop_subpage();
        dialog.present(Some(self));
    }
}

/// A view's name, the picker's title.
const fn view_name(view: View) -> atomos_gettext::Message {
    match view {
        View::Basic => messages::BASIC,
        View::Scientific => messages::SCIENTIFIC,
        View::Programming => messages::PROGRAMMING,
        View::Financial => messages::FINANCIAL,
        View::Conversion => messages::CONVERSION,
    }
}

/// What a view is for, under its name in the picker.
const fn view_description(view: View) -> atomos_gettext::Message {
    match view {
        View::Basic => messages::BASIC_DESCRIPTION,
        View::Scientific => messages::SCIENTIFIC_DESCRIPTION,
        View::Programming => messages::PROGRAMMING_DESCRIPTION,
        View::Financial => messages::FINANCIAL_DESCRIPTION,
        View::Conversion => messages::CONVERSION_DESCRIPTION,
    }
}

/// A view's icon, the Calculator's own (`data/icons/`).
#[must_use]
pub const fn view_icon(view: View) -> &'static str {
    match view {
        View::Basic => "calculator-basic-symbolic",
        View::Scientific => "calculator-scientific-symbolic",
        View::Programming => "calculator-programming-symbolic",
        View::Financial => "calculator-financial-symbolic",
        View::Conversion => "calculator-conversion-symbolic",
    }
}

/// Opens a tab of a workspace in `tab_view` after the selected one,
/// selects it, and returns it. Its changes reach `session`, the one every
/// window of the application shares, wherever the tab moves.
fn opened_in(
    tab_view: &adw::TabView,
    settings: &gio::Settings,
    session: &Session,
    worksheet: &Worksheet,
) -> Sheet {
    let sheet = Sheet::new(settings, worksheet);
    let page = match tab_view.selected_page() {
        Some(selected) => tab_view.insert(&sheet, tab_view.page_position(&selected) + 1),
        None => tab_view.append(&sheet),
    };
    page.set_icon(Some(&gio::ThemedIcon::new(view_icon(sheet.view()))));
    sheet.connect_view_notify(glib::clone!(
        #[weak]
        page,
        move |sheet| page.set_icon(Some(&gio::ThemedIcon::new(view_icon(sheet.view()))))
    ));
    let session = session.clone();
    sheet.connect_changed(move |_| session.changed());
    tab_view.set_selected_page(&page);
    sheet.focus_display();
    sheet
}

/// A view's default width, in pixels: narrow for the Basic and the
/// Conversion view, as upstream.
fn default_width(view: View) -> i32 {
    let width = if view.model().is_wide() { WIDE } else { NARROW };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a window's width in pixels"
    )]
    let pixels = adw::LengthUnit::Sp.to_px(width, None) as i32;
    pixels
}

/// Titles a tab "Worksheet" with the lowest number no other tab of the
/// window has, unless its own is free.
fn titled(tab_view: &adw::TabView, page: &adw::TabPage) {
    let others: Vec<String> = (0..tab_view.n_pages())
        .map(|position| tab_view.nth_page(position))
        .filter(|other| other != page)
        .map(|other| other.title().to_string())
        .collect();
    let title = page.title();
    if !title.is_empty() && !others.iter().any(|other| *other == title) {
        return;
    }
    // Of one more number than there are other tabs, one is free.
    let free = (1..=others.len() + 1)
        .map(|number| messages::text(&Text::with(messages::WORKSHEET, &[&number.to_string()])))
        .find(|title| !others.contains(title))
        .unwrap_or_default();
    page.set_title(&free);
}

/// Says in the journal a setting that could not be written.
fn written(result: Result<(), glib::BoolError>) {
    if let Err(error) = result {
        journal::failed(Priority::Warning, "a setting could not be written", &error);
    }
}

/// Names a menu button's inner toggle button, the one the focus reaches,
/// by the menu button's tooltip: GTK names the menu button alone, and an
/// icon names nothing.
fn name_toggle(button: &gtk::MenuButton) {
    let name = button.tooltip_text().unwrap_or_default();
    // The menu button's one child is its toggle button.
    let mut child = button.first_child();
    while let Some(toggle) = child {
        toggle.update_property(&[gtk::accessible::Property::Label(&name)]);
        child = toggle.next_sibling();
    }
}
