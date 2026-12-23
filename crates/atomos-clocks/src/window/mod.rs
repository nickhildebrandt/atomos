// SPDX-License-Identifier: GPL-3.0-or-later

//! The window (GNOME Clocks 51.0's `Window`, `src/window.vala`,
//! `data/ui/window.ui`, with the header bar of `src/header-bar.vala`): the
//! four faces behind a view switcher -- in the header, or at the bottom
//! below 600 sp -- the standalone page of a world clock, the page of a
//! stopwatch, the page of a ringing alarm, and the toasts.
//!
//! The face shown is written when it changes (F12: upstream delayed it to
//! the window's closing, and lost it on a crash). The window's size and
//! whether it is maximized are the kit's to remember, written as the window
//! closes, as every app of the desktop keeps them (the rulebook, R23.13).
//! The alarms and timers are the alarm service's (decision 0138), which
//! rings them whether the window is open or not (D31): the window shows
//! them and the page of an alarm the service says rings, and says in a
//! toast when the service did not make a change asked of it.
//!
//! Each face selects several items at once, GNOME's selection mode
//! (decision 0267, [`crate::overview`]): the header's toggle, or Ctrl+A,
//! which selects them all, starts it; while it lasts the header says how
//! many are selected in place of the view switcher, "+" is hidden, and an
//! action bar offers Select All and Delete (or the Delete key); Escape,
//! the toggle or another face ends it.
//!
//! Escape is the face's (the stopwatches' and the timers') on the main
//! page, and leaves the standalone page; on a stopwatch's page it is the
//! stopwatch's, and leaves the page once the stopwatch is reset. The
//! ringing page is left by Stop or Snooze alone, where upstream's Escape
//! left it with the alarm ringing.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_clocks_interface::messages::ALARM;
use atomos_clocks_model::clock_face::Format;
use atomos_desktop_kit::selection::{self, Selection};
use atomos_desktop_kit::window_state;

use crate::alarm_face::AlarmFace;
use crate::alarm_item::AlarmItem;
use crate::alarm_service::AlarmService;
use crate::clock::Clock;
use crate::messages::{self, translated};
use crate::overview;
use crate::panel::Panel;
use crate::settings::{self, keys};
use crate::stopwatch_face::StopwatchFace;
use crate::stopwatch_item::StopwatchItem;
use crate::stopwatch_page::StopwatchPage;
use crate::timer_face::TimerFace;
use crate::world_face::WorldFace;
use crate::world_item::WorldItem;

glib::wrapper! {
    /// The window.
    pub struct Window(ObjectSubclass<imp::Window>)
        @extends adw::ApplicationWindow, gtk::ApplicationWindow, gtk::Window, gtk::Widget,
        @implements gio::ActionGroup, gio::ActionMap, gtk::Accessible, gtk::Buildable,
            gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

impl Window {
    /// The window of `application`, its faces kept in `settings` and read
    /// by `clock`, its times written in the clock format `interface` holds.
    #[must_use]
    pub fn new(
        application: &adw::Application,
        settings: &gio::Settings,
        clock: &Clock,
        interface: Option<gio::Settings>,
    ) -> Self {
        let window: Self = glib::Object::builder()
            .property("application", application)
            .property("clock", clock)
            .build();
        let imp = window.imp();
        let _ = imp.settings.set(settings.clone());
        window.follow_format(clock, interface);
        imp.world.attach(clock, settings);
        let service = AlarmService::session();
        imp.alarm.attach(clock, &service);
        imp.stopwatch.attach(clock);
        imp.timer.attach(clock, &service);
        service.connect_refused(glib::clone!(
            #[weak]
            window,
            move || window.not_changed()
        ));
        window.restore(settings);
        // The title is the page's from the start, not the program's name.
        window.page_changed();
        window
    }

    /// Connects the pages, the faces and the keys (from `constructed`).
    fn wire(&self) {
        let imp = self.imp();
        imp.stack.connect_visible_child_name_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.face_changed()
        ));
        imp.navigation_view
            .connect_visible_page_notify(glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_| window.page_changed()
            ));
        imp.world.connect_closure(
            "show-standalone",
            false,
            glib::closure_local!(
                #[weak(rename_to = window)]
                self,
                move |_: WorldFace, item: WorldItem| window.show_standalone(&item)
            ),
        );
        imp.world_subpage.connect_hidden(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.set_seconds(false)
        ));
        imp.stopwatch.connect_closure(
            "show-stopwatch",
            false,
            glib::closure_local!(
                #[weak(rename_to = window)]
                self,
                move |_: StopwatchFace, item: StopwatchItem| window.show_stopwatch(&item)
            ),
        );
        imp.stopwatch_page.connect_delete(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, item| window.delete_stopwatch(item)
        ));
        imp.alarm.connect_closure(
            "ring",
            false,
            glib::closure_local!(
                #[weak(rename_to = window)]
                self,
                move |_: AlarmFace, item: AlarmItem| window.show_ringing(&item)
            ),
        );
        imp.alarm_ringing_panel.connect_dismiss(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.leave_ringing()
        ));
        imp.select_button.connect_toggled(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |button| window.set_selecting(button.is_active())
        ));
        imp.switcher_bar.connect_reveal_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.retitle()
        ));
        for panel in Panel::ALL {
            let selection = self.selection(panel);
            selection.connect_count_notify(glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_| window.selection_changed()
            ));
            selection.connect_items_notify(glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_| window.selectable()
            ));
        }
        self.wire_keys();
        name_toggle(&imp.menu_button);
        let style = adw::StyleManager::for_display(&gtk::prelude::WidgetExt::display(self));
        style.connect_high_contrast_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |style| window.contrast(style.is_high_contrast())
        ));
        self.contrast(style.is_high_contrast());
        self.face_changed();
    }

    /// The window's own keys: Ctrl+A and Delete in the capture phase,
    /// before any widget's own (`selection_key`), and Escape in the bubble
    /// phase, after them (`key_pressed`).
    fn wire_keys(&self) {
        let selection_keys = gtk::EventControllerKey::new();
        selection_keys.set_propagation_phase(gtk::PropagationPhase::Capture);
        selection_keys.connect_key_pressed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |_, key, _, state| window.selection_key(key, state)
        ));
        self.add_controller(selection_keys);
        let keys = gtk::EventControllerKey::new();
        keys.connect_key_pressed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |_, key, _, state| window.key_pressed(key, state)
        ));
        self.add_controller(keys);
    }

    /// Shows the panel `settings` keep, and gives the window the size and
    /// the maximized state they keep, which the kit writes back as it
    /// closes.
    fn restore(&self, settings: &gio::Settings) {
        let panel = Panel::of_word(&settings.string(keys::PANEL)).unwrap_or_default();
        self.imp().stack.set_visible_child_name(panel.word());
        settings::remembered(window_state::remember(self, settings));
    }

    /// Writes times in the clock format `interface` holds, and follows it.
    fn follow_format(&self, clock: &Clock, interface: Option<gio::Settings>) {
        let imp = self.imp();
        let apply = |clock: &Clock, interface: Option<&gio::Settings>| {
            clock.set_twelve_hour(settings::clock_format(interface) == Format::Twelve);
        };
        apply(clock, interface.as_ref());
        if let Some(interface) = &interface {
            interface.connect_changed(
                Some(settings::CLOCK_FORMAT),
                glib::clone!(
                    #[weak]
                    clock,
                    move |interface, _| apply(&clock, Some(interface))
                ),
            );
        }
        let _ = imp.interface.set(interface);
    }

    /// The face shown.
    #[must_use]
    pub fn panel(&self) -> Panel {
        self.imp()
            .stack
            .visible_child_name()
            .and_then(|name| Panel::of_word(&name))
            .unwrap_or_default()
    }

    /// Shows a face, by its name (`win.set-page`).
    pub fn set_page(&self, name: &str) {
        if let Some(panel) = Panel::of_word(name) {
            self.imp().stack.set_visible_child_name(panel.word());
        }
    }

    /// Shows the next face, or the one before (`win.navigate-forward`,
    /// `win.navigate-backward`).
    fn navigate(&self, forward: bool) {
        let panel = self.panel();
        let next = if forward {
            panel.next()
        } else {
            panel.previous()
        };
        self.set_page(next.word());
    }

    /// The face changed: it is written, the header's "new" button follows
    /// it, and it takes the focus (`pane_changed`).
    fn face_changed(&self) {
        self.set_selecting(false);
        let imp = self.imp();
        let panel = self.panel();
        if let Some(settings) = imp.settings.get() {
            settings::written(settings.set_string(keys::PANEL, panel.word()));
        }
        self.header();
        self.selectable();
        self.face(panel).grab_focus();
    }

    /// Makes the header's select toggle sensitive where the face shown has
    /// items to select, as GNOME's apps do, rather than letting it snap
    /// back on an empty face.
    fn selectable(&self) {
        let items = self.selection(self.panel()).items();
        self.imp().select_button.set_sensitive(items != 0);
    }

    /// The face of `panel`.
    fn face(&self, panel: Panel) -> gtk::Widget {
        let imp = self.imp();
        match panel {
            Panel::World => imp.world.get().upcast(),
            Panel::Alarm => imp.alarm.get().upcast(),
            Panel::Stopwatch => imp.stopwatch.get().upcast(),
            Panel::Timer => imp.timer.get().upcast(),
        }
    }

    /// Names the "+" button by what it adds to the face shown, in
    /// upstream's words, which its catalogues translate (R9.5): "Add World
    /// Clock", and "New Alarm", "New Stopwatch" and "New Timer", the titles
    /// of the dialogs the button opens.
    //
    // A mirror, not a binding: the button's name follows the face shown
    // (R4.5).
    fn header(&self) {
        let imp = self.imp();
        let label = translated(match self.panel() {
            Panel::World => messages::ADD_WORLD_CLOCK,
            Panel::Alarm => messages::NEW_ALARM,
            Panel::Stopwatch => messages::NEW_STOPWATCH,
            Panel::Timer => messages::NEW_TIMER,
        });
        imp.new_button.set_tooltip_text(Some(&label));
        imp.new_button
            .update_property(&[gtk::accessible::Property::Label(&label)]);
    }

    /// The store the face shown selects in; none before the world clocks
    /// are read.
    fn selection_store(&self) -> Option<gio::ListStore> {
        let imp = self.imp();
        match self.panel() {
            Panel::World => imp.world.store(),
            Panel::Alarm => Some(imp.alarm.store()),
            Panel::Stopwatch => Some(imp.stopwatch.selection_store()),
            Panel::Timer => Some(imp.timer.store()),
        }
    }

    /// The selection of a face.
    fn selection(&self, panel: Panel) -> Selection {
        let imp = self.imp();
        match panel {
            Panel::World => imp.world.selection(),
            Panel::Alarm => imp.alarm.selection(),
            Panel::Stopwatch => imp.stopwatch.selection(),
            Panel::Timer => imp.timer.selection(),
        }
    }

    /// Whether the face shown selects.
    #[must_use]
    pub fn is_selecting(&self) -> bool {
        self.selection(self.panel()).selecting()
    }

    /// Starts or ends the selection of the face shown: its rows' checks,
    /// the header's count in place of the view switcher, "+" and `win.new`
    /// out of reach, and the action bar; started or ended, nothing is
    /// selected ([`Selection::follow`]). A face without items does not
    /// select.
    pub fn set_selecting(&self, on: bool) {
        let imp = self.imp();
        let on = on
            && self
                .selection_store()
                .is_some_and(|store| store.n_items() != 0);
        for panel in Panel::ALL {
            let selection = self.selection(panel);
            let selecting = on && panel == self.panel();
            if selection.selecting() != selecting {
                selection.set_selecting(selecting);
            }
        }
        // Toggled back where the face does not select: that toggle asks
        // the same again, which changes nothing.
        imp.select_button.set_active(on);
        imp.new_button.set_visible(!on);
        self.action_set_enabled("win.new", !on);
        imp.selection_bar.set_revealed(on);
        imp.switcher_bar.set_visible(!on);
        self.retitle();
        self.selection_changed();
    }

    /// The header's title: the count while the face selects; else the view
    /// switcher, where the window is wide enough that the breakpoints do
    /// not reveal the bottom bar's, and the window's title where they do.
    /// The breakpoints set the bottom bar alone, and the title follows it
    /// here, so that a selection begun at one width and ended at another
    /// leaves the header as the width asks.
    fn retitle(&self) {
        let imp = self.imp();
        let title: Option<gtk::Widget> = if self.is_selecting() {
            Some(self.selection_title().clone().upcast())
        } else if imp.switcher_bar.reveals() {
            None
        } else {
            Some(imp.switcher.get().upcast())
        };
        imp.header_bar.set_title_widget(title.as_ref());
    }

    /// The header's title while the face selects, made once.
    fn selection_title(&self) -> &adw::WindowTitle {
        self.imp()
            .selection_title
            .get_or_init(|| adw::WindowTitle::new("", ""))
    }

    /// The selection changed: the header's count, and Delete only with
    /// something selected.
    fn selection_changed(&self) {
        let count = self.selection(self.panel()).count();
        self.selection_title()
            .set_title(&overview::counted(messages::SELECTED, count as usize));
        self.action_set_enabled("win.delete-selected", self.is_selecting() && count != 0);
    }

    /// Whether the lists are what the window shows: its main page, with
    /// no dialog over it, whose keys Ctrl+A and Delete would reach.
    fn lists(&self) -> bool {
        self.imp().navigation_view.visible_page().as_ref() == Some(&*self.imp().main_page)
            && self.visible_dialog().is_none()
    }

    /// Selects every item of the face shown, starting its selection
    /// (`Ctrl+A`), where the lists are shown.
    pub fn select_all(&self) {
        if !self.lists() {
            return;
        }
        if !self.is_selecting() {
            self.set_selecting(true);
        }
        if let Some(store) = self.selection_store().filter(|_| self.is_selecting()) {
            selection::select_all(&store, true);
        }
    }

    /// Deletes the items selected, which their toast's Undo brings back,
    /// and ends the selection (`Delete`), where the lists are shown.
    pub fn delete_selected(&self) {
        if !self.is_selecting() || !self.lists() {
            return;
        }
        let imp = self.imp();
        match self.panel() {
            Panel::World => imp.world.delete_selected(),
            Panel::Alarm => imp.alarm.delete_selected(),
            Panel::Stopwatch => imp.stopwatch.delete_selected(),
            Panel::Timer => imp.timer.delete_selected(),
        }
        self.set_selecting(false);
    }

    /// Adds to the face shown, as `win.new` does: a place, an alarm, a
    /// stopwatch or a timer.
    pub fn activate_new(&self) {
        let imp = self.imp();
        match self.panel() {
            // The dialogs are the faces' to follow; the window only opens
            // them.
            Panel::World => drop(imp.world.activate_new()),
            Panel::Alarm => drop(imp.alarm.activate_new()),
            Panel::Timer => drop(imp.timer.activate_new()),
            Panel::Stopwatch => drop(imp.stopwatch.activate_new()),
        }
    }

    /// The page shown changed: the window's title and whether it can be
    /// closed follow it (`visible_page_changed`).
    fn page_changed(&self) {
        let imp = self.imp();
        let page = imp.navigation_view.visible_page();
        let ringing = page.as_ref() == Some(&*imp.alarm_subpage);
        let title = if ringing {
            translated(ALARM)
        } else if page.as_ref() == Some(&*imp.world_subpage) {
            imp.world_standalone
                .item()
                .map_or_default(|item| item.title())
        } else if page.as_ref() == Some(&*imp.stopwatch_subpage) {
            imp.stopwatch_page
                .item()
                .map_or_default(|item| item.title())
        } else {
            translated(messages::CLOCKS)
        };
        self.set_title(Some(&title));
        self.set_deletable(!ringing);
    }

    /// Shows a world clock on its own page, with seconds.
    fn show_standalone(&self, item: &WorldItem) {
        let imp = self.imp();
        imp.world_standalone.set_item(Some(item));
        self.set_seconds(true);
        item.update(&self.clock());
        imp.navigation_view.push(&*imp.world_subpage);
    }

    /// Shows a stopwatch on its own page.
    fn show_stopwatch(&self, item: &StopwatchItem) {
        let imp = self.imp();
        imp.stopwatch_page.set_item(Some(item));
        imp.navigation_view.push(&*imp.stopwatch_subpage);
        imp.stopwatch_page.grab_focus();
    }

    /// Deletes the stopwatch of the stopwatch's page, back on the list,
    /// with a toast that offers Undo.
    fn delete_stopwatch(&self, item: &StopwatchItem) {
        let imp = self.imp();
        imp.navigation_view.pop_to_page(&*imp.main_page);
        drop(imp.stopwatch.delete(std::slice::from_ref(item)));
    }

    /// Says in a toast that a change of the alarms or timers was not made.
    fn not_changed(&self) {
        self.imp()
            .toast_overlay
            .add_toast(adw::Toast::new(&translated(messages::NOT_CHANGED)));
    }

    /// Ticks every second, or every minute.
    fn set_seconds(&self, seconds: bool) {
        self.clock().set_seconds(seconds);
    }

    /// Shows the page of a ringing alarm over everything, and the window.
    fn show_ringing(&self, item: &AlarmItem) {
        let imp = self.imp();
        imp.alarm_ringing_panel.set_item(Some(item));
        imp.stack.set_visible_child_name(Panel::Alarm.word());
        let view = &imp.navigation_view;
        if view.visible_page().as_ref() != Some(&*imp.alarm_subpage) {
            view.replace(&[imp.main_page.get(), imp.alarm_subpage.get()]);
        }
        self.present();
    }

    /// The alarm shown stopped ringing: back to the main page, or to the
    /// page of another alarm that still rings.
    fn leave_ringing(&self) {
        let imp = self.imp();
        if let Some(item) = imp.alarm.alarms().into_iter().find(AlarmItem::ringing) {
            imp.alarm_ringing_panel.set_item(Some(&item));
            return;
        }
        imp.alarm_ringing_panel.set_item(None::<&AlarmItem>);
        imp.navigation_view.pop_to_page(&*imp.main_page);
    }

    /// Ctrl+A selects every item and Delete deletes the items selected
    /// (decision 0267), taken in the window's capture phase: in the bubble
    /// phase a focused row's list would take Ctrl+A first -- `GtkListBox`'s
    /// own `select-all` binding, which with no selection mode of its own
    /// selects nothing. An editable with the focus, such as a dialog's
    /// entry, keeps both keys, and so does every widget where no list is
    /// shown or, for Delete, where nothing is selected.
    fn selection_key(
        &self,
        key: gtk::gdk::Key,
        state: gtk::gdk::ModifierType,
    ) -> glib::Propagation {
        let pressed = Some((
            key.to_lower(),
            state & gtk::accelerator_get_default_mod_mask(),
        ));
        let select_all = pressed == gtk::accelerator_parse(crate::keys::SELECT_ALL);
        let delete = pressed == gtk::accelerator_parse(crate::keys::DELETE_SELECTED);
        let editing = gtk::prelude::GtkWindowExt::focus(self)
            .is_some_and(|focus| focus.is::<gtk::Editable>());
        if !(select_all || delete) || editing || !self.lists() {
            return glib::Propagation::Proceed;
        }
        if select_all {
            self.select_all();
        } else if self.selection(self.panel()).count() != 0 && self.is_selecting() {
            self.delete_selected();
        } else {
            return glib::Propagation::Proceed;
        }
        glib::Propagation::Stop
    }

    /// Escape, without Control or Alt (`key_press_cb`).
    fn key_pressed(&self, key: gtk::gdk::Key, state: gtk::gdk::ModifierType) -> glib::Propagation {
        let modifiers = gtk::gdk::ModifierType::CONTROL_MASK | gtk::gdk::ModifierType::ALT_MASK;
        if key != gtk::gdk::Key::Escape || state.intersects(modifiers) {
            return glib::Propagation::Proceed;
        }
        let imp = self.imp();
        let page = imp.navigation_view.visible_page();
        let handled = if page.as_ref() == Some(&*imp.main_page) && self.is_selecting() {
            self.set_selecting(false);
            true
        } else if page.as_ref() == Some(&*imp.main_page) {
            match self.panel() {
                Panel::Stopwatch => imp.stopwatch.escape(),
                Panel::Timer => imp.timer.escape(),
                Panel::World | Panel::Alarm => false,
            }
        } else if page.as_ref() == Some(&*imp.world_subpage) {
            imp.navigation_view.pop()
        } else if page.as_ref() == Some(&*imp.stopwatch_subpage) {
            imp.stopwatch_page.escape() || imp.navigation_view.pop()
        } else {
            false
        };
        if handled {
            glib::Propagation::Stop
        } else {
            glib::Propagation::Proceed
        }
    }

    /// Marks the window `high-contrast` while libadwaita's style is, for
    /// the stylesheet's bolder world clock times (upstream's
    /// `prefers-contrast` query, which GTK 4.18 does not read).
    //
    // A mirror, not a binding: a style class has no property to bind
    // (R4.5).
    fn contrast(&self, high: bool) {
        if high {
            self.add_css_class("high-contrast");
        } else {
            self.remove_css_class("high-contrast");
        }
    }

    /// The world clocks.
    #[must_use]
    pub fn world(&self) -> WorldFace {
        self.imp().world.get()
    }

    /// The alarms.
    #[must_use]
    pub fn alarm(&self) -> AlarmFace {
        self.imp().alarm.get()
    }

    /// The stopwatches.
    #[must_use]
    pub fn stopwatch(&self) -> StopwatchFace {
        self.imp().stopwatch.get()
    }

    /// The page of a stopwatch.
    #[must_use]
    pub fn stopwatch_page(&self) -> StopwatchPage {
        self.imp().stopwatch_page.get()
    }

    /// The timers.
    #[must_use]
    pub fn timer(&self) -> TimerFace {
        self.imp().timer.get()
    }

    /// The page shown: `main`, `standalone`, `stopwatch` or `ringing`.
    #[must_use]
    pub fn page(&self) -> &'static str {
        let imp = self.imp();
        let page = imp.navigation_view.visible_page();
        if page.as_ref() == Some(&*imp.world_subpage) {
            "standalone"
        } else if page.as_ref() == Some(&*imp.stopwatch_subpage) {
            "stopwatch"
        } else if page.as_ref() == Some(&*imp.alarm_subpage) {
            "ringing"
        } else {
            "main"
        }
    }
}

/// Names a menu button's inner toggle button, the one the focus reaches,
/// by the menu button's tooltip: GTK names the menu button alone.
pub(crate) fn name_toggle(button: &gtk::MenuButton) {
    let name = button.tooltip_text().unwrap_or_default();
    // The menu button's one child is its toggle button.
    let mut child = button.first_child();
    while let Some(toggle) = child {
        toggle.update_property(&[gtk::accessible::Property::Label(&name)]);
        child = toggle.next_sibling();
    }
}
