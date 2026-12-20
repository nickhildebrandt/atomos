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
use atomos_desktop_kit::window_state;

use crate::alarm_face::AlarmFace;
use crate::alarm_item::AlarmItem;
use crate::alarm_service::AlarmService;
use crate::clock::Clock;
use crate::messages::{self, translated};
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
        imp.timer.connect_notify_local(
            Some("has-timers"),
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_, _| window.header()
            ),
        );
        let keys = gtk::EventControllerKey::new();
        keys.connect_key_pressed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |_, key, _, state| window.key_pressed(key, state)
        ));
        self.add_controller(keys);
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
        let imp = self.imp();
        let panel = self.panel();
        if let Some(settings) = imp.settings.get() {
            settings::written(settings.set_string(keys::PANEL, panel.word()));
        }
        self.header();
        self.face(panel).grab_focus();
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

    /// Shows the "new" button for the face, named by what it adds; the
    /// timers have one only beside timers.
    //
    // A mirror, not a binding: the button's name follows the face shown,
    // and its visibility the timer face's list as well (R4.5).
    fn header(&self) {
        let imp = self.imp();
        let label = match self.panel() {
            Panel::World => Some(messages::ADD_LOCATION),
            Panel::Alarm => Some(messages::NEW_ALARM),
            Panel::Stopwatch => Some(messages::NEW_STOPWATCH),
            Panel::Timer => imp.timer.has_timers().then_some(messages::NEW_TIMER),
        };
        imp.new_button.set_visible(label.is_some());
        self.action_set_enabled("win.new", label.is_some());
        if let Some(label) = label {
            let label = translated(label);
            imp.new_button.set_tooltip_text(Some(&label));
            imp.new_button
                .update_property(&[gtk::accessible::Property::Label(&label)]);
        }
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
            Panel::Stopwatch => drop(imp.stopwatch.add()),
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
        let _ = imp.stopwatch.delete(item);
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

    /// Escape, without Control or Alt (`key_press_cb`).
    fn key_pressed(&self, key: gtk::gdk::Key, state: gtk::gdk::ModifierType) -> glib::Propagation {
        let modifiers = gtk::gdk::ModifierType::CONTROL_MASK | gtk::gdk::ModifierType::ALT_MASK;
        if key != gtk::gdk::Key::Escape || state.intersects(modifiers) {
            return glib::Propagation::Proceed;
        }
        let imp = self.imp();
        let page = imp.navigation_view.visible_page();
        let handled = if page.as_ref() == Some(&*imp.main_page) {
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
