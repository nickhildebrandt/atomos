// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/panel.js`; ported to Rust and GTK 4, the providers' live items
//! and keep awake added.
//!
//! The top bar: gnome-shell's `Panel` (`js/ui/panel.js`) -- the
//! Activities button with the workspace indicator, which opens and leaves
//! the overview (`panel.toggle-overview`); the clock, which opens the date
//! menu; and the system area at the right: the
//! providers' live items (decision 0262) -- a running timer, a stopwatch,
//! a ringing alarm, each its icon and its time, its buttons in a popover
//! -- and the quick settings' button, its indicators beside it, which opens
//! the quick settings menu ([`crate::quick_settings_menu`]); a scroll over
//! its volume moves the output's level, and the machine kept awake from
//! there is held in this window's application (roadmap M12.41) and shown
//! among the indicators. The compositor gives it the output's width and
//! keeps the windows below its height.

mod imp;

use glib::subclass::prelude::*;
use gtk::prelude::*;

use crate::calendar::Calendar;
use crate::provided::Provided;
use crate::provided_item::ProvidedItem;
use crate::state::State;
use crate::wall_clock::WallClock;

glib::wrapper! {
    /// The top bar's window.
    pub struct Panel(ObjectSubclass<imp::Panel>)
        @extends gtk::Window, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Native,
            gtk::Root, gtk::ShortcutManager;
}

impl Panel {
    /// The top bar of `application`, showing `state`, the time of `clock`
    /// and the month of `calendar`, which follows the clock's day.
    #[must_use]
    pub fn new(
        application: &impl IsA<gtk::Application>,
        state: &State,
        clock: &WallClock,
        calendar: &Calendar,
    ) -> Self {
        let panel: Self = glib::Object::builder()
            .property("application", application)
            .property("state", state)
            .property("clock", clock)
            .property("calendar", calendar)
            .build();
        // Keeping awake is held in the top bar's application, which shows
        // it.
        state.quick_settings().set_application(application);
        clock.connect_today_notify(glib::clone!(
            #[weak]
            calendar,
            move |clock| calendar.set_today(clock.date())
        ));
        panel
    }

    /// The clock's button, which opens the date menu.
    #[must_use]
    pub fn clock_button(&self) -> gtk::MenuButton {
        self.imp().clock_button.get()
    }

    /// The quick settings' button, which opens their menu.
    #[must_use]
    pub fn quick_settings_button(&self) -> gtk::MenuButton {
        self.imp().quick_settings_button.get()
    }

    /// The indicator that the machine is kept awake, beside the quick
    /// settings' others.
    #[must_use]
    pub fn keep_awake_indicator(&self) -> gtk::Image {
        self.imp().keep_awake_indicator.get()
    }

    /// The Activities button.
    #[must_use]
    pub fn activities(&self) -> gtk::ToggleButton {
        self.imp().activities.get()
    }

    /// The workspace indicator.
    #[must_use]
    pub fn dots(&self) -> crate::workspace_dots::WorkspaceDots {
        self.imp().dots.get()
    }

    /// The output's volume among the quick settings' indicators.
    #[must_use]
    pub fn volume(&self) -> gtk::Image {
        self.imp().volume.get()
    }
}

/// The action a live item's button runs: its item's position in the list
/// and the button's, `(uu)`.
pub const RUN_LIVE_ACTION: &str = "panel.run-live-action";

/// The widget of a live item at `position`: a button with its icon and its
/// time -- its title where it has no time -- which opens a menu headed by
/// its title of a row for each of its buttons, each running
/// [`RUN_LIVE_ACTION`]. An item the person gave a label colour (decision
/// 0267) is marked by the kit's round swatch in it, before its time, as its
/// app's row is; its text stays the bar's white, as gnome-shell writes every
/// text of its bar, and its name what the button is called: a text written
/// in a colour falls below 4.5:1 on the bar's fills of a pressed button
/// (libadwaita's red 4.0:1 on the active fill), where the swatch keeps 3:1.
/// The list holds nothing but
/// [`ProvidedItem`]s; an object of another type gets an empty child rather
/// than a panic.
#[must_use]
pub fn live_item(item: &glib::Object, position: u32) -> gtk::Widget {
    let Some(item) = item.downcast_ref::<ProvidedItem>() else {
        return gtk::FlowBoxChild::new().upcast();
    };
    let held = item.item();
    let content = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    if let Some(icon) = item.icon() {
        content.append(&gtk::Image::from_gicon(&icon));
    }
    if held.colour.is_some() {
        content.append(
            &gtk::Box::builder()
                .valign(gtk::Align::Center)
                .css_classes(["colour-swatch"])
                .build(),
        );
    }
    atomos_desktop_kit::colour::apply(&content, held.colour);
    // A title shown in place of a time is cut short: the bar is no place
    // for an app's long name.
    let label = gtk::Label::builder()
        .ellipsize(gtk::pango::EllipsizeMode::End)
        .max_width_chars(20)
        .build();
    item.bind_property("text", &label, "label")
        .transform_to(|binding, text: String| {
            let item = binding.source()?.downcast::<ProvidedItem>().ok()?;
            Some(if text.is_empty() { item.title() } else { text })
        })
        .sync_create()
        .build();
    label.add_css_class("numeric");
    content.append(&label);
    let section = gio::Menu::new();
    for (index, button) in (0_u32..).zip(held.buttons) {
        #[expect(
            clippy::disallowed_methods,
            reason = "a button another app provides to the panel, in that app's own words (ci/owners.tsv)"
        )]
        let row = gio::MenuItem::new(Some(&button.label), None);
        row.set_action_and_target_value(
            Some(RUN_LIVE_ACTION),
            Some(&(position, index).to_variant()),
        );
        section.append_item(&row);
    }
    let menu = gio::Menu::new();
    menu.append_section(Some(&item.title()), &section);
    let mut classes = vec!["panel-button", "live-item"];
    if item.urgent() {
        classes.push("urgent");
    }
    let button = gtk::MenuButton::builder()
        .child(&content)
        .always_show_arrow(false)
        .tooltip_text(item.title())
        .css_classes(classes)
        .menu_model(&menu)
        .build();
    button.update_property(&[gtk::accessible::Property::Label(&item.title())]);
    atomos_desktop_kit::accessible::name_toggle(&button);
    gtk::FlowBoxChild::builder()
        .child(&button)
        .focusable(false)
        .build()
        .upcast()
}

/// Runs the button `index` of the live item at `position` in `provided`:
/// [`RUN_LIVE_ACTION`]'s handler. A position or a button no longer there --
/// the list changed under an open menu -- runs nothing.
pub fn run_live_action(provided: &Provided, position: u32, index: u32) {
    let Some(item) = provided
        .live_items()
        .item(position)
        .and_downcast::<ProvidedItem>()
    else {
        return;
    };
    let held = item.item();
    if let Some(button) = usize::try_from(index)
        .ok()
        .and_then(|index| held.buttons.get(index))
    {
        provided.activate(&item, Some(&button.action));
    }
}
