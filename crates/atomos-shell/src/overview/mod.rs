// SPDX-License-Identifier: GPL-3.0-or-later

//! The activities overview's own layer: gnome-shell's `ControlsManager`
//! (`js/ui/overviewControls.js`, main at 9f080c59) without the windows --
//! the search entry, the workspace strip, the search's results, the
//! windows' captions and the dash. The compositor draws the windows beneath
//! it, in the area this window leaves free and tells it after each
//! allocation (`set_overview_areas`); everything but its widgets is
//! transparent, and its input region is its widgets alone, so that a click
//! on a window's picture or on empty space reaches the compositor.
//!
//! It is shown while the overview is, and has the keyboard then: what is
//! typed goes into the search at once, as in gnome-shell.

mod imp;

use atomos_desktop_kit::journal;
use atomos_journal::Priority;
use atomos_shell_model::desktop::Area;
use glib::subclass::prelude::*;
use gtk::prelude::*;

use crate::app_item::AppItem;
use crate::caption_item::CaptionItem;
use crate::state::State;

/// The size of a caption's app icon (`js/ui/windowPreview.js`,
/// `ICON_SIZE`).
pub const CAPTION_ICON: i32 = 64;

/// How much of a caption's icon lies above the window's bottom edge
/// (`js/ui/windowPreview.js`, `ICON_OVERLAP`, the icon's pivot aligned to
/// the window's bottom).
pub const ICON_OVERLAP: f64 = 0.7;

/// The space between a caption's icon and its title
/// (`js/ui/windowPreview.js`, `ICON_TITLE_SPACING`).
pub const ICON_TITLE_SPACING: i32 = 6;

glib::wrapper! {
    /// The overview's window.
    pub struct Overview(ObjectSubclass<imp::Overview>)
        @extends gtk::Window, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Native,
            gtk::Root, gtk::ShortcutManager;
}

impl Overview {
    /// The overview of `application`, showing `state`: presented while the
    /// overview is shown.
    #[must_use]
    pub fn new(application: &impl IsA<gtk::Application>, state: &State) -> Self {
        let overview: Self = glib::Object::builder()
            .property("application", application)
            .property("state", state)
            .build();
        // A call rather than a value (R4.5): the window is presented, its
        // search cleared and focused, when the overview opens, and hidden
        // when it is left.
        state.connect_overview_notify(glib::clone!(
            #[weak]
            overview,
            move |state| overview.shown(state.overview())
        ));
        // Positions the compositor gives, which no property carries (R4.5):
        // each caption is placed under its window's slot.
        state.captions().connect_items_changed(glib::clone!(
            #[weak]
            overview,
            move |captions, _, _, _| overview.place_captions(captions)
        ));
        overview
    }

    /// The search entry.
    #[must_use]
    pub fn search(&self) -> gtk::SearchEntry {
        self.imp().search.get()
    }

    /// The dock's list.
    #[must_use]
    pub fn dock(&self) -> gtk::ListView {
        self.imp().dock.get()
    }

    /// The input region last set: the rectangles of the widgets.
    #[must_use]
    pub fn input_region(&self) -> Vec<Area> {
        self.imp().region.borrow().clone()
    }

    /// The areas last told the compositor: the windows' and the strip's.
    #[must_use]
    pub fn areas(&self) -> Option<(Area, Area)> {
        self.imp().areas.get()
    }

    /// The captions shown, as their boxes.
    #[must_use]
    pub fn captions(&self) -> gtk::Fixed {
        self.imp().captions.get()
    }

    /// Opens or leaves.
    fn shown(&self, shown: bool) {
        if shown {
            let search = self.search();
            search.set_text("");
            self.present();
            search.grab_focus();
        } else {
            self.set_visible(false);
        }
    }

    /// Activates `item` with a launch context of this window's display,
    /// which carries the activation token; a failure is said to the
    /// journal (R13.2).
    fn activate(&self, item: &AppItem) {
        let context = WidgetExt::display(self).app_launch_context();
        let state = self.state();
        let item = item.clone();
        glib::spawn_future_local(async move {
            if let Err(error) = state.activate(&item, context.upcast_ref()).await {
                journal::failed(Priority::Warning, "the app could not be launched", &error);
            }
        });
    }

    /// Places a box of icon and title under each caption's slot.
    fn place_captions(&self, captions: &gio::ListStore) {
        let fixed = self.captions();
        while let Some(child) = fixed.first_child() {
            fixed.remove(&child);
        }
        for caption in captions.iter::<CaptionItem>().filter_map(Result::ok) {
            let slot = caption.slot();
            let icon = gtk::Image::builder()
                .pixel_size(CAPTION_ICON)
                .css_classes(["window-icon"])
                .build();
            caption
                .bind_property("icon", &icon, "gicon")
                .sync_create()
                .build();
            let title = gtk::Label::builder()
                .label(caption.title())
                .ellipsize(gtk::pango::EllipsizeMode::End)
                .css_classes(["window-caption"])
                .build();
            let shown = gtk::Box::builder()
                .orientation(gtk::Orientation::Vertical)
                .spacing(ICON_TITLE_SPACING)
                .build();
            shown.append(&icon);
            shown.append(&title);
            title.set_visible(!caption.title().is_empty());
            let (_, natural, _, _) = shown.measure(gtk::Orientation::Horizontal, -1);
            let width = natural.min(slot.width.max(CAPTION_ICON));
            shown.set_size_request(width, -1);
            let x = f64::from(slot.x) + f64::from(slot.width - width) / 2.0;
            let y = f64::from(slot.y + slot.height) - f64::from(CAPTION_ICON) * ICON_OVERLAP;
            fixed.put(&shown, x, y);
        }
    }
}
