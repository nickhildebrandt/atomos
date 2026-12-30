// SPDX-License-Identifier: GPL-3.0-or-later

//! The activities overview's own layer: gnome-shell's `ControlsManager`
//! (`js/ui/overviewControls.js`, main at 9f080c59) without the windows --
//! the search entry, the workspace strip, the search's results -- the apps,
//! then each search provider's section (decision 0262) -- and the dash.
//! The compositor draws the windows beneath it, in the area this window
//! leaves free and tells it after each allocation (`set_overview_areas`),
//! and moves the dash: in from below and out below with the windows'
//! passage, and out below while the search shows its results, back when
//! it is emptied (the owner, 2026-12-29 20:49) -- this window keeps the
//! dash in its place and tells the compositor where it is, and the dash
//! takes no pointer and no keyboard while it is out;
//! everything but its widgets is transparent, and its input region is its
//! widgets alone, so that a click on a window's picture or on empty space
//! reaches the compositor.
//!
//! Each window's caption -- its application's icon and its title -- is
//! drawn here ([`crate::caption`]) and handed to the compositor, which
//! draws it with the window at every frame of its motion: drawn by this
//! window at the window's final place, it stood still while the window
//! flew there (the owner, 2026-12-24 14:50).
//!
//! It is shown while the overview is, and has the keyboard then: what is
//! typed goes into the search at once, as in gnome-shell.

mod imp;

use atomos_gettext::filled;
use atomos_journal::Priority;
use atomos_journal::message::shell::SHELL_APP_NOT_STARTED;
use atomos_shell_model::desktop::Area;
use glib::subclass::prelude::*;
use gtk::gdk;
use gtk::prelude::*;

use crate::app_item::AppItem;
use crate::caption;
use crate::caption_item::CaptionItem;
use crate::connection::Request;
use crate::messages;
use crate::provided_item::ProvidedItem;
use crate::search_section::SearchSection;
use crate::state::State;

/// The space between the dash and a launch that failed, said above it, in
/// logical pixels.
pub const LAUNCH_FAILURE_SPACING: i32 = 12;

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
        // An accessible state, which GTK keeps apart from properties (R4.5):
        // the dash out of reach while the search shows its results, its
        // focus and its pointer with it, one widget's.
        state.connect_searching_notify(glib::clone!(
            #[weak]
            overview,
            move |state| overview.reach_dash(state.searching())
        ));
        // Pictures handed to the compositor, which no property carries
        // (R4.5): each caption drawn where it is new or changed.
        state.captions().connect_items_changed(glib::clone!(
            #[weak]
            overview,
            move |_, _, _, _| overview.hand_captions()
        ));
        overview.follow_scales();
        overview.hand_captions();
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

    /// The last launch that failed, and why: hidden until one fails, and
    /// again whenever the overview opens.
    #[must_use]
    pub fn launch_failure(&self) -> gtk::Label {
        self.imp().launch_failure.get()
    }

    /// The input region last set: the rectangles of the widgets.
    #[must_use]
    pub fn input_region(&self) -> Vec<Area> {
        self.imp().region.borrow().clone()
    }

    /// The areas last told the compositor: the windows', the strip's and
    /// the dock's.
    #[must_use]
    pub fn areas(&self) -> Option<(Area, Area, Area)> {
        self.imp().areas.get()
    }

    /// The dash: the dock's list on its background.
    #[must_use]
    pub fn dash(&self) -> gtk::Box {
        self.imp().dash.get()
    }

    /// Makes the dash reachable, or not while the search shows its results
    /// and the compositor has moved it out below: no pointer, no keyboard
    /// focus, and nothing a screen reader tells.
    fn reach_dash(&self, searching: bool) {
        let dash = self.dash();
        dash.set_can_target(!searching);
        dash.set_can_focus(!searching);
        dash.update_state(&[gtk::accessible::State::Hidden(searching)]);
    }

    /// Opens or leaves.
    fn shown(&self, shown: bool) {
        if shown {
            let imp = self.imp();
            imp.opened.set(imp.opened.get().wrapping_add(1));
            self.launch_failure().set_visible(false);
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
    /// journal with its reason (R13.2), and to the person in the overview
    /// they asked in, in gnome-shell's own words -- "Failed to launch
    /// “%s”" -- since the session bus a notification would travel by may
    /// be what is missing. Said only while the overview is still the one
    /// opening they asked in: one left, or opened again, since then is
    /// told nothing stale.
    fn activate(&self, item: &AppItem) {
        let context = WidgetExt::display(self).app_launch_context();
        let state = self.state();
        let item = item.clone();
        let opened = self.imp().opened.get();
        glib::spawn_future_local(glib::clone!(
            #[weak_allow_none(rename_to = overview)]
            self,
            async move {
                if let Err(error) = state.activate(&item, context.upcast_ref()).await {
                    atomos_journal::say(
                        Priority::Warning,
                        &SHELL_APP_NOT_STARTED,
                        format_args!(
                            "the app {} could not be launched: {}",
                            item.id(),
                            atomos_error::said(&error)
                        ),
                    );
                    if let Some(overview) =
                        overview.filter(|overview| overview.is_open_since(opened))
                    {
                        overview.say_launch_failed(&item);
                    }
                }
            }
        ));
    }

    /// Whether the overview is shown, and not opened again since its
    /// opening `opened`.
    fn is_open_since(&self, opened: u64) -> bool {
        self.is_visible() && self.imp().opened.get() == opened
    }

    /// Says to the person that `item` could not be launched, above the
    /// dash, over the windows' area rather than in it: what is said moves
    /// no window.
    fn say_launch_failed(&self, item: &AppItem) {
        let label = self.launch_failure();
        label.set_text(&filled(
            &messages::text(&messages::LAUNCH_FAILED),
            &[item.name()],
        ));
        label.set_margin_bottom(self.imp().dash.height() + LAUNCH_FAILURE_SPACING);
        label.set_visible(true);
    }

    /// The scale captions are drawn at, and the widest a title may be:
    /// the first monitor's, where the overview is shown -- 1 and 1024 where
    /// the display has none yet. A title is narrower still: no wider than
    /// its window's slot ([`CaptionItem::width`]).
    fn drawn_at(&self) -> (f64, i32) {
        WidgetExt::display(self)
            .monitors()
            .item(0)
            .and_downcast::<gdk::Monitor>()
            .map_or((1.0, 1024), |monitor| {
                (monitor.scale(), monitor.geometry().width())
            })
    }

    /// Draws the captions anew wherever the display's monitors or their
    /// scales change, so that they stay sharp.
    fn follow_scales(&self) {
        let monitors = WidgetExt::display(self).monitors();
        let follow = glib::clone!(
            #[weak(rename_to = overview)]
            self,
            move |monitors: &gio::ListModel, position: u32, added: u32| {
                let added = (position..position.saturating_add(added))
                    .filter_map(|index| monitors.item(index).and_downcast::<gdk::Monitor>());
                for monitor in added {
                    monitor.connect_scale_notify(glib::clone!(
                        #[weak]
                        overview,
                        move |_| overview.redraw_captions()
                    ));
                }
            }
        );
        follow(&monitors, 0, monitors.n_items());
        monitors.connect_items_changed(glib::clone!(
            #[weak(rename_to = overview)]
            self,
            move |monitors, position, _, added| {
                follow(monitors, position, added);
                overview.redraw_captions();
            }
        ));
    }

    /// Every caption drawn and handed over anew.
    fn redraw_captions(&self) {
        self.imp().handed.borrow_mut().clear();
        self.hand_captions();
    }

    /// Hands the compositor each window's caption that is new or changed
    /// since it was handed -- its title, its icon, the scale or the width
    /// it is drawn at --, and says which windows' captions are gone.
    fn hand_captions(&self) {
        let state = self.state();
        let (scale, monitor_width) = self.drawn_at();
        let display = WidgetExt::display(self);
        let context = self.create_pango_context();
        let mut handed = self.imp().handed.borrow_mut();
        let captions: Vec<CaptionItem> = state
            .captions()
            .iter::<CaptionItem>()
            .filter_map(Result::ok)
            .collect();
        let gone: Vec<u32> = handed
            .keys()
            .filter(|window| !captions.iter().any(|caption| caption.window() == **window))
            .copied()
            .collect();
        for window in gone {
            handed.remove(&window);
            state.request(&Request::CaptionGone(window));
        }
        for item in captions {
            // Every caption is made with its app's icon, or the generic one
            // (`State`'s captions); the property is nullable as GObject's are.
            let icon = item.icon();
            let widest =
                i32::try_from(item.width()).map_or(monitor_width, |width| width.min(monitor_width));
            let drawn = Drawn {
                title: item.title(),
                icon: icon
                    .as_ref()
                    .and_then(gio::prelude::IconExt::to_string)
                    .map(String::from),
                scale: scale.to_bits(),
                widest,
            };
            if handed.get(&item.window()) == Some(&drawn) {
                continue;
            }
            state.request(&Request::Caption {
                window: item.window(),
                icon: icon.and_then(|icon| caption::icon(&display, &icon, scale)),
                title: caption::title(&display, &context, &drawn.title, widest, scale),
            });
            handed.insert(item.window(), drawn);
        }
    }
}

/// What a caption handed to the compositor was drawn of: drawn again only
/// where one of them changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Drawn {
    /// The window's title.
    title: String,
    /// Its icon, as GIO says it.
    icon: Option<String>,
    /// The scale, as its bits.
    scale: u64,
    /// The widest its title may be.
    widest: i32,
}

/// The action a provider's result runs: its section's position and its
/// own, `(uu)`; the result is opened in its provider and the overview left.
pub const OPEN_RESULT: &str = "overview.open-result";

/// The action a provider's heading runs: its section's position, `u`; the
/// provider's own search of the terms is opened and the overview left.
pub const LAUNCH_SEARCH: &str = "overview.launch-search";

impl Overview {
    /// Opens the result `result` of the section at `section` in its
    /// provider -- with no result, the provider's own search -- and leaves
    /// the overview; a section or a result no longer shown opens nothing.
    pub fn open_result(&self, section: u32, result: Option<u32>) {
        let state = self.state();
        let provided = state.provided();
        let Some(section) = provided
            .sections()
            .item(section)
            .and_downcast::<SearchSection>()
        else {
            return;
        };
        let result = match result {
            Some(result) => {
                let Some(found) = section
                    .results()
                    .item(result)
                    .and_downcast::<ProvidedItem>()
                else {
                    return;
                };
                Some(found)
            }
            None => None,
        };
        provided.open_result(&section, result.as_ref());
        state.leave_overview();
    }
}

/// The widget of a provider's section at `position`: its heading -- the
/// provider's icon and name, which open its own search ([`LAUNCH_SEARCH`])
/// -- over its results, each its icon, its name and its description, each
/// opened in the provider ([`OPEN_RESULT`]); gnome-shell's
/// `ListSearchResults` and `ListSearchResult` (`js/ui/search.js`). The list
/// holds nothing but [`SearchSection`]s; an object of another type gets an
/// empty row rather than a panic.
#[must_use]
pub fn section(item: &glib::Object, position: u32) -> gtk::Widget {
    let Some(section) = item.downcast_ref::<SearchSection>() else {
        return gtk::ListBoxRow::new().upcast();
    };
    let heading = gtk::Box::new(gtk::Orientation::Vertical, 6);
    if let Some(icon) = section.icon() {
        let image = gtk::Image::from_gicon(&icon);
        image.set_pixel_size(48);
        heading.append(&image);
    }
    heading.append(&gtk::Label::new(Some(&section.name())));
    let provider = gtk::Button::builder()
        .child(&heading)
        .action_name(LAUNCH_SEARCH)
        .action_target(&position.to_variant())
        .valign(gtk::Align::Start)
        .css_classes(["list-search-provider-details", "flat"])
        .build();
    provider.update_property(&[gtk::accessible::Property::Label(&section.name())]);
    let results = gtk::ListBox::builder()
        .selection_mode(gtk::SelectionMode::None)
        .hexpand(true)
        .css_classes(["list-search-results"])
        .build();
    for (index, found) in (0_u32..).zip(section.results().iter::<ProvidedItem>().flatten()) {
        results.append(&result_row(&found, position, index));
    }
    let content = gtk::Box::builder()
        .spacing(12)
        .css_classes(["search-section-content"])
        .build();
    content.append(&provider);
    content.append(&results);
    gtk::ListBoxRow::builder()
        .child(&content)
        .activatable(false)
        .css_classes(["search-section"])
        .build()
        .upcast()
}

/// The row of the result `found`, the `index`th of the section at
/// `section`.
fn result_row(found: &ProvidedItem, section: u32, index: u32) -> gtk::ListBoxRow {
    let content = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    if let Some(icon) = found.icon() {
        let image = gtk::Image::from_gicon(&icon);
        image.set_pixel_size(32);
        content.append(&image);
    }
    let words = gtk::Box::new(gtk::Orientation::Vertical, 2);
    words.append(
        &gtk::Label::builder()
            .label(found.title())
            .xalign(0.0)
            .ellipsize(gtk::pango::EllipsizeMode::End)
            .css_classes(["list-search-result-title"])
            .build(),
    );
    if !found.subtitle().is_empty() {
        words.append(
            &gtk::Label::builder()
                .label(found.subtitle())
                .xalign(0.0)
                .ellipsize(gtk::pango::EllipsizeMode::End)
                .css_classes(["list-search-result-description", "dim-label"])
                .build(),
        );
    }
    content.append(&words);
    let row = gtk::ListBoxRow::builder()
        .child(&content)
        .action_name(OPEN_RESULT)
        .action_target(&(section, index).to_variant())
        .build();
    row.update_property(&[gtk::accessible::Property::Label(&found.title())]);
    row
}
