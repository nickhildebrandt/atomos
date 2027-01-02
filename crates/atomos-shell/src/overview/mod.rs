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
//! It is shown as the component starts and stays shown: the compositor
//! hides it while the overview is left, and answers its frames meanwhile,
//! so that it is drawn whole before the overview first opens and kept so
//! ([`Overview::hold_ready`]) -- in gnome-shell the overview's actors are
//! the shell's own, made as it starts. Until the apps installed, read off
//! the main thread, are in, its dock says it awaits them, and a press on
//! the dash meanwhile goes to its app once they are
//! ([`Overview::await_apps`]). It has the keyboard while the
//! overview shows: what is typed goes into the search at once, as in
//! gnome-shell, and Escape is the window's wherever the keyboard is in it
//! (`Overview::escape`, the window's own).

mod imp;

use std::cell::Cell;

use atomos_gettext::filled;
use atomos_journal::Priority;
use atomos_journal::entry::FieldName;
use atomos_journal::field::Field;
use atomos_shell_model::desktop::Area;
use atomos_shell_model::overview;
use atomos_shell_model::search::DefaultResult;
use glib::subclass::prelude::*;
use gtk::gdk;
use gtk::prelude::*;

use crate::app_item::AppItem;
use crate::caption;
use crate::caption_item::CaptionItem;
use crate::connection::Request;
use crate::launch;
use crate::messages;
use crate::provided_item::ProvidedItem;
use crate::search_section::SearchSection;
use crate::state::State;

/// The space between the dash and a launch that failed, said above it, in
/// logical pixels.
pub const LAUNCH_FAILURE_SPACING: i32 = 12;

/// How many frames a press kept while the apps were awaited waits for the
/// dock to lay them out once they are in: two seconds at 60 frames a
/// second.
const KEPT_PRESS_FRAMES: u32 = 120;

/// The action Escape runs, bound on the window: the overview's one rule of
/// Escape, wherever the keyboard is in it ([`Overview::escape`]).
const ESCAPE: &str = "overview.escape";

/// A launch's failure the overview says, while it says one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Failure {
    /// The app that could not be launched, by its desktop file ID.
    app: String,
    /// Whether the overview was left since it was first said, or it came
    /// after the overview it was asked in was left: the next leaving takes
    /// it away.
    carried: bool,
}

/// The debug line of Return pressed in the overview's search, a line of no
/// catalogue's message (decision 0352): how many characters the search held
/// then is its field ([`SEARCH_CHARACTERS`]), never which. A typist's
/// letters lost as the overview opened show as fewer characters than were
/// typed (the hardware harness's typed-at-once reads it).
pub const SEARCH_ENTERED: &str = "Return pressed in the overview's search";

/// How many characters the overview's search held as Return was pressed.
pub const SEARCH_CHARACTERS: FieldName = FieldName::new("ATOMOS_SEARCH_CHARACTERS");

glib::wrapper! {
    /// The overview's window.
    pub struct Overview(ObjectSubclass<imp::Overview>)
        @extends gtk::Window, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Native,
            gtk::Root, gtk::ShortcutManager;
}

impl Overview {
    /// The overview of `application`, showing `state`: shown once it is
    /// held ready ([`Overview::hold_ready`]) or the overview first opens,
    /// and from then on, hidden by the compositor while the overview is
    /// left.
    #[must_use]
    pub fn new(application: &impl IsA<gtk::Application>, state: &State) -> Self {
        let overview: Self = glib::Object::builder()
            .property("application", application)
            .property("state", state)
            .build();
        // A call rather than a value (R4.5): the window takes the keyboard
        // into its search when the overview opens, and is made what the
        // next opening shows when it is left.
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
    /// again whenever the overview is left, before it opens again.
    #[must_use]
    pub fn launch_failure(&self) -> gtk::Label {
        self.imp().launch_failure.get()
    }

    /// The input region last set: the rectangles of the widgets.
    #[must_use]
    pub fn input_region(&self) -> Vec<Area> {
        self.imp().region.borrow().clone()
    }

    /// The parts as last laid out by the overview's rule, and where the
    /// area below the top bar they are laid in lies in the window.
    #[must_use]
    pub fn laid_out(&self) -> Option<((i32, i32), overview::Layout)> {
        self.imp().laid.get()
    }

    /// The size the dash's icons are drawn at: the stylesheet's first,
    /// gnome-shell's 64 (`dash.js:321`), until a layout sized them.
    #[must_use]
    pub fn dash_icon_size(&self) -> i32 {
        self.imp().dash_icons.get()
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

    /// Draws the window whole once, unseen, and holds it ready: shown from
    /// now on, which the compositor hides while the overview is left
    /// (its `ready`), so that its graphics -- its context, its shaders,
    /// its icons, its first layout -- are made before a person can press
    /// Super, and the overview and its elements come in one frame, the
    /// first opening as every later one. What changes while it is hidden is
    /// drawn as it changes, the compositor answering its frames.
    pub fn hold_ready(&self) {
        self.prepare();
        self.present();
    }

    /// The apps installed are awaited: the dock says so by its own state
    /// -- its spinner, and busy to a screen reader -- for as long as it
    /// is shown without them, and a press on the dash meanwhile is kept
    /// for them ([`Overview::keep_press`]).
    pub fn await_apps(&self) {
        self.imp().apps_awaited.set(true);
        self.dock_awaits(true);
    }

    /// The apps installed are in: the dock shows them, and a press kept
    /// while they were awaited goes to the app now under its point, once
    /// the dock has laid them out ([`Overview::hand_kept_press`]).
    pub fn apps_in(&self) {
        if !self.imp().apps_awaited.replace(false) {
            return;
        }
        self.dock_awaits(false);
        if let Some(point) = self.imp().kept.take() {
            self.hand_kept_press(point);
        }
    }

    /// The dock's own state of apps awaited, or not: awaited, the dash
    /// spans the dock's whole band, so that a press wherever an app of it
    /// will lie is the dash's, and kept.
    fn dock_awaits(&self, awaited: bool) {
        let imp = self.imp();
        imp.dash.set_halign(if awaited {
            gtk::Align::Fill
        } else {
            gtk::Align::Center
        });
        imp.dock_awaiting.set_visible(awaited);
        imp.dock_awaiting.set_spinning(awaited);
        imp.dock
            .update_state(&[gtk::accessible::State::Busy(awaited)]);
    }

    /// A press on the dash at `point` in the window: kept, the last one,
    /// while the apps installed are awaited, so that it is not lost but
    /// goes to the app under it once they are in; whether it was kept.
    /// Leaving the overview drops it.
    #[must_use]
    pub fn keep_press(&self, point: (f64, f64)) -> bool {
        let imp = self.imp();
        if !imp.apps_awaited.get() {
            return false;
        }
        imp.kept.set(Some(point));
        true
    }

    /// The press kept at `point` handed to the dock's app under it, as a
    /// click there activates it, in the first frame whose dock has laid out
    /// a row for each of its apps -- at most [`KEPT_PRESS_FRAMES`] frames
    /// on --; a point on no app of the dock opens nothing.
    fn hand_kept_press(&self, (x, y): (f64, f64)) {
        let frames = Cell::new(0_u32);
        let _ = self.add_tick_callback(move |overview, _| {
            frames.set(frames.get() + 1);
            let Some(rows) = overview.dock_rows() else {
                return if frames.get() < KEPT_PRESS_FRAMES {
                    glib::ControlFlow::Continue
                } else {
                    glib::ControlFlow::Break
                };
            };
            let under = rows.iter().position(|row| {
                let (left, top) = (f64::from(row.x()), f64::from(row.y()));
                (left..left + f64::from(row.width())).contains(&x)
                    && (top..top + f64::from(row.height())).contains(&y)
            });
            if let Some(position) = under.and_then(|position| u32::try_from(position).ok()) {
                let _ =
                    overview.activate_action("overview.activate-app", Some(&position.to_variant()));
            }
            glib::ControlFlow::Break
        });
    }

    /// Where in the window the dock's rows lie, in its apps' order, once it
    /// has laid out a row for each of them; `None` before. The list keeps
    /// its rows among its children in its items' order.
    fn dock_rows(&self) -> Option<Vec<gtk::graphene::Rect>> {
        let dock = self.dock();
        let mut rows = Vec::new();
        let mut child = dock.first_child();
        while let Some(widget) = child {
            if widget.css_name() == "row" {
                let bounds = widget.compute_bounds(self)?;
                if bounds.width() <= 0.0 {
                    return None;
                }
                rows.push(bounds);
            }
            child = widget.next_sibling();
        }
        (u32::try_from(rows.len()).ok()? == self.state().dock().n_items()).then_some(rows)
    }

    /// Opens or leaves. Left, the window stays shown, hidden by the
    /// compositor, and is made what the next opening shows: its search
    /// cleared and focused, and a launch's failure said in the overview
    /// left kept for the next opening, once ([`Overview::carry_failure`])
    /// -- drawn now, while it is hidden, so that the next opening's first
    /// frame shows it so.
    fn shown(&self, shown: bool) {
        if shown {
            // Held ready, it is shown already; a window that was not -- a
            // test's -- is shown now.
            if !self.is_visible() {
                self.prepare();
                self.present();
            }
            self.focus_search();
        } else {
            self.imp().entered.take();
            self.imp().kept.take();
            self.carry_failure();
            self.prepare();
        }
    }

    /// Escape in the overview, wherever its keyboard is: the search's own
    /// Escape and the window's binding for every other place run this one
    /// rule (gnome-shell's `_onStageKeyPress`, `js/ui/searchController.js`).
    /// A text in the search is cleared, and the keyboard put back in it,
    /// so that what is typed next is searched; with none, the overview is
    /// left, whatever a launch asked in it still waits for.
    fn escape(&self) {
        let search = self.search();
        if search.text().is_empty() {
            self.state().leave_overview();
        } else {
            search.set_text("");
            self.focus_search();
        }
    }

    /// The search given the keyboard's focus, nothing of its text selected:
    /// the letters typed since Super -- which the compositor hands on as
    /// they are typed, maybe before the shell hears the overview opened --
    /// stay, and the next goes after them, where GTK's `grab_focus` would
    /// select them all for the next to replace (the coordinator,
    /// 2026-12-29: of "filesgrid" only "d" arrived).
    fn focus_search(&self) {
        if let Some(text) = self.search().delegate().and_downcast::<gtk::Text>() {
            let _ = text.grab_focus_without_selecting();
        }
    }

    /// Return in the search: opens what the person sees marked first --
    /// the first app found, else the first result of the first provider's
    /// section -- among the results of exactly the words typed. Where no
    /// app was found and a provider still owes its answer to them, it
    /// waits for every answer (at most the providers' deadline, for the
    /// results and again for their descriptions), the overview showing it
    /// waits; words typed after it, or the overview left, take it back.
    pub fn enter(&self) {
        // How much arrived of what was typed, a number and never the text
        // (the hardware harness's typed-at-once reads it).
        let held = self.search().text().chars().count();
        atomos_journal::debug(SEARCH_ENTERED, || {
            vec![Field::new(SEARCH_CHARACTERS, &held)]
        });
        let state = self.state();
        if state.results().n_items() == 0 && state.provided().answering() {
            self.imp()
                .entered
                .replace(Some(self.search().text().to_string()));
            return;
        }
        self.open_first();
    }

    /// Every provider answered the text searched last: a Return that
    /// waited for its answers, pressed in that same text, opens what is
    /// marked first now.
    fn answers_came(&self) {
        let Some(entered) = self.imp().entered.take() else {
            return;
        };
        if entered == self.search().text() {
            self.open_first();
        }
    }

    /// Opens what is marked first, the search's default result, by the act
    /// a click on it runs: the first app found, else the first result of
    /// the first provider's section; with nothing found, nothing.
    fn open_first(&self) {
        match self.default_result() {
            Some(DefaultResult::App) => {
                let _ = self.activate_action("overview.activate-result", Some(&0_u32.to_variant()));
            }
            Some(DefaultResult::First(provider)) => self.open_result(&provider.bus_name, Some(0)),
            None => {}
        }
    }

    /// The search's default result, which Return opens and the overview
    /// marks: the first app found, else the first result of the first
    /// provider's section shown, as the search's state answers
    /// ([`atomos_shell_model::search::Search::default_result`]).
    fn default_result(&self) -> Option<DefaultResult> {
        let state = self.state();
        state
            .provided()
            .default_result(state.results().n_items() > 0)
    }

    /// Whether `default` is the first result of `section`.
    fn is_first_of(default: Option<&DefaultResult>, section: &SearchSection) -> bool {
        match default {
            Some(DefaultResult::First(provider)) => provider.bus_name == section.provider(),
            Some(DefaultResult::App) | None => false,
        }
    }

    /// Whether the first result of `section` is the search's default
    /// result.
    pub(super) fn holds_default(&self, section: &SearchSection) -> bool {
        Self::is_first_of(self.default_result().as_ref(), section)
    }

    /// A launch's failure the overview said, carried over the leaving: one
    /// said in the overview just left is kept for the next opening, where
    /// it is said once more, so that Escape, pressed at once, takes nothing
    /// unread away; one that was carried already -- said in the opening
    /// just left after the one it was asked in -- goes.
    fn carry_failure(&self) {
        let mut failed = self.imp().failed.borrow_mut();
        match failed.as_mut() {
            Some(failure) if failure.carried => *failed = None,
            Some(failure) => failure.carried = true,
            None => {}
        }
    }

    /// Makes the window what an opening shows: the search empty and
    /// focused, and a launch's failure said where one is kept for it.
    fn prepare(&self) {
        let failed = self.imp().failed.borrow().is_some();
        self.launch_failure().set_visible(failed);
        let search = self.search();
        search.set_text("");
        search.grab_focus();
    }

    /// Activates `item` with a launch context of this window's display,
    /// which carries the activation token; a failure is said to the
    /// journal with its reason (R13.2), and to the person in the overview,
    /// in gnome-shell's own words -- "Failed to launch “%s”" -- and why:
    /// at once where it shows and was not left since the click
    /// ([`State::closings`]), and again at the next opening; where it was
    /// left since, at the next opening -- or in the one that shows --,
    /// once. Said in the overview, not as a notification, since the
    /// session bus a notification travels by may be what is missing, and
    /// no banner draws one yet. The launch holds nothing open meanwhile:
    /// Escape leaves, and takes the failure along to the next opening.
    fn activate(&self, item: &AppItem) {
        let context = WidgetExt::display(self).app_launch_context();
        let state = self.state();
        let item = item.clone();
        let asked = state.closings();
        let launched = state.activate(&item, context.upcast_ref());
        glib::spawn_future_local(glib::clone!(
            #[weak_allow_none(rename_to = overview)]
            self,
            async move {
                let outcome = launched.await;
                let still = state.closings() == asked;
                let Err(error) = outcome else {
                    // Come up, the app leaves the overview it was asked
                    // in, where a failure said before was seen; and a
                    // failure of this app is no longer true.
                    if let Some(overview) = overview {
                        overview.came_up(&item, still);
                    }
                    return;
                };
                crate::journal::app_not_started(
                    &mut atomos_journal::Process,
                    Priority::Warning,
                    format_args!(
                        "the app {} could not be launched: {}",
                        item.id(),
                        atomos_desktop_kit::journal::said(&error)
                    ),
                );
                if let Some(overview) = overview {
                    overview.say_launch_failed(&item, &error, !(still && state.overview()));
                }
            }
        ));
    }

    /// Says to the person that `item` could not be launched, and why
    /// (`error`), above the dash, over the windows' area rather than in
    /// it: what is said moves no window. `carried`: said where the overview
    /// it was asked in is gone, at the opening that shows or the next, and
    /// taken away at the leaving after it ([`Overview::carry_failure`]).
    fn say_launch_failed(&self, item: &AppItem, error: &launch::Error, carried: bool) {
        let label = self.launch_failure();
        label.set_text(&format!(
            "{}\n{}",
            filled(&messages::text(&messages::LAUNCH_FAILED), &[item.name()]),
            messages::text(&messages::launch_failure(error))
        ));
        label.set_margin_bottom(self.imp().dash.height() + LAUNCH_FAILURE_SPACING);
        label.set_visible(true);
        self.imp().failed.replace(Some(Failure {
            app: item.id(),
            carried,
        }));
    }

    /// `item` came up, asked in the overview that shows where `still`: a
    /// failure said is taken away where the launch leaves that overview --
    /// it was seen there -- or where it is `item`'s own, no longer true.
    fn came_up(&self, item: &AppItem, still: bool) {
        let mut failed = self.imp().failed.borrow_mut();
        if failed
            .as_ref()
            .is_some_and(|failure| still || failure.app == item.id())
        {
            *failed = None;
            self.launch_failure().set_visible(false);
        }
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

    /// Where `part` goes in the overview's window: where the overview's
    /// rule lays it in the area below the top bar
    /// ([`atomos_shell_model::overview::layout`]) -- the workspace's part
    /// where the windows are, or, while the search shows its results, where
    /// those go --, or, for any other part, where its alignment says. The
    /// parts are laid once an allocation, as the search, the overlay's
    /// first part, is placed; the others take that layout.
    fn place(&self, part: &gtk::Widget) -> Option<gdk::Rectangle> {
        let imp = self.imp();
        let parts: [&gtk::Widget; 4] = [
            imp.search.upcast_ref(),
            imp.strip_bar.upcast_ref(),
            imp.middle.upcast_ref(),
            imp.dash.upcast_ref(),
        ];
        if !parts.contains(&part) {
            return None;
        }
        let ((x, y), laid) = match imp.laid.get() {
            Some(laid) if part != parts[0] => laid,
            _ => {
                let bounds = imp.area.compute_bounds(&*imp.controls)?;
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "a widget's place in a window, far within i32"
                )]
                let (x, y, width, height) = (
                    bounds.x().round() as i32,
                    bounds.y().round() as i32,
                    bounds.width().round() as i32,
                    bounds.height().round() as i32,
                );
                let laid = ((x, y), self.laid(width, height));
                imp.laid.set(Some(laid));
                laid
            }
        };
        let area = if part == parts[0] {
            laid.search
        } else if part == imp.strip_bar.upcast_ref::<gtk::Widget>() {
            laid.strip
        } else if part == imp.middle.upcast_ref::<gtk::Widget>() {
            if imp.results_box.is_visible() {
                laid.results
            } else {
                laid.workspace
            }
        } else {
            laid.dash
        };
        Some(gdk::Rectangle::new(
            x.saturating_add(area.x),
            y.saturating_add(area.y),
            area.width,
            area.height,
        ))
    }

    /// The overview's parts laid out in an area `width` by `height` below
    /// the top bar, the dash's icons first sized for it.
    fn laid(&self, width: i32, height: i32) -> overview::Layout {
        let imp = self.imp();
        self.size_dash_icons(width, height);
        let asked = |part: &gtk::Widget| {
            let (least, natural, _, _) = part.measure(gtk::Orientation::Vertical, width);
            overview::Asked { least, natural }
        };
        overview::layout(
            width,
            height,
            overview::Wanted {
                search: asked(imp.search.upcast_ref()).natural,
                strip: imp
                    .strip_bar
                    .is_visible()
                    .then(|| asked(imp.strip_bar.upcast_ref())),
                dash: asked(imp.dash.upcast_ref()),
            },
        )
    }

    /// Sizes the dash's icons for an overview `width` by `height` below the
    /// top bar, as gnome-shell's dash does: the largest of its sizes that
    /// fits its share of the height and each app its share of the width
    /// ([`overview::dash_icon_size`]), by the dock's `icons-*` class. The
    /// room the dash takes beside its icons is measured of the dash and its
    /// first icon as they are drawn now, so that the size it comes to does
    /// not hang on the size drawn: once set, the next layout sets the same.
    fn size_dash_icons(&self, width: i32, height: i32) {
        let imp = self.imp();
        let dock = self.dock();
        let Some(icon) = first_image(dock.upcast_ref()) else {
            // No app in the dock: no icon to size.
            return;
        };
        let items = self.state().dock().n_items();
        let (_, icon_height, _, _) = icon.measure(gtk::Orientation::Vertical, -1);
        let (_, one_wide, _, _) = icon.measure(gtk::Orientation::Horizontal, -1);
        let (_, dash_height, _, _) = imp.dash.measure(gtk::Orientation::Vertical, -1);
        let (_, dash_width, _, _) = imp.dash.measure(gtk::Orientation::Horizontal, -1);
        let all_wide = i32::try_from(items)
            .unwrap_or(i32::MAX)
            .saturating_mul(one_wide);
        let room = overview::DashRoom {
            height: dash_height.saturating_sub(icon_height),
            width: dash_width.saturating_sub(all_wide),
        };
        let size = overview::dash_icon_size(width, overview::dash_max_height(height), items, room);
        let drawn = imp.dash_icons.replace(size);
        if drawn != size {
            dock.remove_css_class(&format!("icons-{drawn}"));
            dock.add_css_class(&format!("icons-{size}"));
        }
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

/// The first image under `widget`, depth first: a dock's first app's icon.
fn first_image(widget: &gtk::Widget) -> Option<gtk::Image> {
    let mut child = widget.first_child();
    while let Some(current) = child {
        if let Some(image) = current.downcast_ref::<gtk::Image>() {
            return Some(image.clone());
        }
        if let Some(found) = first_image(&current) {
            return Some(found);
        }
        child = current.next_sibling();
    }
    None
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

/// The style class of the result Enter opens where no app was found: the
/// first of the first provider's section, marked as the first app's tile
/// is (`SearchResultsView.highlightDefault`, `js/ui/search.js`).
pub const DEFAULT_RESULT: &str = "default-result";

/// The action a provider's result runs: its section's provider's bus
/// name and the result's place in it, `(su)`; the result is opened in its
/// provider and the overview left. The section is named by its provider,
/// never by its place, which moves as other answers come.
pub const OPEN_RESULT: &str = "overview.open-result";

/// The action a provider's heading runs: its provider's bus name, `s`;
/// the provider's own search of the terms is opened and the overview
/// left.
pub const LAUNCH_SEARCH: &str = "overview.launch-search";

impl Overview {
    /// Opens the result `result` of the section of the provider of the
    /// bus name `bus_name` -- with no result, the provider's own search --
    /// and leaves the overview; a section or a result no longer shown
    /// opens nothing.
    pub fn open_result(&self, bus_name: &str, result: Option<u32>) {
        let state = self.state();
        let provided = state.provided();
        let Some(section) = provided
            .sections()
            .iter::<SearchSection>()
            .flatten()
            .find(|section| section.provider() == bus_name)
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

    /// Marks the first result of the section that holds the search's
    /// default result, alone, as what Enter opens where no app was found
    /// ([`DEFAULT_RESULT`]).
    pub(super) fn mark_first_result(&self) {
        let default = self.default_result();
        let provided = self.state().provided().sections();
        let sections = &self.imp().sections;
        let mut at = 0;
        while let Some(row) = sections.row_at_index(at) {
            let first = row
                .child()
                .and_then(|content| content.last_child())
                .and_downcast::<gtk::ListBox>()
                .and_then(|results| results.row_at_index(0));
            let section = u32::try_from(at)
                .ok()
                .and_then(|at| provided.item(at))
                .and_downcast::<SearchSection>();
            if let Some(first) = first {
                if section.is_some_and(|section| Self::is_first_of(default.as_ref(), &section)) {
                    first.add_css_class(DEFAULT_RESULT);
                } else {
                    first.remove_css_class(DEFAULT_RESULT);
                }
            }
            at += 1;
        }
    }
}

/// The widget of a provider's section: its heading -- the
/// provider's icon and name, which open its own search ([`LAUNCH_SEARCH`])
/// -- over its results, each its icon, its name and its description, each
/// opened in the provider ([`OPEN_RESULT`]); gnome-shell's
/// `ListSearchResults` and `ListSearchResult` (`js/ui/search.js`). The list
/// holds nothing but [`SearchSection`]s; an object of another type gets an
/// empty row rather than a panic. The `first` section's first result is
/// marked as what Enter opens ([`DEFAULT_RESULT`]).
#[must_use]
pub fn section(item: &glib::Object, first: bool) -> gtk::Widget {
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
        .action_target(&section.provider().to_variant())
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
        let row = result_row(&found, &section.provider(), index);
        if first && index == 0 {
            row.add_css_class(DEFAULT_RESULT);
        }
        results.append(&row);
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

/// The row of the result `found`, the `index`th of the section of the
/// provider of the bus name `provider`.
fn result_row(found: &ProvidedItem, provider: &str, index: u32) -> gtk::ListBoxRow {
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
        .action_target(&(provider, index).to_variant())
        .build();
    row.update_property(&[gtk::accessible::Property::Label(&found.title())]);
    row
}
