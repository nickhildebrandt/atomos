// SPDX-License-Identifier: GPL-3.0-or-later

//! The overview's subclass.

use std::cell::{Cell, RefCell};

use atomos_shell_model::desktop::Area;
use glib::prelude::*;
use glib::subclass::prelude::*;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::app_item::AppItem;
use crate::connection::Request;
use crate::state::State;

/// The overview's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[template(file = "../../data/ui/overview.ui")]
#[properties(wrapper_type = super::Overview)]
pub struct Overview {
    /// What it shows.
    #[property(get, construct_only)]
    pub(super) state: RefCell<State>,
    /// Its parts, each laid where the overview's rule puts it
    /// ([`super::Overview::place`]).
    #[template_child]
    pub(super) controls: gtk::TemplateChild<gtk::Overlay>,
    /// The area below the top bar the parts are laid in.
    #[template_child]
    pub(super) area: gtk::TemplateChild<gtk::Box>,
    /// The search entry.
    #[template_child]
    pub(super) search: gtk::TemplateChild<gtk::SearchEntry>,
    /// The workspace strip.
    #[template_child]
    pub(super) strip: gtk::TemplateChild<gtk::ListView>,
    /// The strip's part: the strip and its margin.
    #[template_child]
    pub(super) strip_bar: gtk::TemplateChild<gtk::ScrolledWindow>,
    /// The workspace's part: the area the windows are drawn in, and the
    /// search's results over it.
    #[template_child]
    pub(super) middle: gtk::TemplateChild<gtk::Overlay>,
    /// The area the windows are drawn in.
    #[template_child]
    pub(super) windows: gtk::TemplateChild<gtk::Box>,
    /// The search's results and their status.
    #[template_child]
    pub(super) results_box: gtk::TemplateChild<gtk::Box>,
    /// The search providers' sections.
    #[template_child]
    pub(super) sections: gtk::TemplateChild<gtk::ListBox>,
    /// The dash's background.
    #[template_child]
    pub(super) dash: gtk::TemplateChild<gtk::Box>,
    /// The dock's list.
    #[template_child]
    pub(super) dock: gtk::TemplateChild<gtk::ListView>,
    /// The dock's own state while the apps installed are awaited: shown
    /// and spinning then, and hidden once they are in.
    #[template_child]
    pub(super) dock_awaiting: gtk::TemplateChild<gtk::Spinner>,
    /// Whether the apps installed are still awaited
    /// ([`super::Overview::await_apps`]).
    pub(super) apps_awaited: Cell<bool>,
    /// The point in the window of a press on the dash made while the apps
    /// were awaited, kept for them ([`super::Overview::keep_press`]).
    pub(super) kept: Cell<Option<(f64, f64)>>,
    /// The last launch that failed, and why; hidden until one fails.
    #[template_child]
    pub(super) launch_failure: gtk::TemplateChild<gtk::Label>,
    /// What each window's caption handed to the compositor was drawn of,
    /// by the window's number.
    pub(super) handed: RefCell<std::collections::BTreeMap<u32, super::Drawn>>,
    /// The input region last set.
    pub(super) region: RefCell<Vec<Area>>,
    /// The areas last told the compositor: the windows', the strip's and
    /// the dock's.
    pub(super) areas: Cell<Option<(Area, Area, Area)>>,
    /// The size the dash's icons are drawn at, by its `icons-*` class; the
    /// stylesheet's own, 64, before a layout set one.
    pub(super) dash_icons: Cell<i32>,
    /// The parts as last laid out, and where the area below the top bar
    /// they are laid in lies in the window.
    pub(super) laid: Cell<Option<((i32, i32), atomos_shell_model::overview::Layout)>>,
    /// The launch's failure the overview says, while it says one.
    pub(super) failed: RefCell<Option<super::Failure>>,
    /// The text a Return was pressed in while a provider still owed its
    /// answer to it: what is marked first opens once every answer came.
    pub(super) entered: RefCell<Option<String>>,
}

#[glib::object_subclass]
impl ObjectSubclass for Overview {
    const NAME: &'static str = "AtomosShellOverview";
    type Type = super::Overview;
    type ParentType = gtk::Window;

    fn class_init(class: &mut Self::Class) {
        State::ensure_type();
        AppItem::ensure_type();
        crate::workspace_item::WorkspaceItem::ensure_type();
        class.bind_template();
        class.bind_template_instance_callbacks();
        class.install_action("overview.leave", None, |overview, _, _| {
            overview.state().leave_overview();
        });
        class.install_action(super::ESCAPE, None, |overview, _, _| {
            overview.escape();
        });
        // Escape bound on the window, which GTK runs after the focus and
        // each widget above it have declined the key: wherever the keyboard
        // is in the overview -- the dock, a result, the strip, nothing --,
        // and never before a menu or a popover open in it takes its own.
        class.add_binding_action(
            gtk::gdk::Key::Escape,
            gtk::gdk::ModifierType::empty(),
            super::ESCAPE,
        );
        class.install_action(
            "overview.switch-workspace",
            Some(glib::VariantTy::UINT32),
            |overview, _, index| {
                // GTK hands the action an unsigned 32-bit integer, as its
                // type says.
                let index = index.and_then(u32::from_variant).unwrap_or_default();
                overview.state().switch_workspace(index);
            },
        );
        class.install_action(
            "overview.activate-app",
            Some(glib::VariantTy::UINT32),
            |overview, _, position| {
                // GTK hands the action an unsigned 32-bit integer, as its
                // type says; a position the dock no longer holds is
                // dropped.
                let position = position.and_then(u32::from_variant).unwrap_or_default();
                let item = overview
                    .state()
                    .dock()
                    .item(position)
                    .and_downcast::<AppItem>();
                if let Some(item) = item {
                    overview.activate(&item);
                }
            },
        );
        class.install_action(
            super::OPEN_RESULT,
            Some(&<(String, u32)>::static_variant_type()),
            // GTK hands the action no target of another type; were it to,
            // no provider's section opens nothing, as one no longer shown.
            |overview, _, target| {
                let (provider, result) = target
                    .and_then(glib::Variant::get::<(String, u32)>)
                    .unwrap_or((String::new(), u32::MAX));
                overview.open_result(&provider, Some(result));
            },
        );
        class.install_action(
            super::LAUNCH_SEARCH,
            Some(glib::VariantTy::STRING),
            |overview, _, target| {
                let provider = target.and_then(String::from_variant);
                overview.open_result(&provider.unwrap_or_default(), None);
            },
        );
        class.install_action(
            "overview.activate-result",
            Some(glib::VariantTy::UINT32),
            |overview, _, position| {
                // GTK hands the action an unsigned 32-bit integer, as its
                // type says; a position the results no longer hold is
                // dropped.
                let position = position.and_then(u32::from_variant).unwrap_or_default();
                let item = overview
                    .state()
                    .results()
                    .item(position)
                    .and_downcast::<AppItem>();
                if let Some(item) = item {
                    overview.activate(&item);
                }
            },
        );
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[gtk::template_callbacks]
impl super::Overview {
    /// Escape in the search, which the entry binds itself and declines to
    /// pass on: the overview's one rule of Escape ([`super::Overview::escape`]).
    #[template_callback]
    fn stopped(&self, _entry: &gtk::SearchEntry) {
        self.escape();
    }

    /// A workspace of the strip was clicked.
    #[template_callback]
    fn workspace_chosen(&self, position: u32) {
        let _ = self.activate_action("overview.switch-workspace", Some(&position.to_variant()));
    }

    /// An app of the dock was clicked.
    #[template_callback]
    fn dock_chosen(&self, position: u32) {
        let _ = self.activate_action("overview.activate-app", Some(&position.to_variant()));
    }

    /// A result was clicked.
    #[template_callback]
    fn result_chosen(&self, position: u32) {
        let _ = self.activate_action("overview.activate-result", Some(&position.to_variant()));
    }
}

#[glib::derived_properties]
impl ObjectImpl for Overview {
    fn constructed(&self) {
        self.parent_constructed();
        let overview = self.obj().clone();
        // The results follow the search's text; Enter opens what is marked
        // first among the results of what is typed, though GTK says the
        // text changed a moment later (R23.4), once they came.
        let search = atomos_desktop_kit::search::Search::new(
            &self.search,
            glib::clone!(
                #[weak]
                overview,
                move |text: &str| overview.state().search(text)
            ),
        );
        search.on_enter(glib::clone!(
            #[weak]
            overview,
            move || overview.enter()
        ));
        // The dash's icons at the stylesheet's first size, gnome-shell's
        // 64 (dash.js:321), until a layout sizes them.
        self.dash_icons.set(
            atomos_shell_model::overview::DASH_ICON_SIZES
                .last()
                .copied()
                .unwrap_or_default(),
        );
        // Each part where the overview's rule lays it; the launch's
        // failure where its alignment says.
        self.controls.connect_get_child_position(glib::clone!(
            #[weak]
            overview,
            #[upgrade_or]
            None,
            move |_, part| overview.place(part)
        ));
        // A press on the dash while the apps are awaited is kept for them,
        // taken before the dock's own list sees it: it goes to the app
        // under it once they are in (`Overview::keep_press`).
        let press = gtk::GestureClick::new();
        press.set_propagation_phase(gtk::PropagationPhase::Capture);
        press.connect_pressed(glib::clone!(
            #[weak]
            overview,
            move |gesture, _, x, y| {
                let Some(dash) = overview.dash().compute_bounds(&overview) else {
                    return;
                };
                let point = (f64::from(dash.x()) + x, f64::from(dash.y()) + y);
                if overview.keep_press(point) {
                    gesture.set_state(gtk::EventSequenceState::Claimed);
                }
            }
        ));
        self.dash.add_controller(press);
        let provided = overview.state().provided();
        provided.connect_answering_notify(glib::clone!(
            #[weak]
            overview,
            move |provided| {
                if !provided.answering() {
                    overview.answers_came();
                }
            }
        ));
        let sections = provided.sections();
        self.sections.bind_model(
            Some(&sections),
            glib::clone!(
                #[weak]
                overview,
                #[upgrade_or_else]
                || gtk::ListBoxRow::new().upcast(),
                move |item| {
                    // The first result of the first section is what Enter
                    // opens where no app was found: the search's default.
                    let first = item
                        .downcast_ref::<crate::search_section::SearchSection>()
                        .is_some_and(|section| overview.holds_default(section));
                    super::section(item, first)
                }
            ),
        );
        // A section that answers later and goes first takes the mark of
        // what Enter opens; the rows of the others stay as they are.
        sections.connect_items_changed(glib::clone!(
            #[weak]
            overview,
            move |_, position, _, added| {
                if position == 0 && added > 0 {
                    overview.mark_first_result();
                }
            }
        ));
    }
}

impl WidgetImpl for Overview {
    fn size_allocate(&self, width: i32, height: i32, baseline: i32) {
        self.parent_size_allocate(width, height, baseline);
        let obj = self.obj();
        let windows = if self.results_box.is_visible() {
            Area::default()
        } else {
            bounds(&obj, &*self.windows)
        };
        // A strip not shown is told as none: the compositor draws none.
        let strip = if obj.state().strip_shown() {
            bounds(&obj, &*self.strip)
        } else {
            Area::default()
        };
        // The dash, kept in its place while the search shows its results:
        // the compositor moves it out below and back (`set_overview_areas`).
        let dock = bounds(&obj, &*self.dash);
        let areas = (windows, strip, dock);
        if self.areas.replace(Some(areas)) != Some(areas) {
            obj.state()
                .request(&Request::OverviewAreas(windows, strip, dock));
        }
        let mut region = vec![bounds(&obj, &*self.search), strip, dock];
        if self.results_box.is_visible() {
            region.push(bounds(&obj, &*self.results_box));
        }
        region.retain(Area::is_some);
        let cairo_region = gtk::cairo::Region::create();
        for area in &region {
            let _ = cairo_region.union_rectangle(&gtk::cairo::RectangleInt::new(
                area.x,
                area.y,
                area.width,
                area.height,
            ));
        }
        if let Some(surface) = obj.surface() {
            surface.set_input_region(Some(&cairo_region));
        }
        self.region.replace(region);
    }
}

/// `widget`'s rectangle in `window`'s coordinates, rounded out; none where
/// it is not laid out.
fn bounds(window: &super::Overview, widget: &impl IsA<gtk::Widget>) -> Area {
    widget
        .compute_bounds(window)
        .filter(|_| widget.is_visible())
        .map_or_default(|rect| {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "a widget's place in a window, far within i32"
            )]
            let (x, y, right, bottom) = (
                rect.x().floor() as i32,
                rect.y().floor() as i32,
                (rect.x() + rect.width()).ceil() as i32,
                (rect.y() + rect.height()).ceil() as i32,
            );
            Area {
                x,
                y,
                width: right - x,
                height: bottom - y,
            }
        })
}

impl WindowImpl for Overview {}
