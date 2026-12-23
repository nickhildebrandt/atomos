// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's subclass.

use std::cell::{Cell, OnceCell, RefCell};
use std::time::Duration;

use adw::subclass::prelude::*;
use atomos_desktop_kit::empty_state::EmptyState;
use atomos_desktop_kit::operations::{Indicator, Operation, Operations};
use atomos_places::{Coordinates, Place};
use atomos_weather_model::kept::Kept;
use glib::prelude::*;
use gtk::prelude::WidgetExt;

use crate::application::Sources;
use crate::hourly_graph::HourlyGraph;
use crate::place_item::PlaceItem;
use crate::places_popover::PlacesPopover;
use crate::portal::Watch;
use crate::report::Report;

/// What the window shows.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Shown {
    /// The welcome page: no place.
    #[default]
    Nothing,
    /// The current location.
    Current,
    /// A place kept, by its identifier.
    Place(String),
}

/// Where the current location stands.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum Location {
    /// `automatic-location` is off.
    #[default]
    Off,
    /// The portal is asked.
    Locating,
    /// The portal said where the machine is, and the city nearest it.
    Located(Coordinates, Option<&'static Place>),
    /// The portal is absent or refused.
    Unavailable,
}

/// The window's subclass.
#[derive(Debug, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::Window)]
#[template(file = "../../data/ui/window.ui")]
pub struct Window {
    /// The toasts.
    #[template_child]
    pub(super) toast_overlay: TemplateChild<adw::ToastOverlay>,
    /// The welcome page, the spinner and the place's page: states of one
    /// view, which crossfade.
    #[template_child]
    pub(super) pages: TemplateChild<adw::ViewStack>,
    /// The refresh button's face: its icon, or a spinner while a forecast
    /// is fetched.
    #[template_child]
    pub(super) refresh_stack: TemplateChild<gtk::Stack>,
    /// The welcome page: no place kept.
    #[template_child]
    pub(super) welcome: TemplateChild<EmptyState>,
    /// The welcome page's places popover, which points at its button
    /// (`Window::wire`).
    pub(super) welcome_popover: PlacesPopover,
    /// The page of a forecast's first load, which shows its operation.
    #[template_child]
    pub(super) loading_page: TemplateChild<EmptyState>,
    /// The place's page's places button.
    #[template_child]
    pub(super) places_button: TemplateChild<gtk::MenuButton>,
    /// The place's page's places popover.
    #[template_child]
    pub(super) places_popover: TemplateChild<PlacesPopover>,
    /// The main menu's button.
    #[template_child]
    pub(super) menu_button: TemplateChild<gtk::MenuButton>,
    /// The trends.
    #[template_child]
    pub(super) trends: TemplateChild<gtk::ListBox>,
    /// The hourly and the daily view.
    #[template_child]
    pub(super) forecast_stack: TemplateChild<adw::ViewStack>,
    /// The hourly view's scroller.
    #[template_child]
    pub(super) hourly_scroller: TemplateChild<gtk::ScrolledWindow>,
    /// The hourly graph.
    #[template_child]
    pub(super) hourly_graph: TemplateChild<HourlyGraph>,
    /// The daily view.
    #[template_child]
    pub(super) daily_list: TemplateChild<gtk::ListBox>,
    /// The button that pages to earlier hours.
    #[template_child]
    pub(super) earlier_button: TemplateChild<gtk::Button>,
    /// The button that pages to later hours.
    #[template_child]
    pub(super) later_button: TemplateChild<gtk::Button>,
    /// Whether a place's forecast is shown.
    #[property(get)]
    pub(super) place_shown: Cell<bool>,
    /// The banner's sentence.
    #[property(get)]
    pub(super) banner: RefCell<String>,
    /// Whether the banner is shown.
    #[property(get)]
    pub(super) banner_shown: Cell<bool>,
    /// The refresh button's face: `icon`, or `spinner` while a forecast
    /// is fetched.
    #[property(get)]
    pub(super) refresh_face: RefCell<String>,
    /// The current location's row and the places kept.
    #[property(get)]
    pub(super) places: gio::ListStore,
    /// The welcome page's offer: "Show Weather for" the city of the
    /// system's zone.
    #[property(get)]
    pub(super) offer: RefCell<String>,
    /// Whether the welcome page offers a city.
    #[property(get)]
    pub(super) offered: Cell<bool>,
    /// The forecast of the place shown.
    #[property(get, nullable)]
    pub(super) report: RefCell<Option<Report>>,
    /// The application's work, of which each forecast's load is one.
    #[property(get, set, construct_only)]
    pub(super) operations: OnceCell<Operations>,
    /// The place the forecast shown is asked for; none on the welcome
    /// page.
    pub(super) target: RefCell<Option<super::Target>>,
    /// The forecast service and the time.
    pub(super) sources: OnceCell<Sources>,
    /// The Weather's settings.
    pub(super) settings: OnceCell<gio::Settings>,
    /// The desktop's interface settings, which hold the clock format.
    pub(super) interface: OnceCell<Option<gio::Settings>>,
    /// The places kept.
    pub(super) kept: RefCell<Kept>,
    /// What is shown.
    pub(super) shown: RefCell<Shown>,
    /// Where the current location stands.
    pub(super) location: Cell<Location>,
    /// The current location's row.
    pub(super) current: PlaceItem,
    /// The city of the system's zone the welcome page offers.
    pub(super) offered_place: Cell<Option<&'static Place>>,
    /// The fetch under way.
    pub(super) fetch: RefCell<Option<glib::JoinHandle<()>>>,
    /// The operation of the fetch under way (R23.5): the forecast's load,
    /// a look for the view.
    pub(super) loading: RefCell<Option<Operation>>,
    /// The search for the city of the system's zone.
    pub(super) offering: RefCell<Option<glib::JoinHandle<()>>>,
    /// The refresh planned: at the forecast's expiry, or a retry after a
    /// failure.
    pub(super) expiry: RefCell<Option<glib::SourceId>>,
    /// How long after its answer the refresh planned comes; none while
    /// none is.
    pub(super) planned: Cell<Option<Duration>>,
    /// The failed or out-of-date answers in a row for the place shown,
    /// which the retry's wait doubles with.
    pub(super) failures: Cell<u32>,
    /// Whether the current location, shown last, is shown as soon as the
    /// portal says where the machine is: until then the window shows what
    /// it would without it.
    pub(super) awaiting_current: Cell<bool>,
    /// The minute's tick of "Updated ...", while the window is mapped.
    pub(super) ticker: RefCell<Option<glib::SourceId>>,
    /// The portal's session, while `automatic-location` is on.
    pub(super) watch: RefCell<Option<Watch>>,
    /// The hourly view's paging, the kit's move, made at the first.
    pub(super) paging: OnceCell<atomos_desktop_kit::motion::Move>,
    /// The settings and their handler of `automatic-location`'s changes,
    /// disconnected as the window ends.
    pub(super) location_changed: RefCell<Option<(gio::Settings, glib::SignalHandlerId)>>,
}

impl Default for Window {
    fn default() -> Self {
        Self {
            toast_overlay: TemplateChild::default(),
            pages: TemplateChild::default(),
            refresh_stack: TemplateChild::default(),
            welcome: TemplateChild::default(),
            welcome_popover: glib::Object::new(),
            loading_page: TemplateChild::default(),
            places_button: TemplateChild::default(),
            places_popover: TemplateChild::default(),
            menu_button: TemplateChild::default(),
            trends: TemplateChild::default(),
            forecast_stack: TemplateChild::default(),
            hourly_scroller: TemplateChild::default(),
            hourly_graph: TemplateChild::default(),
            daily_list: TemplateChild::default(),
            earlier_button: TemplateChild::default(),
            later_button: TemplateChild::default(),
            place_shown: Cell::new(false),
            banner: RefCell::default(),
            banner_shown: Cell::new(false),
            refresh_face: RefCell::new(String::from("icon")),
            places: gio::ListStore::new::<PlaceItem>(),
            offer: RefCell::default(),
            offered: Cell::new(false),
            report: RefCell::default(),
            target: RefCell::default(),
            operations: OnceCell::new(),
            sources: OnceCell::new(),
            settings: OnceCell::new(),
            interface: OnceCell::new(),
            kept: RefCell::default(),
            shown: RefCell::default(),
            location: Cell::new(Location::Off),
            current: PlaceItem::current_location(""),
            offered_place: Cell::new(None),
            fetch: RefCell::default(),
            loading: RefCell::default(),
            offering: RefCell::default(),
            expiry: RefCell::default(),
            planned: Cell::new(None),
            failures: Cell::new(0),
            awaiting_current: Cell::new(false),
            ticker: RefCell::default(),
            watch: RefCell::default(),
            paging: OnceCell::new(),
            location_changed: RefCell::default(),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Window {
    const NAME: &'static str = "AtomosWeatherWindow";
    type Type = super::Window;
    type ParentType = adw::ApplicationWindow;

    fn class_init(class: &mut Self::Class) {
        EmptyState::ensure_type();
        Indicator::ensure_type();
        PlacesPopover::ensure_type();
        HourlyGraph::ensure_type();
        Report::ensure_type();
        class.bind_template();
        class.install_action("win.refresh", None, |window, _, _| window.refresh());
        class.install_action("win.search", None, |window, _, _| window.search(""));
        class.install_action("win.show-offer", None, |window, _, _| window.take_offer());
        class.install_action("win.page-earlier", None, |window, _, _| window.page(true));
        class.install_action("win.page-later", None, |window, _, _| window.page(false));
        class.install_action(
            "win.show-place",
            Some(glib::VariantTy::STRING),
            |window, _, identifier| {
                // The action's type is a string: GTK gives no other.
                window.show(identifier.and_then(glib::Variant::str).unwrap_or_default());
            },
        );
        class.install_action(
            "win.add-place",
            Some(glib::VariantTy::STRING),
            |window, _, identifier| {
                window.add(identifier.and_then(glib::Variant::str).unwrap_or_default());
            },
        );
        class.install_action(
            "win.remove-place",
            Some(glib::VariantTy::STRING),
            |window, _, identifier| {
                window.remove(identifier.and_then(glib::Variant::str).unwrap_or_default());
            },
        );
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for Window {
    fn constructed(&self) {
        self.parent_constructed();
        // The welcome, the spinner and the place, and the hourly and daily
        // forecasts, are views and states of views; the refresh button's
        // icon and spinner are a control's face.
        atomos_desktop_kit::motion::content(&self.pages);
        atomos_desktop_kit::motion::content(&self.forecast_stack);
        atomos_desktop_kit::motion::instant(&self.refresh_stack);
        self.obj().wire();
    }

    fn dispose(&self) {
        self.obj().stop();
        self.welcome_popover.unparent();
    }
}

impl WidgetImpl for Window {}
impl WindowImpl for Window {}
impl ApplicationWindowImpl for Window {}
impl AdwApplicationWindowImpl for Window {}
