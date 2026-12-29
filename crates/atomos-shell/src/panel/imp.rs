// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/status/volume.js`; ported to Rust, the volume scrolled through
//! the settings daemon, the menus made at their first opening.
//!
//! The top bar's subclass.

use std::cell::RefCell;

use atomos_desktop_kit::motion;
use glib::prelude::*;
use glib::subclass::prelude::*;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::calendar::Calendar;
use crate::date_menu::DateMenu;
use crate::quick_settings_menu::QuickSettingsMenu;
use crate::state::State;
use crate::wall_clock::WallClock;
use crate::workspace_dots::WorkspaceDots;

/// The top bar's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[template(file = "../../data/ui/panel.ui")]
#[properties(wrapper_type = super::Panel)]
pub struct Panel {
    /// What it shows of the desktop.
    #[property(get, construct_only)]
    pub(super) state: RefCell<State>,
    /// The clock it shows.
    #[property(get, construct_only)]
    pub(super) clock: RefCell<WallClock>,
    /// The date menu's calendar.
    #[property(get, construct_only)]
    pub(super) calendar: RefCell<Calendar>,
    /// The Activities button.
    #[template_child]
    pub(super) activities: gtk::TemplateChild<gtk::ToggleButton>,
    /// The workspace indicator.
    #[template_child]
    pub(super) dots: gtk::TemplateChild<WorkspaceDots>,
    /// The clock's button.
    #[template_child(id = "clock")]
    pub(super) clock_button: gtk::TemplateChild<gtk::MenuButton>,
    /// The providers' live items.
    #[template_child]
    pub(super) live: gtk::TemplateChild<gtk::FlowBox>,
    /// The quick settings' button.
    #[template_child(id = "quick_settings")]
    pub(super) quick_settings_button: gtk::TemplateChild<gtk::MenuButton>,
    /// The output's volume among the button's indicators.
    #[template_child]
    pub(super) volume: gtk::TemplateChild<gtk::Image>,
    /// The indicator that the machine is kept awake.
    #[template_child(id = "keep_awake")]
    pub(super) keep_awake_indicator: gtk::TemplateChild<gtk::Image>,
}

#[glib::object_subclass]
impl ObjectSubclass for Panel {
    const NAME: &'static str = "AtomosShellPanel";
    type Type = super::Panel;
    type ParentType = gtk::Window;

    fn class_init(class: &mut Self::Class) {
        State::ensure_type();
        crate::provided::Provided::ensure_type();
        crate::quick_settings::QuickSettings::ensure_type();
        WallClock::ensure_type();
        WorkspaceDots::ensure_type();
        class.bind_template();
        class.install_action("panel.toggle-overview", None, |panel, _, _| {
            panel.state().toggle_overview();
        });
        class.install_action(
            super::RUN_LIVE_ACTION,
            Some(&<(u32, u32)>::static_variant_type()),
            // GTK hands the action no target of another type; were it to,
            // the place of no item runs nothing, as one no longer shown.
            |panel, _, target| {
                let (position, index) = target
                    .and_then(glib::Variant::get::<(u32, u32)>)
                    .unwrap_or((u32::MAX, u32::MAX));
                super::run_live_action(&panel.state().provided(), position, index);
            },
        );
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for Panel {
    fn constructed(&self) {
        self.parent_constructed();
        // The date menu is made when it is first opened (R16.2): its popover
        // is the menu button's to make, from the calendar.
        self.clock_button.set_create_popup_func(glib::clone!(
            #[weak(rename_to = panel)]
            self.obj(),
            move |button| {
                if button.popover().is_some() {
                    return;
                }
                let provided = panel.state().provided();
                let popover = gtk::Popover::builder()
                    .child(&DateMenu::new(&panel.calendar(), &provided))
                    .css_classes(["datemenu-popover"])
                    .build();
                // Each opening asks the date menu's providers again
                // (decision 0262, point 6).
                popover.connect_show(move |_| provided.refresh_date_menu());
                // It fades in as it opens (decision 0257).
                motion::opening(&popover);
                button.set_popover(Some(&popover));
            }
        ));
        // The quick settings menu is made when it is first opened as well;
        // each opening asks the power menu's owners again what they offer.
        self.quick_settings_button
            .set_create_popup_func(glib::clone!(
                #[weak(rename_to = panel)]
                self.obj(),
                move |button| {
                    if button.popover().is_some() {
                        return;
                    }
                    let state = panel.state();
                    let model = state.quick_settings();
                    let menu = QuickSettingsMenu::new(&model, &state);
                    let popover = gtk::Popover::builder()
                        .child(&menu)
                        .css_classes(["quick-settings-popover"])
                        .build();
                    popover.connect_show(move |_| model.refresh());
                    popover.connect_hide(move |_| menu.close_submenu());
                    motion::opening(&popover);
                    button.set_popover(Some(&popover));
                }
            ));
        // The menu button is named, and its toggle, which a screen reader
        // reaches, is labelled by it, as the kit names every menu button's.
        let system = crate::messages::text(&crate::messages::SYSTEM);
        self.quick_settings_button
            .update_property(&[gtk::accessible::Property::Label(&system)]);
        atomos_desktop_kit::accessible::name_toggle(&self.quick_settings_button);
        let panel = self.obj();
        // A scroll over the volume moves it, a step of the wheel or of a
        // touchpad's run two percent (`OutputIndicator`'s scroll-event).
        let scroll = gtk::EventControllerScroll::new(
            gtk::EventControllerScrollFlags::VERTICAL | gtk::EventControllerScrollFlags::DISCRETE,
        );
        scroll.connect_scroll(glib::clone!(
            #[weak(rename_to = panel)]
            self.obj(),
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |_, _, dy| {
                panel.state().quick_settings().scroll_volume(dy);
                glib::Propagation::Stop
            }
        ));
        self.volume.add_controller(scroll);
        let provided = panel.state().provided();
        provided.set_clock(&panel.clock());
        self.live.bind_model(
            Some(&provided.live_items()),
            glib::clone!(
                #[weak]
                provided,
                #[upgrade_or_else]
                || gtk::FlowBoxChild::new().upcast(),
                move |item| {
                    let position = provided
                        .live_items()
                        .find(item)
                        .unwrap_or(gtk::INVALID_LIST_POSITION);
                    super::live_item(item, position)
                }
            ),
        );
    }
}

impl WidgetImpl for Panel {}

impl WindowImpl for Panel {}
