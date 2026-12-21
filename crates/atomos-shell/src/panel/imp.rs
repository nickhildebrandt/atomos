// SPDX-License-Identifier: GPL-3.0-or-later

//! The top bar's subclass.

use std::cell::RefCell;

use glib::prelude::*;
use glib::subclass::prelude::*;
use gtk::subclass::prelude::*;

use crate::calendar::Calendar;
use crate::date_menu::DateMenu;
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
}

#[glib::object_subclass]
impl ObjectSubclass for Panel {
    const NAME: &'static str = "AtomosShellPanel";
    type Type = super::Panel;
    type ParentType = gtk::Window;

    fn class_init(class: &mut Self::Class) {
        State::ensure_type();
        WallClock::ensure_type();
        WorkspaceDots::ensure_type();
        class.bind_template();
        class.install_action("panel.toggle-overview", None, |panel, _, _| {
            panel.state().toggle_overview();
        });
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
                let popover = gtk::Popover::builder()
                    .child(&DateMenu::new(&panel.calendar()))
                    .css_classes(["datemenu-popover"])
                    .build();
                button.set_popover(Some(&popover));
            }
        ));
    }
}

impl WidgetImpl for Panel {}

impl WindowImpl for Panel {}
