// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/window.vala`, `data/ui/window.ui`, `src/header-bar.vala`,
//! `data/ui/header-bar.ui`; ported to Rust as gtk-rs's subclass, the header bar folded into
//! the window's template.
//!
//! The window's subclass.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::OnceCell;

use adw::subclass::prelude::*;
use atomos_desktop_kit::motion;
use glib::prelude::*;

use crate::alarm_face::AlarmFace;
use crate::clock::Clock;
use crate::keys;
use crate::ringing_panel::RingingPanel;
use crate::stopwatch_face::StopwatchFace;
use crate::stopwatch_page::StopwatchPage;
use crate::timer_face::TimerFace;
use crate::world_face::WorldFace;
use crate::world_standalone::WorldStandalone;

/// The window's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::Window)]
#[template(file = "../../data/ui/window.ui")]
pub struct Window {
    /// The toasts, over every page.
    #[template_child]
    pub(super) toast_overlay: TemplateChild<adw::ToastOverlay>,
    /// The main page, the standalone page, a stopwatch's page and the
    /// ringing page.
    #[template_child]
    pub(super) navigation_view: TemplateChild<adw::NavigationView>,
    /// The main page.
    #[template_child]
    pub(super) main_page: TemplateChild<adw::NavigationPage>,
    /// The standalone page.
    #[template_child]
    pub(super) world_subpage: TemplateChild<adw::NavigationPage>,
    /// The page of a stopwatch.
    #[template_child]
    pub(super) stopwatch_subpage: TemplateChild<adw::NavigationPage>,
    /// The ringing page.
    #[template_child]
    pub(super) alarm_subpage: TemplateChild<adw::NavigationPage>,
    /// The button that adds to the face shown.
    #[template_child]
    pub(super) new_button: TemplateChild<gtk::Button>,
    /// The main menu's button.
    #[template_child]
    pub(super) menu_button: TemplateChild<gtk::MenuButton>,
    /// The header bar: the view switcher its title, or the count selected.
    #[template_child]
    pub(super) header_bar: TemplateChild<adw::HeaderBar>,
    /// The header's view switcher, its title where the window is wide.
    #[template_child]
    pub(super) switcher: TemplateChild<adw::ViewSwitcher>,
    /// The bottom view switcher.
    #[template_child]
    pub(super) switcher_bar: TemplateChild<adw::ViewSwitcherBar>,
    /// The toggle of the selection.
    #[template_child]
    pub(super) select_button: TemplateChild<gtk::ToggleButton>,
    /// Select All and Delete, while the face selects.
    #[template_child]
    pub(super) selection_bar: TemplateChild<gtk::ActionBar>,
    /// The title while the face selects: how many items are selected.
    pub(super) selection_title: OnceCell<adw::WindowTitle>,

    /// The four faces.
    #[template_child]
    pub(super) stack: TemplateChild<adw::ViewStack>,
    /// The world clocks.
    #[template_child]
    pub(super) world: TemplateChild<WorldFace>,
    /// The alarms.
    #[template_child]
    pub(super) alarm: TemplateChild<AlarmFace>,
    /// The stopwatches.
    #[template_child]
    pub(super) stopwatch: TemplateChild<StopwatchFace>,
    /// The timers.
    #[template_child]
    pub(super) timer: TemplateChild<TimerFace>,
    /// The standalone clock.
    #[template_child]
    pub(super) world_standalone: TemplateChild<WorldStandalone>,
    /// The stopwatch of the stopwatch's page.
    #[template_child]
    pub(super) stopwatch_page: TemplateChild<StopwatchPage>,
    /// The ringing alarm.
    #[template_child]
    pub(super) alarm_ringing_panel: TemplateChild<RingingPanel>,
    /// The clock every face reads.
    #[property(get, construct_only)]
    pub(super) clock: OnceCell<Clock>,
    /// The Clocks' settings.
    pub(super) settings: OnceCell<gio::Settings>,
    /// The desktop's interface settings, which hold the clock format.
    pub(super) interface: OnceCell<Option<gio::Settings>>,
}

#[glib::object_subclass]
impl ObjectSubclass for Window {
    const NAME: &'static str = "AtomosClocksWindow";
    type Type = super::Window;
    type ParentType = adw::ApplicationWindow;

    fn class_init(class: &mut Self::Class) {
        WorldFace::ensure_type();
        AlarmFace::ensure_type();
        StopwatchFace::ensure_type();
        StopwatchPage::ensure_type();
        TimerFace::ensure_type();
        WorldStandalone::ensure_type();
        RingingPanel::ensure_type();
        class.bind_template();
        class.install_action("win.new", None, |window, _, _| window.activate_new());
        class.install_action("win.navigate-forward", None, |window, _, _| {
            window.navigate(true);
        });
        class.install_action("win.navigate-backward", None, |window, _, _| {
            window.navigate(false);
        });
        class.install_action(
            "win.set-page",
            Some(glib::VariantTy::STRING),
            |window, _, page| {
                // The action's type is a string: GTK gives no other.
                window.set_page(page.and_then(glib::Variant::str).unwrap_or_default());
            },
        );
        // Alt+1 to Alt+4 show the faces, `win.set-page` with the face's
        // name (upstream's `add_binding_action`).
        for (key, page) in keys::FACES {
            let shortcut = gtk::Shortcut::with_arguments(
                gtk::ShortcutTrigger::parse_string(key),
                Some(gtk::NamedAction::new("win.set-page")),
                &page.to_variant(),
            );
            class.add_shortcut(&shortcut);
        }
        class.install_action("win.select-all", None, |window, _, _| window.select_all());
        class.install_action("win.delete-selected", None, |window, _, _| {
            window.delete_selected();
        });
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for Window {
    fn constructed(&self) {
        self.parent_constructed();
        motion::content(&self.stack);
        self.obj().wire();
    }
}

impl WidgetImpl for Window {}
impl WindowImpl for Window {}
impl ApplicationWindowImpl for Window {}
impl AdwApplicationWindowImpl for Window {}
