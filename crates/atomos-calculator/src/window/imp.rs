// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-window.vala`; ported to Rust, tabs and the history pane
//! beside them.
//!
//! The window's subclass: its template's children, its properties and its
//! actions (GNOME Calculator's `MathWindow`, `src/math-window.vala`).

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::{Cell, OnceCell, RefCell};

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_calculator_model::workspace::worksheet::Worksheet;
use atomos_desktop_kit::tabs::ClosedTabs;
use atomos_desktop_kit::utility_pane::UtilityPane;

use crate::preferences::Preferences;
use crate::session::Session;
use crate::settings::View;

/// The window's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::Window)]
#[template(file = "../../data/ui/window.ui")]
pub struct Window {
    /// Where a failed action is said.
    #[template_child]
    pub(super) toasts: TemplateChild<adw::ToastOverlay>,
    /// The view picker's button, titled with the selected tab's view.
    #[template_child]
    pub(super) view_button: TemplateChild<gtk::MenuButton>,
    /// The view picker.
    #[template_child]
    pub(super) view_popover: TemplateChild<gtk::Popover>,
    /// The picker's list of views.
    #[template_child]
    pub(super) view_list: TemplateChild<gtk::ListBox>,
    /// The main menu's button.
    #[template_child(id = "primary_menu_button")]
    pub(super) primary_menu: TemplateChild<gtk::MenuButton>,
    /// Undo.
    #[template_child]
    pub(super) undo_button: TemplateChild<gtk::Button>,
    /// Redo's slot in the header, which the view shows or hides; the narrow
    /// width hides the button in it.
    #[template_child]
    pub(super) redo_slot: TemplateChild<adw::Bin>,
    /// The history pane's toggle, which the view shows or hides; the
    /// compact width hides the slot it sits in.
    #[template_child]
    pub(super) history_button: TemplateChild<gtk::ToggleButton>,
    /// The tab button, which opens the overview below the narrow width.
    #[template_child]
    pub(super) tab_button: TemplateChild<adw::TabButton>,
    /// The tabs' bar, shown while there are two or more tabs.
    #[template_child]
    pub(super) tab_bar: TemplateChild<adw::TabBar>,
    /// The overview of the tabs.
    #[template_child]
    pub(super) tab_overview: TemplateChild<adw::TabOverview>,
    /// The tabs, each a [`crate::sheet::Sheet`].
    #[template_child]
    pub(super) tab_view: TemplateChild<adw::TabView>,
    /// The history pane beside the tabs, over them, or a bottom sheet, as
    /// the window's width asks: the kit's utility pane.
    #[template_child]
    pub(super) history_pane: TemplateChild<UtilityPane>,
    /// The history panes of the tabs, the selected tab's shown: it follows
    /// the tab, which changes at once.
    #[template_child]
    pub(super) history_stack: TemplateChild<gtk::Stack>,
    /// The selected tab's view, which the picker and the window's view keys
    /// choose.
    #[property(get, set = Self::set_view, explicit_notify, builder(View::Basic))]
    pub(super) view: Cell<View>,
    /// Whether the selected tab shows its keys, which the picker's switch
    /// and Ctrl+Alt+K choose.
    #[property(get, set, default = true)]
    pub(super) keypad: Cell<bool>,
    /// The person's preferences.
    #[property(get, set, construct_only)]
    pub(super) settings: OnceCell<gio::Settings>,
    /// The session that keeps the window.
    pub(super) session: RefCell<Session>,
    /// Whether the selected tab has something to undo.
    #[property(get, set)]
    pub(super) can_undo: Cell<bool>,
    /// Whether the selected tab has something to redo.
    #[property(get, set)]
    pub(super) can_redo: Cell<bool>,
    /// Whether the selected tab's display shows a result that offers
    /// another form.
    #[property(get, set)]
    pub(super) can_switch_form: Cell<bool>,
    /// The bindings of the selected tab to the window's parts, undone when
    /// another is selected.
    pub(super) bound: RefCell<Vec<glib::Binding>>,
    /// The handlers on the selected tab, disconnected when another is
    /// selected.
    pub(super) followed: RefCell<Vec<(glib::Object, glib::SignalHandlerId)>>,
    /// The worksheets of the tabs closed in this window, which Shift+Ctrl+T
    /// opens again, the newest first (the kit's one policy).
    pub(super) closed: RefCell<ClosedTabs<Worksheet>>,
    /// Whether the view is being mirrored from the selected tab, rather
    /// than chosen: a chosen view gives the window its width.
    pub(super) mirroring: Cell<bool>,
    /// The preferences dialog, made when first shown.
    pub(super) preferences: OnceCell<Preferences>,
    /// The height the window last took from its content, at its view's
    /// width: none until it first does, and never where it opened at a
    /// size of its own. A window still this high has not been sized by the
    /// person, and takes the next view's content's height too.
    pub(super) fitted: Cell<Option<i32>>,
}

#[glib::object_subclass]
impl ObjectSubclass for Window {
    const NAME: &'static str = "AtomosCalculatorWindow";
    type Type = super::Window;
    type ParentType = adw::ApplicationWindow;

    fn class_init(class: &mut Self::Class) {
        crate::sheet::Sheet::ensure_type();
        UtilityPane::ensure_type();
        class.bind_template();
        super::actions::install(class);
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl Window {
    /// Switches the selected tab's view, from the picker, a view's key or
    /// the command line.
    fn set_view(&self, view: View) {
        let changed = self.view.replace(view) != view;
        let window = self.obj();
        if !self.mirroring.get() {
            window.view_chosen(view);
        }
        if changed {
            window.view_changed();
            window.notify_view();
        }
    }
}

#[glib::derived_properties]
impl ObjectImpl for Window {
    fn constructed(&self) {
        self.parent_constructed();
        // The history pane follows the selected tab, and a tab changes at
        // once (R20.6's tabs).
        atomos_desktop_kit::motion::instant(&self.history_stack);
    }
}

impl WidgetImpl for Window {
    // Once mapped: laid out before, unmapped, its breakpoint's change
    // left libadwaita restoring a focus it took as lost, and the display's
    // focus moved on to the next key once the window was mapped.
    fn map(&self) {
        self.parent_map();
        self.obj().fit_as_mapped();
    }

    fn size_allocate(&self, width: i32, height: i32, baseline: i32) {
        self.parent_size_allocate(width, height, baseline);
        self.obj().follow_content(width);
    }
}

impl WindowImpl for Window {
    fn close_request(&self) -> glib::Propagation {
        self.obj().closing();
        self.parent_close_request()
    }
}

impl ApplicationWindowImpl for Window {}

impl AdwApplicationWindowImpl for Window {}
