// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-window.vala`, `src/math-buttons.vala`; ported to Rust,
//! the window's content moved into each tab, one workspace.
//!
//! The sheet's subclass: its template's children, its properties and its
//! signal.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::{Cell, OnceCell, RefCell};
use std::sync::OnceLock;

use adw::prelude::*;
use adw::subclass::prelude::*;
use glib::subclass::Signal;

use crate::converter::Converter;
use crate::display::Display;
use crate::equation::Equation;
use crate::history::History;
use crate::history_view::HistoryView;
use crate::settings::View;

/// The sheet's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::Sheet)]
#[template(file = "../../data/ui/sheet.ui")]
pub struct Sheet {
    /// The display's card.
    #[template_child]
    pub(super) display_box: TemplateChild<gtk::Box>,
    /// The display.
    #[template_child]
    pub(super) display: TemplateChild<Display>,
    /// The converter, shown in the Units view.
    #[template_child]
    pub(super) converter: TemplateChild<Converter>,
    /// The scrolled view of the panels of keys, below the display.
    #[template_child]
    pub(super) keys: TemplateChild<gtk::ScrolledWindow>,
    /// The panels of keys, one per view and named by the view's word,
    /// each made when first shown.
    #[template_child]
    pub(super) panel_stack: TemplateChild<adw::ViewStack>,
    /// The view.
    #[property(get, set = Self::set_view, explicit_notify, builder(View::Basic))]
    pub(super) view: Cell<View>,
    /// Whether the keys are shown below the display.
    #[property(get, set = Self::set_keypad, explicit_notify, default = true)]
    pub(super) keypad: Cell<bool>,
    /// Whether the inverse functions are shown: the inverse key, or Shift
    /// held.
    #[property(get, set)]
    pub(super) inverse: Cell<bool>,
    /// The base of the Programming view, the workspace's.
    #[property(get, set = Self::set_programming_base, explicit_notify, minimum = 2, maximum = 16, default = 10)]
    pub(super) programming_base: Cell<u32>,
    /// The person's preferences.
    #[property(get, set, construct_only)]
    pub(super) settings: OnceCell<gio::Settings>,
    /// The equation the display edits.
    #[property(get, set, construct_only)]
    pub(super) equation: OnceCell<Equation>,
    /// The workspace's history, which its pane shows.
    pub(super) history: History,
    /// The workspace's history pane, which the window shows beside the
    /// keys while the sheet is the selected tab.
    pub(super) history_view: OnceCell<HistoryView>,
    /// The panels made so far, by view.
    pub(super) panels: RefCell<Vec<(View, gtk::Widget)>>,
    /// The calculation of the history the display shows while the history
    /// is walked, newest first; none at the walk's start.
    pub(super) walked: Cell<Option<usize>>,
    /// What the display held before the history was walked.
    pub(super) saved: RefCell<Option<String>>,
    /// Whether the history is being walked, so that the display's change
    /// does not end the walk.
    pub(super) walking: Cell<bool>,
    /// Whether the next answer is to be announced.
    pub(super) announcing: Cell<bool>,
}

#[glib::object_subclass]
impl ObjectSubclass for Sheet {
    const NAME: &'static str = "AtomosCalculatorSheet";
    type Type = super::Sheet;
    type ParentType = adw::Bin;

    fn class_init(class: &mut Self::Class) {
        Display::ensure_type();
        Converter::ensure_type();
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl Sheet {
    /// Switches the view, from the picker, its keys or a worksheet.
    fn set_view(&self, view: View) {
        if self.view.replace(view) != view {
            self.obj().view_changed();
            self.obj().notify_view();
        }
    }

    /// Shows or hides the keys.
    fn set_keypad(&self, shown: bool) {
        if self.keypad.replace(shown) != shown {
            self.obj().notify_keypad();
            self.obj().kept_changed();
        }
    }

    /// Sets the Programming view's base, which the equation takes in that
    /// view; told only where it changes, so that the equation's base,
    /// bound both ways, settles.
    fn set_programming_base(&self, base: u32) {
        if self.programming_base.replace(base) != base {
            self.obj().notify_programming_base();
            self.obj().kept_changed();
        }
    }
}

#[glib::derived_properties]
impl ObjectImpl for Sheet {
    fn constructed(&self) {
        self.parent_constructed();
        // The views' panels are peer views: one crossfades into another.
        atomos_desktop_kit::motion::content(&self.panel_stack);
    }

    fn signals() -> &'static [Signal] {
        static SIGNALS: OnceLock<Vec<Signal>> = OnceLock::new();
        // `changed`: what the workspace keeps changed -- its names, its
        // history, the state of its views -- so that the session writes it.
        SIGNALS.get_or_init(|| vec![Signal::builder("changed").build()])
    }
}

impl WidgetImpl for Sheet {}

impl BinImpl for Sheet {}
