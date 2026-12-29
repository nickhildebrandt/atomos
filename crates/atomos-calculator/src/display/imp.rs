// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-display.vala`; ported to Rust, the view's typing routed
//! through the engine's editor.
//!
//! The display's subclass.

use std::cell::{Cell, OnceCell, RefCell};

use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::completion_provider::CompletionProvider;
use crate::equation::Equation;

/// The display's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::Display)]
#[template(file = "../../data/ui/display.ui")]
pub struct Display {
    /// Scrolls the equation sideways.
    #[template_child(id = "display_scrolled")]
    pub(super) scrolled: TemplateChild<gtk::ScrolledWindow>,
    /// The equation.
    #[template_child]
    pub(super) source_view: TemplateChild<sourceview5::View>,
    /// Marks a result whose text is not its value.
    #[template_child]
    pub(super) approximate_marker: TemplateChild<gtk::Label>,
    /// Switches the result between its forms.
    #[template_child]
    pub(super) form_button: TemplateChild<gtk::Button>,
    /// Deletes before the cursor.
    #[template_child]
    pub(super) backspace_button: TemplateChild<gtk::Button>,
    /// Turns while a solve runs.
    #[template_child]
    pub(super) spinner: TemplateChild<adw::Spinner>,
    /// The status: a failure, or the number in the other bases.
    #[template_child]
    pub(super) info_view: TemplateChild<gtk::TextView>,
    /// The equation shown.
    pub(super) equation: OnceCell<Equation>,
    /// The completion's providers, by kind.
    pub(super) providers: RefCell<Vec<CompletionProvider>>,
    /// The providers the settings enable.
    pub(super) enabled: RefCell<Vec<CompletionProvider>>,
    /// Whether the completion's list is open.
    pub(super) completing: Cell<bool>,
    /// Whether the window is in the programming mode, where the status line
    /// shows the other bases, and Ctrl+O is the octal base.
    #[property(get, set)]
    pub(super) programming: Cell<bool>,
    /// Whether the on-screen keyboard may open, in the keyboard mode, where
    /// there are no keys: the backspace key then hides, as upstream.
    #[property(get, set)]
    pub(super) enable_osk: Cell<bool>,
    /// The settings and the handler that follows their completions, which
    /// outlive the display.
    pub(super) completions_handler: RefCell<Option<(gio::Settings, glib::SignalHandlerId)>>,
}

#[glib::object_subclass]
impl ObjectSubclass for Display {
    const NAME: &'static str = "AtomosCalculatorDisplay";
    type Type = super::Display;
    type ParentType = gtk::Box;

    fn class_init(class: &mut Self::Class) {
        sourceview5::View::ensure_type();
        class.bind_template();
        class.bind_template_instance_callbacks();
        class.set_css_name("mathdisplay");
        class.install_action("display.backspace", None, |display, _, _| {
            display.backspace();
        });
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for Display {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().bind_keyboard();
    }

    fn dispose(&self) {
        self.completions_handler
            .take()
            .into_iter()
            .for_each(|(settings, handler)| settings.disconnect(handler));
    }
}

impl WidgetImpl for Display {
    fn grab_focus(&self) -> bool {
        self.source_view.grab_focus()
    }
}

impl BoxImpl for Display {}
