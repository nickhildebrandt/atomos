// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's subclass: its template's children, its properties and its
//! actions (GNOME Calculator 51.1's `MathWindow`, `src/math-window.vala`).

use std::cell::{Cell, OnceCell, RefCell};

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::converter::Converter;
use crate::display::Display;
use crate::equation::Equation;
use crate::history_view::HistoryView;
use crate::preferences::Preferences;
use crate::settings::Mode;

/// The window's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::Window)]
#[template(file = "../../data/ui/window.ui")]
pub struct Window {
    /// Where a failed action is said.
    #[template_child]
    pub(super) toasts: TemplateChild<adw::ToastOverlay>,
    /// The mode menu's button, titled with the mode.
    #[template_child]
    pub(super) menu_button: TemplateChild<gtk::MenuButton>,
    /// The main menu's button.
    #[template_child(id = "primary_menu_button")]
    pub(super) primary_menu: TemplateChild<gtk::MenuButton>,
    /// Undo.
    #[template_child]
    pub(super) undo_button: TemplateChild<gtk::Button>,
    /// Redo.
    #[template_child]
    pub(super) redo_button: TemplateChild<gtk::Button>,
    /// The card of the history and the display.
    #[template_child]
    pub(super) display_box: TemplateChild<gtk::Box>,
    /// The history.
    #[template_child]
    pub(super) history: TemplateChild<HistoryView>,
    /// The display.
    #[template_child]
    pub(super) display: TemplateChild<Display>,
    /// The converter, shown in the conversion mode.
    #[template_child]
    pub(super) converter: TemplateChild<Converter>,
    /// The panels of keys, one per mode, each made when first shown.
    #[template_child]
    pub(super) panel_stack: TemplateChild<gtk::Stack>,
    /// The mode.
    #[property(get, set = Self::set_mode, builder(Mode::Basic))]
    pub(super) mode: Cell<Mode>,
    /// Whether the inverse functions are shown: the inverse key, or Shift
    /// held.
    #[property(get, set)]
    pub(super) inverse: Cell<bool>,
    /// The base of the programming mode, which the settings keep.
    #[property(get, set = Self::set_programming_base, explicit_notify, minimum = 2, maximum = 16, default = 10)]
    pub(super) programming_base: Cell<u32>,
    /// The window's settings.
    #[property(get, set, construct_only)]
    pub(super) settings: OnceCell<gio::Settings>,
    /// The equation the display edits.
    #[property(get, set, construct_only)]
    pub(super) equation: OnceCell<Equation>,
    /// The panels made so far, by mode.
    pub(super) panels: RefCell<Vec<(Mode, gtk::Widget)>>,
    /// The history row the previous-equation key goes back from.
    pub(super) forked_row: Cell<i32>,
    /// What the display held before the history was walked.
    pub(super) saved: RefCell<Option<String>>,
    /// Whether the history is being walked, so that the display's change
    /// does not end the walk.
    pub(super) walking: Cell<bool>,
    /// Whether the next answer is to be announced.
    pub(super) announcing: Cell<bool>,
    /// The preferences dialog, made when first shown.
    pub(super) preferences: OnceCell<Preferences>,
    /// Whether the mode being set came from the command line, and so is not
    /// saved.
    pub(super) mode_unsaved: Cell<bool>,
}

#[glib::object_subclass]
impl ObjectSubclass for Window {
    const NAME: &'static str = "AtomosCalculatorWindow";
    type Type = super::Window;
    type ParentType = adw::ApplicationWindow;

    fn class_init(class: &mut Self::Class) {
        HistoryView::ensure_type();
        Display::ensure_type();
        Converter::ensure_type();
        class.bind_template();
        class.install_property_action("win.mode", "mode");
        class.install_action("win.paste", None, |window, _, _| window.paste());
        // The history's choices: an answer to insert, an equation to show.
        class.install_action(
            "win.insert-answer",
            Some(glib::VariantTy::STRING),
            |window, _, answer| {
                window
                    .equation()
                    .insert_selected(answer.and_then(glib::Variant::str).unwrap_or_default());
            },
        );
        class.install_action(
            "win.show-equation",
            Some(glib::VariantTy::STRING),
            |window, _, equation| {
                window
                    .equation()
                    .set_text(equation.and_then(glib::Variant::str).unwrap_or_default());
            },
        );
        class.install_action("win.preferences", None, |window, _, _| {
            window.show_preferences();
        });
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl Window {
    /// Switches the mode, from the mode menu, the keys or the command line.
    fn set_mode(&self, mode: Mode) {
        self.mode.set(mode);
        self.obj().mode_changed();
    }

    /// Sets the programming mode's base, which the equation takes in that
    /// mode; told only where it changes, so that the equation's base, bound
    /// both ways, settles.
    fn set_programming_base(&self, base: u32) {
        if self.programming_base.replace(base) != base {
            self.obj().notify_programming_base();
        }
    }
}

#[glib::derived_properties]
impl ObjectImpl for Window {
    /// Takes the settings' action off the window before it goes: the
    /// settings outlive the window and would otherwise tell its freed
    /// action group of every change of the number format.
    fn dispose(&self) {
        self.obj()
            .remove_action(crate::settings::keys::NUMBER_FORMAT);
    }
}

impl WidgetImpl for Window {}

impl WindowImpl for Window {
    fn close_request(&self) -> glib::Propagation {
        self.obj().save();
        self.parent_close_request()
    }
}

impl ApplicationWindowImpl for Window {}

impl AdwApplicationWindowImpl for Window {}
