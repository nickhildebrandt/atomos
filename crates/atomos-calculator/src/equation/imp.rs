// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/math-equation.vala`; ported to Rust, the buffer half of it,
//! its logic the engine's.
//!
//! The equation's subclass: its properties, the buffer the display shows,
//! and the engine's editor it mirrors.

use std::cell::{Cell, OnceCell, RefCell};
use std::sync::OnceLock;

use glib::subclass::Signal;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use super::{Answer, NumberMode};
use crate::engine::Editor;
use crate::names::Names;
use crate::settings::{AngleUnits, NumberFormat};

/// The equation's subclass.
#[derive(Debug, glib::Properties)]
#[properties(wrapper_type = super::Equation)]
pub struct Equation {
    /// The text the display shows, mirrored from the editor.
    pub(super) buffer: OnceCell<sourceview5::Buffer>,
    /// The tag that makes the previous answer bold.
    pub(super) ans_tag: gtk::TextTag,
    /// The tag that draws a recurring decimal's period overlined: the
    /// digits each followed by U+0305 COMBINING OVERLINE in the text, drawn
    /// as one line in the display's own face, which no font's mark is.
    pub(super) period_tag: gtk::TextTag,
    /// The tag that leaves the overlines of a period undrawn, as
    /// `period_tag` draws their line: they stay in the text, which is
    /// copied and read as the value.
    pub(super) overline_tag: gtk::TextTag,
    /// The engine's editor: the text, the cursor, the answer, the undo
    /// history. A detached one until [`super::Equation::new`] puts the
    /// application's in its place, so that an equation always has one.
    pub(super) editor: RefCell<Editor>,
    /// The handler that follows the light and the dark style.
    pub(super) style_handler: RefCell<Option<glib::SignalHandlerId>>,
    /// Whether the buffer is being written from the editor, so that its
    /// own signals do not edit back.
    pub(super) mirroring: Cell<bool>,
    /// How results are written.
    #[property(get, set = Self::set_number_format, builder(NumberFormat::Automatic))]
    pub(super) number_format: Cell<NumberFormat>,
    /// The digits after the radix a result is written with.
    #[property(get, set = Self::set_accuracy, maximum = 100, default = 9)]
    pub(super) accuracy: Cell<u32>,
    /// Whether thousands are separated.
    #[property(get, set = Self::set_show_thousands)]
    pub(super) show_thousands: Cell<bool>,
    /// Whether a fixed result keeps its trailing zeroes.
    #[property(get, set = Self::set_show_zeroes)]
    pub(super) show_zeroes: Cell<bool>,
    /// The unit of angles.
    #[property(get, set = Self::set_angle_units, builder(AngleUnits::Degrees))]
    pub(super) angle_units: Cell<AngleUnits>,
    /// The word size of the bitwise operations, in bits.
    #[property(get, set = Self::set_word_size, minimum = 8, maximum = 64, default = 64)]
    pub(super) word_size: Cell<u32>,
    /// The bits of precision numbers are calculated with.
    #[property(get, set = Self::set_precision, minimum = 64, maximum = 65536, default = 2000)]
    pub(super) precision: Cell<u32>,
    /// The base numbers are written and read in.
    #[property(get, set = Self::set_number_base, explicit_notify, minimum = 2, maximum = 16, default = 10)]
    pub(super) number_base: Cell<u32>,
    /// Whether digits are typed as superscripts or subscripts.
    #[property(get, set = Self::set_number_mode, builder(NumberMode::Normal))]
    pub(super) number_mode: Cell<NumberMode>,
    /// What the line under the display says: a failure, or "Calculating".
    #[property(get)]
    pub(super) status: RefCell<String>,
    /// The text the display shows.
    #[property(get)]
    pub(super) display: RefCell<String>,
    /// Whether a solve or factorisation runs.
    #[property(get)]
    pub(super) in_solve: Cell<bool>,
    /// Whether there is something to undo.
    #[property(get)]
    pub(super) can_undo: Cell<bool>,
    /// Whether there is something to redo.
    #[property(get)]
    pub(super) can_redo: Cell<bool>,
    /// The display's number in the bases it is not shown in, for the
    /// status line of the programming mode; empty for a float, an
    /// expression, or no number.
    #[property(get)]
    pub(super) base_label: RefCell<String>,
    /// The display's number's bits in the word.
    #[property(get)]
    pub(super) bits: Cell<u64>,
    /// Whether the bits are a float's, IEEE 754's.
    #[property(get)]
    pub(super) float_bits: Cell<bool>,
    /// Whether the display's number has bits in the word: a real number,
    /// and a float only at 32 or 64 bits.
    #[property(get)]
    pub(super) has_bits: Cell<bool>,
    /// Whether the display shows a result whose text is not its value,
    /// marked "\u{2248}" (Q-601).
    #[property(get)]
    pub(super) approximate: Cell<bool>,
    /// Whether the display shows a result that offers more than one form,
    /// which `win.switch-form` switches between.
    #[property(get)]
    pub(super) switchable: Cell<bool>,
    /// What switching the result's form shows it as next, translated:
    /// the switch's tooltip and accessible name; empty where it cannot be
    /// switched.
    #[property(get)]
    pub(super) switch_label: RefCell<String>,
}

impl Default for Equation {
    fn default() -> Self {
        Self {
            buffer: OnceCell::new(),
            ans_tag: gtk::TextTag::builder().weight(700).build(),
            period_tag: gtk::TextTag::builder()
                .overline(gtk::pango::Overline::Single)
                .build(),
            overline_tag: gtk::TextTag::builder().invisible(true).build(),
            editor: RefCell::new(Editor::new(Names::new(
                atomos_calculator_model::equation::Settings::default(),
            ))),
            style_handler: RefCell::new(None),
            mirroring: Cell::new(false),
            number_format: Cell::new(NumberFormat::Automatic),
            accuracy: Cell::new(9),
            show_thousands: Cell::new(false),
            show_zeroes: Cell::new(false),
            angle_units: Cell::new(AngleUnits::Degrees),
            word_size: Cell::new(64),
            precision: Cell::new(atomos_calculator_model::number::DEFAULT_PRECISION),
            number_base: Cell::new(10),
            number_mode: Cell::new(NumberMode::Normal),
            status: RefCell::new(String::new()),
            display: RefCell::new(String::new()),
            in_solve: Cell::new(false),
            can_undo: Cell::new(false),
            can_redo: Cell::new(false),
            base_label: RefCell::new(String::new()),
            bits: Cell::new(0),
            float_bits: Cell::new(false),
            has_bits: Cell::new(false),
            approximate: Cell::new(false),
            switchable: Cell::new(false),
            switch_label: RefCell::new(String::new()),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Equation {
    const NAME: &'static str = "AtomosCalculatorEquation";
    type Type = super::Equation;
}

impl Equation {
    /// The engine's editor.
    pub(super) fn editor(&self) -> &RefCell<Editor> {
        &self.editor
    }

    /// Writes the result format to the editor and the display.
    fn set_number_format(&self, format: NumberFormat) {
        self.number_format.set(format);
        self.obj().reformatted();
    }

    /// Writes the accuracy to the editor and the display.
    fn set_accuracy(&self, accuracy: u32) {
        self.accuracy.set(accuracy);
        self.obj().reformatted();
    }

    /// Writes the thousands separation to the editor and the display.
    fn set_show_thousands(&self, show: bool) {
        self.show_thousands.set(show);
        self.obj().reformatted();
    }

    /// Writes the trailing zeroes' showing to the editor and the display.
    fn set_show_zeroes(&self, show: bool) {
        self.show_zeroes.set(show);
        self.obj().reformatted();
    }

    /// Writes the angle unit to the editor.
    fn set_angle_units(&self, units: AngleUnits) {
        self.angle_units.set(units);
        self.obj().reformatted();
    }

    /// Writes the word size to the editor, which masks the display's number
    /// to it.
    fn set_word_size(&self, size: u32) {
        self.word_size.set(size);
        self.obj().word_size_changed();
    }

    /// Writes the precision to the editor.
    fn set_precision(&self, precision: u32) {
        self.precision.set(precision);
        self.obj().reformatted();
    }

    /// Writes the base to the editor and the display; told only where it
    /// changes, so that the window's base, bound both ways, settles.
    fn set_number_base(&self, base: u32) {
        if self.number_base.replace(base) != base {
            self.obj().reformatted();
            self.obj().notify_number_base();
        }
    }

    /// Writes the number mode to the editor.
    fn set_number_mode(&self, mode: NumberMode) {
        self.number_mode.set(mode);
        self.editor().borrow_mut().set_number_mode(mode);
    }
}

#[glib::derived_properties]
impl ObjectImpl for Equation {
    fn signals() -> &'static [Signal] {
        static SIGNALS: OnceLock<Vec<Signal>> = OnceLock::new();
        SIGNALS.get_or_init(|| {
            vec![
                // A solve's answer, for the history.
                Signal::builder("answered")
                    .param_types([Answer::static_type()])
                    .build(),
                // The way numbers are written changed: the history's answers
                // are written anew.
                Signal::builder("reformatted").build(),
            ]
        })
    }

    fn dispose(&self) {
        self.editor().borrow_mut().clear();
        self.style_handler
            .take()
            .into_iter()
            .for_each(|handler| adw::StyleManager::default().disconnect(handler));
    }
}
