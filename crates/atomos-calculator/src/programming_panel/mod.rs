// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/buttons-programming.vala`; ported to Rust, the base and the
//! word size a workspace's.
//!
//! The keys of the programming mode: digits up to F, the bitwise
//! operations, the base and the word size, the 64 bits of the display's
//! number, and a character's code inserted (GNOME Calculator's
//! `ProgrammingButtonPanel`, `src/buttons-programming.vala`).

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_calculator_model::number::Number;
use atomos_calculator_model::text::Text;

use crate::equation::Equation;
use crate::messages::{self, translated};
use crate::panel;
use crate::sheet::Sheet;

/// What the character dialog inserts: the code point, the UTF-8 bytes, the
/// UTF-16 units (the rows of its combo).
const CODE_POINT: u32 = 0;
/// The UTF-8 bytes, as one number.
const UTF8: u32 = 1;

glib::wrapper! {
    /// The keys of the programming mode.
    pub struct ProgrammingPanel(ObjectSubclass<imp::ProgrammingPanel>)
        @extends adw::BreakpointBin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

#[gtk::template_callbacks]
impl ProgrammingPanel {
    /// The panel of a tab.
    #[must_use]
    pub fn new(sheet: &Sheet) -> Self {
        let equation = sheet.equation();
        let panel: Self = glib::Object::builder()
            .property("equation", &equation)
            .build();
        let imp = panel.imp();
        panel::left_to_right(&[
            imp.carousel.upcast_ref(),
            imp.carousel_dots.upcast_ref(),
            imp.math_box.upcast_ref(),
            imp.basic.upcast_ref(),
            imp.advanced.upcast_ref(),
            imp.hex_buttons.upcast_ref(),
            imp.bit_panel.upcast_ref(),
        ]);
        // The bit numbers at the rows' ends, which the template has.
        let numbers = [1, 3, 5, 7]
            .into_iter()
            .flat_map(|row| [2, 16].map(|column| imp.bit_panel.child_at(column, row)))
            .flatten();
        for child in numbers {
            child.set_direction(gtk::TextDirection::Ltr);
        }
        crate::keypad::equip(
            &equation,
            &imp.calc_numeric_point_button,
            &imp.calc_memory_button,
            &imp.calc_function_button,
        );
        // A bit key's target counts from the most significant bit, as
        // upstream's `toggle_bit`; the list counts from the least.
        let mut bits = targets(imp.bit_panel.upcast_ref(), "cal.toggle-bit", 64);
        bits.reverse();
        imp.bits.replace(bits);
        imp.digits.replace(targets(
            imp.hex_buttons.upcast_ref(),
            "cal.insert-digit",
            16,
        ));
        for (bit, key) in keyed(&imp.bits.borrow()) {
            let name = messages::text(&Text::with(messages::BIT, &[&bit.to_string()]));
            key.update_property(&[gtk::accessible::Property::Label(&name)]);
        }
        // No breakpoint applies before the panel is first laid out.
        panel.set_bit_panel_wide(&[]);
        panel::home(&imp.carousel, sheet);
        panel::bind_inverse(&imp.calc_inverse_modifier_button, sheet);
        imp.character_code_dialog
            .insert_action_group("character", Some(&panel.character_actions()));
        panel.insert_action_group("cal", Some(&panel.actions()));
        panel.bind_base(&equation);
        panel.bind_bits(&equation);
        panel
    }

    /// Binds the keys of the base to the equation's: the base menu's label,
    /// the power keys' bases, the digit keys the base has.
    fn bind_base(&self, equation: &Equation) {
        let imp = self.imp();
        equation
            .bind_property("number-base", &*imp.calc_base_button, "label")
            .transform_to(|_, base: u32| Some(translated(powers(base).0)))
            .sync_create()
            .build();
        equation
            .bind_property(
                "number-base",
                &*imp.calc_base_10_exponential_button,
                "action-target",
            )
            .transform_to(|_, base: u32| Some(powers(base).1.to_variant()))
            .sync_create()
            .build();
        equation
            .bind_property(
                "number-base",
                &*imp.calc_base_2_exponential_button,
                "action-target",
            )
            .transform_to(|_, base: u32| Some(powers(base).2.to_variant()))
            .sync_create()
            .build();
        for (digit, key) in keyed(&imp.digits.borrow()) {
            equation
                .bind_property("number-base", key, "action-name")
                .transform_to(move |_, base: u32| {
                    Some(
                        (digit < usize::try_from(base).unwrap_or(10)).then_some("cal.insert-digit"),
                    )
                })
                .sync_create()
                .build();
        }
    }

    /// Binds the bit keys to the equation's word size and bits: the word
    /// size menu's label, the keys the size has, each key's bit, and the
    /// panel's sensitivity where the number has no bits.
    fn bind_bits(&self, equation: &Equation) {
        let imp = self.imp();
        equation
            .bind_property("word-size", &*imp.calc_word_size_button, "label")
            .transform_to(|_, size: u32| Some(word_size_label(size)))
            .sync_create()
            .build();
        equation
            .bind_property("has-bits", &*imp.bit_panel, "sensitive")
            .sync_create()
            .build();
        for (bit, key) in keyed(&imp.bits.borrow()) {
            equation
                .bind_property("word-size", key, "action-name")
                .transform_to(move |_, size: u32| {
                    Some((bit < usize::try_from(size).unwrap_or(64)).then_some("cal.toggle-bit"))
                })
                .sync_create()
                .build();
            equation
                .bind_property("bits", key, "label")
                .transform_to(move |_, bits: u64| {
                    Some(if bits & (1 << bit) != 0 { "1" } else { "0" })
                })
                .sync_create()
                .build();
        }
        for property in ["bits", "float-bits", "word-size", "has-bits"] {
            equation.connect_notify_local(
                Some(property),
                glib::clone!(
                    #[weak(rename_to = panel)]
                    self,
                    move |equation, _| panel.mark_bits(equation)
                ),
            );
        }
        self.mark_bits(equation);
    }

    /// The panel's own actions: the base, the word size, a bit, and the
    /// character dialog.
    fn actions(&self) -> gio::SimpleActionGroup {
        let actions = gio::SimpleActionGroup::new();
        let base = gio::SimpleAction::new("set-base", Some(glib::VariantTy::STRING));
        base.connect_activate(glib::clone!(
            #[weak(rename_to = panel)]
            self,
            move |_, target| {
                let base = target
                    .and_then(glib::Variant::str)
                    .and_then(|base| base.parse::<u32>().ok());
                if let Some(base) = base {
                    panel.equation().set_number_base(base);
                }
            }
        ));
        actions.add_action(&base);
        let size = gio::SimpleAction::new("set-word-size", Some(glib::VariantTy::STRING));
        size.connect_activate(glib::clone!(
            #[weak(rename_to = panel)]
            self,
            move |_, target| {
                let size = target
                    .and_then(glib::Variant::str)
                    .and_then(|size| size.parse::<u32>().ok());
                if let Some(size) = size {
                    panel.equation().set_word_size(size);
                }
            }
        ));
        actions.add_action(&size);
        let bit = gio::SimpleAction::new("toggle-bit", Some(glib::VariantTy::INT32));
        bit.connect_activate(glib::clone!(
            #[weak(rename_to = panel)]
            self,
            move |_, target| {
                let bit = target
                    .and_then(glib::Variant::get::<i32>)
                    .and_then(|bit| u32::try_from(bit).ok());
                if let Some(bit) = bit {
                    panel.equation().toggle_bit(bit);
                }
            }
        ));
        actions.add_action(&bit);
        let character = gio::SimpleAction::new("insert-character", None);
        character.connect_activate(glib::clone!(
            #[weak(rename_to = panel)]
            self,
            move |_, _| {
                let imp = panel.imp();
                imp.character_code_dialog.present(Some(&panel));
                imp.character_entry.grab_focus();
            }
        ));
        actions.add_action(&character);
        actions
    }

    /// Marks the bit keys: each pressed where its bit is set, and the
    /// sign and exponent of a float's bits.
    //
    // A mirror, not a binding: a key's pressed state is an accessible state
    // and its mark a style class, which no property carries.
    fn mark_bits(&self, equation: &Equation) {
        if !equation.has_bits() {
            return;
        }
        let (bits, float, size) = (equation.bits(), equation.float_bits(), equation.word_size());
        for (bit, key) in keyed(&self.imp().bits.borrow()) {
            let set = bits & (1 << bit) != 0;
            key.update_state(&[gtk::accessible::State::Pressed(if set {
                gtk::AccessibleTristate::True
            } else {
                gtk::AccessibleTristate::False
            })]);
            let class = if bit < 63 && bit != 31 {
                "accent"
            } else {
                "dimmed"
            };
            let marked = match bit {
                52..=63 => Some(float && size == 64),
                23..=31 => Some(float && size == 32),
                _ => None,
            };
            match marked {
                Some(true) => key.add_css_class(class),
                Some(false) => key.remove_css_class(class),
                None => {}
            }
        }
    }

    /// Lays the bit panel out in four rows of sixteen.
    #[template_callback]
    fn set_bit_panel_narrow(&self, #[rest] _values: &[glib::Value]) {
        let panel = &self.imp().bit_panel;
        moved(panel, 0, 0, 2, 1);
        moved(panel, 18, 0, 2, 3);
        moved(panel, 0, 4, 2, 5);
        moved(panel, 18, 4, 2, 7);
        self.imp().bit_marker_label_48.set_visible(true);
        moved(panel, 36, 0, 16, 3);
        self.imp().bit_marker_label_16.set_visible(true);
        moved(panel, 36, 4, 16, 7);
        for column in 2..=17 {
            moved(panel, column + 18, 0, column, 2);
            moved(panel, column + 18, 4, column, 6);
        }
    }

    /// Lays the bit panel out in two rows of thirty-two.
    #[template_callback]
    fn set_bit_panel_wide(&self, #[rest] _values: &[glib::Value]) {
        let panel = &self.imp().bit_panel;
        moved(panel, 2, 1, 0, 0);
        moved(panel, 2, 3, 18, 0);
        moved(panel, 2, 5, 0, 4);
        moved(panel, 2, 7, 18, 4);
        self.imp().bit_marker_label_48.set_visible(false);
        moved(panel, 16, 3, 36, 0);
        self.imp().bit_marker_label_16.set_visible(false);
        moved(panel, 16, 7, 36, 4);
        for column in 2..=17 {
            moved(panel, column, 2, column + 18, 0);
            moved(panel, column, 6, column + 18, 4);
        }
    }

    /// The character dialog's actions, which its buttons run: insert the
    /// code, where there is a character, and close.
    fn character_actions(&self) -> gio::SimpleActionGroup {
        let imp = self.imp();
        let actions = gio::SimpleActionGroup::new();
        let insert = gio::SimpleAction::new("insert", None);
        insert.connect_activate(glib::clone!(
            #[weak(rename_to = panel)]
            self,
            move |_, _| panel.insert_char_code()
        ));
        imp.character_entry
            .bind_property("text", &insert, "enabled")
            .transform_to(|_, text: String| Some(!text.is_empty()))
            .sync_create()
            .build();
        actions.add_action(&insert);
        let close = gio::SimpleAction::new("close", None);
        close.connect_activate(glib::clone!(
            #[weak(rename_to = dialog)]
            imp.character_code_dialog,
            move |_, _| {
                dialog.close();
            }
        ));
        actions.add_action(&close);
        actions
    }

    /// Inserts the character's code and closes the dialog. The entry
    /// holds one character at most, and `character.insert` is enabled only
    /// while it holds one.
    fn insert_char_code(&self) {
        let imp = self.imp();
        let equation = self.equation();
        let kind = imp.convert_to_combo.selected();
        for character in imp.character_entry.text().chars() {
            let code = code_of(character, kind);
            equation.insert_number(&Number::unsigned(equation.precision(), code));
        }
        imp.character_code_dialog.close();
    }
}

/// The keys under `parent` whose action is `action`, by their target.
fn targets(parent: &gtk::Widget, action: &str, count: usize) -> Vec<Option<gtk::Button>> {
    let children = parent.observe_children();
    let keys: Vec<gtk::Button> = (0..children.n_items())
        .filter_map(|position| children.item(position).and_downcast::<gtk::Button>())
        .filter(|key| key.action_name().as_deref() == Some(action))
        .collect();
    (0..count)
        .map(|target| {
            keys.iter()
                .find(|key| target_of(key) == Some(target))
                .cloned()
        })
        .collect()
}

/// A key's action target, as a position.
fn target_of(key: &gtk::Button) -> Option<usize> {
    key.action_target_value()
        .and_then(|target| target.get::<i32>())
        .and_then(|target| usize::try_from(target).ok())
}

/// The keys of a list by position, with their positions.
fn keyed(keys: &[Option<gtk::Button>]) -> impl Iterator<Item = (usize, &gtk::Button)> {
    keys.iter()
        .enumerate()
        .filter_map(|(position, key)| key.as_ref().map(|key| (position, key)))
}

/// Moves the bit panel's child at a cell -- the one the template puts
/// there -- to another.
fn moved(panel: &gtk::Grid, column: i32, row: i32, to_column: i32, to_row: i32) {
    let layouts = panel
        .child_at(column, row)
        .into_iter()
        .filter_map(|child| {
            panel
                .layout_manager()
                .map(|manager| manager.layout_child(&child))
        })
        .filter_map(|layout| layout.downcast::<gtk::GridLayoutChild>().ok());
    for layout in layouts {
        layout.set_column(to_column);
        layout.set_row(to_row);
    }
}

/// A base's name, and the bases of its power keys: ten and two written in
/// it.
fn powers(base: u32) -> (atomos_gettext::Message, &'static str, &'static str) {
    match base {
        2 => (messages::BINARY, "1010", "10"),
        8 => (messages::OCTAL, "12", "2"),
        16 => (messages::HEXADECIMAL, "A", "2"),
        _ => (messages::DECIMAL, "10", "2"),
    }
}

/// The word size menu's label.
fn word_size_label(size: u32) -> String {
    messages::text(&Text {
        message: messages::WORD_SIZE,
        count: Some(u64::from(size)),
        arguments: vec![size.to_string()],
    })
}

/// A character's code: its code point, its UTF-8 bytes as one number,
/// or its UTF-16 units, as upstream.
fn code_of(character: char, kind: u32) -> u64 {
    let point = u64::from(u32::from(character));
    match kind {
        CODE_POINT => point,
        UTF8 => character
            .encode_utf8(&mut [0; 4])
            .bytes()
            .fold(0, |code, byte| (code << 8) | u64::from(byte)),
        _ if point >= 0x1_0000 => {
            let offset = point - 0x1_0000;
            (((offset >> 10) + 0xD800) << 16) + ((offset & 0x3FF) + 0xDC00)
        }
        _ => point,
    }
}
