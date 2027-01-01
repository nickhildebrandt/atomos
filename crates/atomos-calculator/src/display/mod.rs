// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-display.vala`; ported to Rust, typing taken as edits
//! of the engine's editor, the one truth.
//!
//! The display: the equation in a `GtkSourceView`, its completion, the
//! backspace key, and the status line under it (GNOME Calculator's
//! `MathDisplay`, `src/math-display.vala`).
//!
//! The keys typed in it are read before the view sees them, as upstream's
//! capture-phase controller: operators become their signs, the keypad's
//! keys digits, Ctrl and Alt with a digit a superscript or subscript, and
//! the rest goes to the view, whose typing the equation takes as edits.

mod imp;

use gtk::gdk::{Key, ModifierType};
use gtk::prelude::*;
use gtk::subclass::prelude::*;
use sourceview5::prelude::*;

use crate::completion_provider::{CompletionProvider, Kind};
use crate::equation::{Equation, NumberMode};

/// The superscript digits, zero to nine.
const SUPERSCRIPTS: [&str; 10] = [
    "\u{2070}", "\u{b9}", "\u{b2}", "\u{b3}", "\u{2074}", "\u{2075}", "\u{2076}", "\u{2077}",
    "\u{2078}", "\u{2079}",
];
/// The subscript digits, zero to nine.
const SUBSCRIPTS: [&str; 10] = [
    "\u{2080}", "\u{2081}", "\u{2082}", "\u{2083}", "\u{2084}", "\u{2085}", "\u{2086}", "\u{2087}",
    "\u{2088}", "\u{2089}",
];

glib::wrapper! {
    /// The display.
    pub struct Display(ObjectSubclass<imp::Display>)
        @extends gtk::Box, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Orientable;
}

#[gtk::template_callbacks]
impl Display {
    /// Shows an equation, its completion enabled by the settings.
    pub fn attach(&self, equation: &Equation, settings: &gio::Settings) {
        let imp = self.imp();
        let _ = imp.equation.set(equation.clone());
        imp.source_view.set_buffer(Some(&equation.buffer()));
        imp.source_view.set_extra_menu(None::<&gio::MenuModel>);
        imp.source_view.set_direction(gtk::TextDirection::Ltr);
        imp.source_view.connect_paste_clipboard(glib::clone!(
            #[weak]
            equation,
            move |view| {
                equation.paste(&view.clipboard());
                view.stop_signal_emission_by_name("paste-clipboard");
            }
        ));
        let completion = imp.source_view.completion();
        completion.set_select_on_show(true);
        completion.connect_show(glib::clone!(
            #[weak(rename_to = display)]
            self,
            move |_| display.imp().completing.set(true)
        ));
        completion.connect_hide(glib::clone!(
            #[weak(rename_to = display)]
            self,
            move |_| display.imp().completing.set(false)
        ));
        imp.providers.replace(
            Kind::ALL
                .iter()
                .map(|kind| CompletionProvider::new(*kind, equation))
                .collect(),
        );
        let handler = settings.connect_changed(
            Some(crate::settings::keys::ENABLED_COMPLETIONS),
            glib::clone!(
                #[weak(rename_to = display)]
                self,
                move |settings, key| display.enable_completions(&settings.strv(key))
            ),
        );
        imp.completions_handler
            .replace(Some((settings.clone(), handler)));
        self.enable_completions(&settings.strv(crate::settings::keys::ENABLED_COMPLETIONS));
        self.bind_status(equation);
        self.bind_form(equation);
        for property in ["status", "in-solve"] {
            equation.connect_notify_local(
                Some(property),
                glib::clone!(
                    #[weak(rename_to = display)]
                    self,
                    move |equation, _| display.mark_failure(equation)
                ),
            );
        }
        equation.connect_status_notify(glib::clone!(
            #[weak(rename_to = display)]
            self,
            move |equation| display.announce_status(equation)
        ));
        self.mark_failure(equation);
    }

    /// Binds the status line to the equation: a failure or "Calculating",
    /// else the number in the other bases in the programming mode; the
    /// spinner, in place of the line's margins, while a solve runs.
    fn bind_status(&self, equation: &Equation) {
        let imp = self.imp();
        let line = gtk::ClosureExpression::new::<String>(
            [
                equation.property_expression_weak("status"),
                equation.property_expression_weak("base-label"),
                self.property_expression_weak("programming"),
            ],
            glib::closure_local!(|_: Option<glib::Object>,
                                  status: String,
                                  bases: String,
                                  programming: bool| {
                match (status.is_empty(), programming) {
                    (false, _) => status,
                    (true, true) => bases,
                    (true, false) => String::new(),
                }
            }),
        );
        line.bind(&imp.info_view.buffer(), "text", None::<&glib::Object>);
        equation
            .bind_property("in-solve", &*imp.spinner, "visible")
            .sync_create()
            .build();
        for margin in ["left-margin", "right-margin"] {
            equation
                .bind_property("in-solve", &*imp.info_view, margin)
                .transform_to(|_, solving: bool| Some(if solving { 0 } else { 12 }))
                .sync_create()
                .build();
        }
    }

    /// Binds the result's form to its parts (Q-601): the marker of a text
    /// that is not the value, and the switch shown where the result offers
    /// another form, its tooltip and its name the form it switches to.
    fn bind_form(&self, equation: &Equation) {
        let imp = self.imp();
        equation
            .bind_property("approximate", &*imp.approximate_marker, "visible")
            .sync_create()
            .build();
        equation
            .bind_property("switchable", &*imp.form_button, "visible")
            .sync_create()
            .build();
        equation
            .bind_property("switch-label", &*imp.form_button, "tooltip-text")
            .sync_create()
            .build();
        equation.connect_switch_label_notify(glib::clone!(
            #[weak(rename_to = display)]
            self,
            move |equation| display.name_switch(equation)
        ));
        self.name_switch(equation);
    }

    /// Names the switch of the result's form as its tooltip says it.
    //
    // A mirror, not a binding: an accessible property, which no property
    // carries.
    fn name_switch(&self, equation: &Equation) {
        self.imp()
            .form_button
            .update_property(&[gtk::accessible::Property::Label(&equation.switch_label())]);
    }

    /// Binds the keyboard mode's parts: the on-screen keyboard's hint, the
    /// margin it needs at the end, the backspace key hidden.
    fn bind_keyboard(&self) {
        let imp = self.imp();
        let hints = imp.source_view.input_hints();
        self.bind_property("enable-osk", &*imp.source_view, "input-hints")
            .transform_to(move |_, enable: bool| {
                Some(if enable {
                    hints - gtk::InputHints::INHIBIT_OSK
                } else {
                    hints | gtk::InputHints::INHIBIT_OSK
                })
            })
            .sync_create()
            .build();
        // The margin at the end of the text: the one on the side the
        // language reads towards, as it reads when the mode changes.
        for (margin, right_to_left) in [("left-margin", true), ("right-margin", false)] {
            self.bind_property("enable-osk", &*imp.source_view, margin)
                .transform_to(move |_, enable: bool| {
                    let rtl = gtk::Widget::default_direction() == gtk::TextDirection::Rtl;
                    (rtl == right_to_left).then_some(if enable { 14 } else { 0 })
                })
                .sync_create()
                .build();
        }
        self.bind_property("enable-osk", &*imp.backspace_button, "visible")
            .invert_boolean()
            .sync_create()
            .build();
    }

    /// Announces a new status, once: a failure, or "Calculating".
    fn announce_status(&self, equation: &Equation) {
        let status = equation.status();
        if !status.is_empty() {
            self.announce(&status, gtk::AccessibleAnnouncementPriority::Medium);
        }
    }

    /// Adds the providers the settings name, and removes the others.
    fn enable_completions(&self, names: &glib::StrV) {
        let imp = self.imp();
        let completion = imp.source_view.completion();
        for provider in imp.enabled.take() {
            completion.remove_provider(&provider);
        }
        let enabled: Vec<CompletionProvider> = Kind::ALL
            .iter()
            .zip(imp.providers.borrow().iter())
            .filter(|(kind, _)| names.iter().any(|name| name == kind.word()))
            .map(|(_, provider)| provider.clone())
            .collect();
        for provider in &enabled {
            completion.add_provider(provider);
        }
        imp.enabled.replace(enabled);
    }

    /// The equation.
    fn equation(&self) -> Option<&Equation> {
        self.imp().equation.get()
    }

    /// Blocks or unblocks the completion while a key types a name's letters.
    pub fn set_completing(&self, enable: bool) {
        let completion = self.imp().source_view.completion();
        if enable {
            completion.unblock_interactive();
        } else {
            completion.block_interactive();
        }
    }

    /// Marks the equation invalid, and the display with the error style,
    /// where the status line says a failure.
    //
    // A mirror, not a binding: a style class and an accessible state, which
    // no property carries.
    fn mark_failure(&self, equation: &Equation) {
        let failed = !equation.status().is_empty() && !equation.in_solve();
        if failed {
            self.add_css_class("error");
        } else {
            self.remove_css_class("error");
        }
        self.imp()
            .source_view
            .upcast_ref::<gtk::Widget>()
            .update_state(&[gtk::accessible::State::Invalid(if failed {
                gtk::AccessibleInvalidState::True
            } else {
                gtk::AccessibleInvalidState::False
            })]);
    }

    /// Deletes before the cursor: `display.backspace`, which the backspace
    /// key runs.
    fn backspace(&self) {
        if let Some(equation) = self.equation() {
            equation.backspace();
        }
    }

    /// Scrolls the equation sideways with a vertical wheel, as upstream.
    #[template_callback]
    fn scroll_cb(&self, dx: f64, dy: f64, #[rest] _values: &[glib::Value]) -> glib::Propagation {
        if dy == 0.0 || dx != 0.0 {
            return glib::Propagation::Proceed;
        }
        let adjustment = self.imp().scrolled.hadjustment();
        adjustment.set_value(adjustment.value() + dy * adjustment.step_increment());
        glib::Propagation::Stop
    }

    /// Reads a key before the view does.
    #[template_callback]
    fn key_press_cb(
        &self,
        keyval: Key,
        _code: u32,
        modifiers: ModifierType,
        #[rest] _values: &[glib::Value],
    ) -> glib::Propagation {
        match self.equation() {
            Some(equation) if self.key(equation, keyval, modifiers) => glib::Propagation::Stop,
            _ => glib::Propagation::Proceed,
        }
    }

    /// Handles a key, as upstream's `key_press_cb`; whether it was handled.
    #[expect(
        clippy::too_many_lines,
        reason = "one table of keys, as upstream's one handler"
    )]
    fn key(&self, equation: &Equation, keyval: Key, modifiers: ModifierType) -> bool {
        let imp = self.imp();
        let state = modifiers & (ModifierType::CONTROL_MASK | ModifierType::ALT_MASK);
        let completing = imp.completing.get();
        if (keyval == Key::Escape && state.is_empty() && !completing)
            || (keyval == Key::Delete && modifiers.contains(ModifierType::CONTROL_MASK))
        {
            equation.clear();
            return true;
        }
        if keyval == Key::Escape && state.is_empty() {
            imp.source_view.completion().hide();
            return true;
        }
        if equation.in_solve() {
            return true;
        }
        if let Some(digit) = keypad_digit(keyval) {
            return self.key(equation, digit, modifiers);
        }
        let mut keyval = keyval;
        if (keyval == Key::equal || keyval == Key::KP_Equal)
            && !is_definition(equation.expression().trim())
        {
            keyval = Key::KP_Enter;
        }
        if keyval == Key::Return || keyval == Key::KP_Enter {
            equation.solve();
            return true;
        }
        if [
            Key::KP_Decimal,
            Key::KP_Separator,
            Key::period,
            Key::decimalpoint,
            Key::comma,
        ]
        .contains(&keyval)
        {
            equation.insert_numeric_point();
            return true;
        }
        let character = keyval.to_unicode();
        if state.is_empty() {
            let sign = match character {
                Some('*') => Some("\u{d7}"),
                Some('>') => Some(">"),
                Some('<') => Some("<"),
                Some('/') => Some("\u{f7}"),
                Some('\'') => Some("\u{2032}"),
                Some('"') => Some("\u{2033}"),
                _ => None,
            };
            if let Some(sign) = sign {
                equation.insert(sign);
                return true;
            }
            if character == Some('-') {
                equation.insert_subtract();
                return true;
            }
            let hexadecimal = character
                .and_then(|letter| letter.to_digit(16))
                .filter(|digit| *digit >= 10);
            if let Some(digit) = hexadecimal.filter(|_| equation.number_base() == 16) {
                self.set_completing(false);
                equation.insert_digit(digit);
                self.set_completing(true);
                return true;
            }
        }
        if state == ModifierType::CONTROL_MASK {
            let sign = match keyval {
                Key::bracketleft => Some("\u{2308}"),
                Key::bracketright => Some("\u{2309}"),
                Key::i => Some("\u{207b}\u{b9}"),
                Key::p => Some("\u{3c0}"),
                Key::r => Some("\u{221a}"),
                Key::u => Some("\u{b5}"),
                Key::minus => Some("\u{207b}"),
                Key::apostrophe => Some("\u{b0}"),
                Key::o if !imp.programming.get() => Some("\u{b0}"),
                _ => None,
            };
            if let Some(sign) = sign {
                equation.insert(sign);
                return true;
            }
            match keyval {
                Key::e => {
                    equation.insert_exponent("\u{d7}10");
                    return true;
                }
                Key::f => {
                    equation.factorise();
                    return true;
                }
                Key::o => return false,
                _ => {}
            }
        }
        if state == ModifierType::ALT_MASK {
            match keyval {
                Key::bracketleft => {
                    equation.insert("\u{230a}");
                    return true;
                }
                Key::bracketright => {
                    equation.insert("\u{230b}");
                    return true;
                }
                Key::Left | Key::Right => {
                    let sheet = self.ancestor(crate::sheet::Sheet::static_type());
                    if let Some(sheet) = sheet.and_downcast::<crate::sheet::Sheet>() {
                        sheet.walk_history(keyval == Key::Left);
                    }
                    return true;
                }
                _ => {}
            }
        }
        let raised = state == ModifierType::CONTROL_MASK
            || equation.number_mode() == NumberMode::Superscript;
        let lowered =
            state == ModifierType::ALT_MASK || equation.number_mode() == NumberMode::Subscript;
        if raised || lowered {
            if !equation.has_selection() {
                equation.remove_trailing_spaces();
            }
            if let Some(digit) = digit_of(keyval) {
                let digits = if raised { SUPERSCRIPTS } else { SUBSCRIPTS };
                equation.insert(digits[digit]);
                return true;
            }
        }
        false
    }
}

/// The digit a key of the number pad means with Num Lock off, as upstream:
/// Insert is zero, End one, and so on, Delete the radix.
#[must_use]
pub fn keypad_digit(keyval: Key) -> Option<Key> {
    Some(match keyval {
        Key::KP_Insert => Key::_0,
        Key::KP_End => Key::_1,
        Key::KP_Down => Key::_2,
        Key::KP_Page_Down => Key::_3,
        Key::KP_Left => Key::_4,
        Key::KP_Begin => Key::_5,
        Key::KP_Right => Key::_6,
        Key::KP_Home => Key::_7,
        Key::KP_Up => Key::_8,
        Key::KP_Page_Up => Key::_9,
        Key::KP_Delete => Key::period,
        _ => return None,
    })
}

/// The digit of a digit key, of the main block or the number pad.
fn digit_of(keyval: Key) -> Option<usize> {
    let digits = [
        Key::_0,
        Key::_1,
        Key::_2,
        Key::_3,
        Key::_4,
        Key::_5,
        Key::_6,
        Key::_7,
        Key::_8,
        Key::_9,
    ];
    let pad = [
        Key::KP_0,
        Key::KP_1,
        Key::KP_2,
        Key::KP_3,
        Key::KP_4,
        Key::KP_5,
        Key::KP_6,
        Key::KP_7,
        Key::KP_8,
        Key::KP_9,
    ];
    digits
        .iter()
        .position(|key| *key == keyval)
        .or_else(|| pad.iter().position(|key| *key == keyval))
}

/// Whether an equation is a name being assigned -- a variable's name, or a
/// function's head -- so that `=` is typed rather than solving, as
/// upstream's two expressions `^_*\p{L}+(_|\p{L})*$` and
/// `^[a-zA-Z0-9 ]*\(([a-zA-z0-9;]*)?\)[ ]*$` (the second's `A-z` takes
/// `[\]^_` and the backtick too, and is kept).
#[must_use]
pub fn is_definition(equation: &str) -> bool {
    is_variable_name(equation) || is_function_head(equation)
}

/// `^_*\p{L}+(_|\p{L})*$`.
fn is_variable_name(text: &str) -> bool {
    let rest = text.trim_start_matches('_');
    rest.chars().next().is_some_and(char::is_alphabetic)
        && rest
            .chars()
            .all(|character| character == '_' || character.is_alphabetic())
}

/// `^[a-zA-Z0-9 ]*\(([a-zA-z0-9;]*)?\)[ ]*$`.
fn is_function_head(text: &str) -> bool {
    let Some((name, rest)) = text.split_once('(') else {
        return false;
    };
    let Some((arguments, tail)) = rest.split_once(')') else {
        return false;
    };
    name.chars()
        .all(|character| character.is_ascii_alphanumeric() || character == ' ')
        && arguments
            .chars()
            .all(|character| matches!(character, 'A'..='z' | '0'..='9' | ';'))
        && tail.chars().all(|character| character == ' ')
}
