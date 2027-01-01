// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-converter.vala`; ported to Rust, without the
//! currencies, the entry edited told by its focus controller.
//!
//! The conversion mode's converter: a category, a value in one unit and
//! the same value in another, each editable (GNOME Calculator's
//! `MathConverter`, `src/math-converter.vala`). The currencies are not
//! ported: they needed rates fetched from the network.
//!
//! An entry being edited shows its value in the fixed format; the other,
//! and an entry left, in the display's format. Editing either converts to
//! the other.
//!
//! The entry being edited is the one the focus entered last and has not
//! left, as each entry's focus controller reports it. Upstream asks the
//! entries' `has-focus`, which GTK sets only while the window is active,
//! and announces after the crossing; the controller's enter and leave come
//! from the same crossing, on a focus move and on the window's activation
//! alike.

mod imp;

use std::collections::BTreeMap;

use atomos_calculator_model::number::Number;
use atomos_calculator_model::text::Text;
use atomos_calculator_model::units::value;
use atomos_calculator_model::units::{self, Category, Unit};
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::equation::Equation;
use crate::messages::{self, translated};
use crate::unit_item::UnitItem;

/// The category of the number bases, whose units are bases.
const NUMBER_BASE: &str = "numberbase";
/// The unit of degrees, minutes and seconds.
const DMS: &str = "dms";
/// The minus sign.
const MINUS: &str = "\u{2212}";

glib::wrapper! {
    /// The converter.
    pub struct Converter(ObjectSubclass<imp::Converter>)
        @extends gtk::Box, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Orientable;
}

/// How a paste changes its entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pasting {
    /// At the cursor, over the selection: the window's paste.
    AtCursor,
    /// In place of the whole text: the entry's context menu.
    Whole,
}

/// Which of the two entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    /// The value converted.
    From,
    /// The value converted to.
    To,
}

#[gtk::template_callbacks]
impl Converter {
    /// Connects the converter to the equation it writes like, and chooses
    /// the category and units last used.
    pub fn attach(
        &self,
        equation: &Equation,
        category: &str,
        sources: &[String],
        targets: &[String],
    ) {
        let imp = self.imp();
        let _ = imp.equation.set(equation.clone());
        imp.source_units.replace(by_category(sources));
        imp.target_units.replace(by_category(targets));
        let mut categories: Vec<&'static Category> = units::categories().iter().collect();
        categories.sort_by(|one, other| {
            atomos_matching::compare_names(&translated(one.name), &translated(other.name))
        });
        let names: Vec<String> = categories
            .iter()
            .map(|category| translated(category.name))
            .collect();
        imp.categories.replace(categories);
        imp.holding.set(true);
        imp.category_combo.set_model(Some(&gtk::StringList::new(
            &names.iter().map(String::as_str).collect::<Vec<_>>(),
        )));
        imp.holding.set(false);
        imp.from_combo.connect_selected_notify(glib::clone!(
            #[weak(rename_to = converter)]
            self,
            move |_| converter.source_unit_changed()
        ));
        imp.from_entry.buffer().connect_changed(glib::clone!(
            #[weak(rename_to = converter)]
            self,
            #[weak]
            equation,
            move |_| converter.entry_changed(&equation, Side::From)
        ));
        imp.to_entry.buffer().connect_changed(glib::clone!(
            #[weak(rename_to = converter)]
            self,
            #[weak]
            equation,
            move |_| converter.entry_changed(&equation, Side::To)
        ));
        imp.from_number.replace(self.zero());
        imp.to_number.replace(self.zero());
        self.insert_action_group("context-menu", Some(&self.context_actions()));
        equation.connect_notify_local(
            Some("display"),
            glib::clone!(
                #[weak(rename_to = converter)]
                self,
                move |_, _| converter.reformat()
            ),
        );
        self.set_category(category);
    }

    /// Calls `listener` on each change of category, unit or entry focused.
    pub fn connect_changed(&self, listener: impl Fn() + 'static) {
        self.connect_closure(
            "changed",
            false,
            glib::closure_local!(move |_: Self| listener()),
        );
    }

    /// Follows a change of category, unit or entry focused into the
    /// properties, and tells the listeners.
    fn changed(&self) {
        let imp = self.imp();
        let unit = self.edited_unit();
        if *imp.focus_unit.borrow() != unit {
            imp.focus_unit.replace(unit);
            self.notify_focus_unit();
        }
        self.emit_by_name::<()>("changed", &[]);
    }

    /// The equation.
    fn equation(&self) -> Option<&Equation> {
        self.imp().equation.get()
    }

    /// Zero, at the equation's precision.
    fn zero(&self) -> Number {
        Number::integer(
            self.equation().map_or(
                atomos_calculator_model::number::DEFAULT_PRECISION,
                Equation::precision,
            ),
            0,
        )
    }

    /// Chooses a category by its identifier, the first where none has it.
    pub fn set_category(&self, identifier: &str) {
        let imp = self.imp();
        let position = imp
            .categories
            .borrow()
            .iter()
            .position(|category| category.identifier == identifier);
        let position = u32::try_from(position.unwrap_or(0)).unwrap_or(0);
        if imp.category_combo.selected() == position && *imp.category.borrow() == identifier {
            self.category_changed();
        } else {
            imp.category_combo.set_selected(position);
            self.category_changed();
        }
    }

    /// The units chosen, by category, as the settings keep them.
    #[must_use]
    pub fn chosen_units(&self) -> (Vec<String>, Vec<String>) {
        let imp = self.imp();
        let mut sources: Vec<String> = imp.source_units.borrow().values().cloned().collect();
        let mut targets: Vec<String> = imp.target_units.borrow().values().cloned().collect();
        sources.sort();
        targets.sort();
        (sources, targets)
    }

    /// The two entries' texts.
    #[must_use]
    pub fn texts(&self) -> (String, String) {
        let imp = self.imp();
        (
            text_of(&imp.from_entry.buffer()),
            text_of(&imp.to_entry.buffer()),
        )
    }

    /// The unit of the entry being edited, the first where neither is.
    fn edited_unit(&self) -> String {
        let imp = self.imp();
        let combo = if imp.focused.get() == Some(Side::To) {
            &imp.to_combo
        } else {
            &imp.from_combo
        };
        chosen_unit(combo).map_or_else(String::new, |unit| unit.identifier.to_owned())
    }

    /// An entry, its list and its value.
    fn side(&self, side: Side) -> (gtk::TextView, gtk::DropDown) {
        let imp = self.imp();
        match side {
            Side::From => (imp.from_entry.get(), imp.from_combo.get()),
            Side::To => (imp.to_entry.get(), imp.to_combo.get()),
        }
    }

    /// The entry being edited: the second if it has the focus, else the
    /// first, which then takes the focus.
    fn edited(&self) -> gtk::TextView {
        let imp = self.imp();
        if imp.focused.get() == Some(Side::To) {
            imp.to_entry.get()
        } else {
            imp.from_entry.grab_focus();
            imp.from_entry.get()
        }
    }

    /// Inserts text at the edited entry's cursor; a lone zero at the end is
    /// replaced unless `replace_zero` is false.
    pub fn insert_text(&self, text: &str, replace_zero: bool) {
        Self::insert_into(&self.edited().buffer(), text, replace_zero);
    }

    /// Inserts text at an entry's cursor; a lone zero at the end is
    /// replaced unless `replace_zero` is false.
    fn insert_into(buffer: &gtk::TextBuffer, text: &str, replace_zero: bool) {
        if replace_zero && holds_a_lone_zero(buffer) {
            buffer.set_text("");
        }
        buffer.delete_selection(true, true);
        buffer.insert_at_cursor(text);
    }

    /// Inserts the radix.
    pub fn insert_numeric_point(&self) {
        let radix = self
            .equation()
            .map_or_else(|| ".".to_owned(), Equation::radix);
        self.insert_text(&radix, false);
    }

    /// Inserts the next of the degree, minute and second signs.
    pub fn insert_dms(&self) {
        let buffer = self.edited().buffer();
        let text = text_of(&buffer);
        if let Some(sign) = ["\u{b0}", "\u{2032}", "\u{2033}"]
            .into_iter()
            .find(|sign| !text.contains(sign))
        {
            buffer.delete_selection(true, true);
            buffer.insert_at_cursor(sign);
        }
    }

    /// Changes the edited value's sign.
    pub fn change_sign(&self) {
        let buffer = self.edited().buffer();
        let text = text_of(&buffer);
        let changed = if text == "0" {
            MINUS.to_owned()
        } else if let Some(rest) = text.strip_prefix(MINUS).or_else(|| text.strip_prefix('-')) {
            rest.to_owned()
        } else {
            format!("{MINUS}{text}")
        };
        buffer.set_text(&changed);
    }

    /// Sets the edited value to zero, or the first if neither is edited,
    /// and converts it.
    pub fn clear(&self) {
        let (entry, _) = self.side(self.imp().focused.get().unwrap_or(Side::From));
        entry.buffer().set_text("0");
    }

    /// Swaps the two units.
    pub fn swap_units(&self) {
        let imp = self.imp();
        let (from, to) = (imp.from_combo.selected(), imp.to_combo.selected());
        imp.holding.set(true);
        imp.from_combo.set_selected(to);
        imp.holding.set(false);
        imp.to_combo.set_selected(from);
        self.to_unit_changed();
        self.reformat_from();
    }

    /// Deletes before the edited entry's cursor, or its selection.
    pub fn backspace(&self) {
        let buffer = self.edited().buffer();
        if !buffer.delete_selection(true, true) {
            let mut cursor = buffer.iter_at_mark(&buffer.get_insert());
            buffer.backspace(&mut cursor, true, true);
        }
    }

    /// The context menus' actions: open, copy without thousands
    /// separators, paste.
    fn context_actions(&self) -> gio::SimpleActionGroup {
        let actions = gio::SimpleActionGroup::new();
        let popup = gio::SimpleAction::new("popup", None);
        popup.connect_activate(glib::clone!(
            #[weak(rename_to = converter)]
            self,
            move |_, _| {
                let side = converter.imp().focused.get().unwrap_or(Side::To);
                converter.show_context_menu(side, None);
            }
        ));
        actions.add_action(&popup);
        let copy = gio::SimpleAction::new("copy", None);
        copy.connect_activate(glib::clone!(
            #[weak(rename_to = converter)]
            self,
            move |_, _| converter.copy()
        ));
        actions.add_action(&copy);
        let paste = gio::SimpleAction::new("paste", None);
        paste.connect_activate(glib::clone!(
            #[weak(rename_to = converter)]
            self,
            move |_, _| {
                let side = converter.imp().menu.get();
                let (entry, _) = converter.side(side);
                entry.grab_focus();
                converter.paste_into(side, Pasting::Whole);
            }
        ));
        actions.add_action(&paste);
        actions
    }

    /// Opens an entry's context menu, its text selected; its copy and paste
    /// act on that entry, wherever the focus is.
    fn show_context_menu(&self, side: Side, at: Option<(f64, f64)>) {
        let imp = self.imp();
        imp.menu.set(side);
        let (entry, _) = self.side(side);
        let buffer = entry.buffer();
        buffer.select_range(&buffer.start_iter(), &buffer.end_iter());
        let host = match side {
            Side::From => &imp.from_host,
            Side::To => &imp.to_host,
        };
        atomos_desktop_kit::menu::open(&atomos_desktop_kit::menu::context(
            &**host,
            &entry,
            &*imp.context_menu_model,
            at,
        ));
    }

    /// Copies the text of the entry whose menu was opened, without
    /// thousands separators. The equation, there once the menu's actions
    /// are, always has a separator.
    fn copy(&self) {
        let (entry, _) = self.side(self.imp().menu.get());
        let separator = self
            .equation()
            .map_or_else(String::new, Equation::thousands_separator);
        let text = text_of(&entry.buffer()).replace(&separator, "");
        entry.clipboard().set_text(&text);
    }

    /// Pastes the clipboard into the entry being edited, at its cursor;
    /// nothing where neither is.
    pub fn paste(&self) {
        if let Some(side) = self.imp().focused.get() {
            self.paste_into(side, Pasting::AtCursor);
        }
    }

    /// Pastes the clipboard into an entry, its line breaks spaces, once its
    /// text has come: the entry is changed only then, so that a clipboard
    /// without text leaves it as it was. A clipboard without text, and a
    /// text that would make the entry longer than a value may be, are
    /// said on the converter's status line, and change nothing.
    fn paste_into(&self, side: Side, pasting: Pasting) {
        let (entry, _) = self.side(side);
        self.clipboard().read_text_async(
            gio::Cancellable::NONE,
            glib::clone!(
                #[weak(rename_to = converter)]
                self,
                #[weak]
                entry,
                move |read| {
                    let buffer = entry.buffer();
                    let pasted = crate::equation::pasted(read, &mut atomos_journal::Process)
                        .map_err(Some)
                        .and_then(|text| {
                            let text = text.replace('\n', " ");
                            let kept = match pasting {
                                Pasting::Whole => 0,
                                Pasting::AtCursor => kept_characters(&buffer),
                            };
                            value::check_length(kept + text.chars().count())
                                .map(|()| text)
                                .map_err(value::Error::text)
                        });
                    match pasted {
                        Ok(text) => {
                            if pasting == Pasting::Whole {
                                buffer.set_text("");
                            }
                            Self::insert_into(&buffer, &text, true);
                        }
                        Err(failure) => converter.say(failure),
                    }
                }
            ),
        );
    }

    /// Says a failure of the converter on its own status line, in place of
    /// the one it said before, and announces it, or ends the one it said: a
    /// message belongs to the view that caused it, so the display's line,
    /// hidden in the Conversion view, never says the converter's, and a
    /// failure that comes while the converter is hidden -- a clipboard read
    /// that ends after the view was left -- is not said. GTK speaks no
    /// status by its role alone, so a new failure is announced, as the
    /// display announces its own.
    fn say(&self, failure: Option<Text>) {
        let status = &self.imp().status;
        let shown = status.is_visible().then(|| status.text());
        let said = failure
            .filter(|_| self.is_visible())
            .map(|failure| messages::text(&failure));
        if let Some(text) = announced(shown.as_deref(), said.as_deref()) {
            self.announce(text, gtk::AccessibleAnnouncementPriority::Medium);
        }
        status.set_text(said.as_deref().unwrap_or_default());
        status.set_visible(said.is_some());
    }

    /// Lists the category's units, and chooses those last used in it.
    #[template_callback]
    fn category_combobox_changed_cb(&self, #[rest] _values: &[glib::Value]) {
        if !self.imp().holding.get() {
            self.category_changed();
        }
    }

    /// Follows the category chosen.
    fn category_changed(&self) {
        let imp = self.imp();
        let Some(category) = usize::try_from(imp.category_combo.selected())
            .ok()
            .and_then(|index| imp.categories.borrow().get(index).copied())
        else {
            return;
        };
        if imp.category.replace(category.identifier.to_owned()) != category.identifier {
            self.notify_category();
        }
        let units: Vec<&'static Unit> = category.units.iter().collect();
        let model = gio::ListStore::with_type(UnitItem::static_type());
        let items: Vec<UnitItem> = units.iter().copied().map(UnitItem::new).collect();
        model.extend_from_slice(&items);
        let source = imp.source_units.borrow().get(category.identifier).cloned();
        let target = imp.target_units.borrow().get(category.identifier).cloned();
        let position = |identifier: Option<String>| {
            identifier
                .and_then(|identifier| units.iter().position(|unit| unit.identifier == identifier))
                .and_then(|position| u32::try_from(position).ok())
                .unwrap_or(0)
        };
        let (source, target) = (position(source), position(target));
        imp.holding.set(true);
        for combo in [&imp.from_combo, &imp.to_combo] {
            combo.set_model(Some(&model));
            combo.set_enable_search(model.n_items() > 10);
        }
        imp.from_combo.set_selected(source);
        imp.to_combo.set_selected(target);
        imp.holding.set(false);
        self.to_unit_changed();
        self.reformat_from();
    }

    /// Converts the second value back after its unit changed.
    fn source_unit_changed(&self) {
        let imp = self.imp();
        if imp.holding.get() {
            return;
        }
        let to = imp.to_number.borrow().clone();
        let from = self.converted(&to, Side::To).unwrap_or_else(|| self.zero());
        imp.from_number.replace(from);
        self.show(Side::From, false);
        self.remember(Side::From);
        self.changed();
    }

    /// Keeps a list's unit as the one last used in the category, where the
    /// list has chosen one.
    fn remember(&self, side: Side) {
        let imp = self.imp();
        let (_, combo) = self.side(side);
        let Some(unit) = chosen_unit(&combo) else {
            return;
        };
        let units = match side {
            Side::From => &imp.source_units,
            Side::To => &imp.target_units,
        };
        units
            .borrow_mut()
            .insert(self.category(), unit.identifier.to_owned());
    }

    /// Converts the first value after the second unit changed.
    #[template_callback]
    fn to_combobox_changed_cb(&self, #[rest] _values: &[glib::Value]) {
        if !self.imp().holding.get() {
            self.to_unit_changed();
        }
    }

    /// Converts the first value to the second unit.
    fn to_unit_changed(&self) {
        let imp = self.imp();
        let from = imp.from_number.borrow().clone();
        let to = self
            .converted(&from, Side::From)
            .unwrap_or_else(|| self.zero());
        imp.to_number.replace(to);
        self.show(Side::To, imp.focused.get() == Some(Side::To));
        self.remember(Side::To);
        self.changed();
    }

    /// Writes the first entry anew: in the fixed format while it is edited.
    fn reformat_from(&self) {
        self.show(Side::From, self.imp().focused.get() == Some(Side::From));
    }

    /// Writes the entries not being edited anew, in the display's format.
    fn reformat(&self) {
        let focused = self.imp().focused.get();
        if focused != Some(Side::From) {
            self.show(Side::From, false);
        }
        if focused != Some(Side::To) {
            self.show(Side::To, false);
        }
    }

    /// Writes the first entry in the fixed format as the focus enters it.
    #[template_callback]
    #[expect(
        clippy::wrong_self_convention,
        reason = "the handler is named after the template's entry, upstream's"
    )]
    fn from_entry_enter_cb(&self, #[rest] _values: &[glib::Value]) {
        self.focus_changed(Side::From, true);
    }

    /// Reads the first entry back as the focus leaves it.
    #[template_callback]
    #[expect(
        clippy::wrong_self_convention,
        reason = "the handler is named after the template's entry, upstream's"
    )]
    fn from_entry_leave_cb(&self, #[rest] _values: &[glib::Value]) {
        self.focus_changed(Side::From, false);
    }

    /// Writes the second entry in the fixed format as the focus enters it.
    #[template_callback]
    fn to_entry_enter_cb(&self, #[rest] _values: &[glib::Value]) {
        self.focus_changed(Side::To, true);
    }

    /// Reads the second entry back as the focus leaves it.
    #[template_callback]
    fn to_entry_leave_cb(&self, #[rest] _values: &[glib::Value]) {
        self.focus_changed(Side::To, false);
    }

    /// Writes an entry in the fixed format as the focus enters it, and
    /// reads it back as the focus leaves it.
    fn focus_changed(&self, side: Side, entered: bool) {
        let imp = self.imp();
        if entered {
            imp.focused.set(Some(side));
            self.show(side, true);
        } else {
            imp.focused.set(None);
            let number = self
                .equation()
                .and_then(|equation| self.read(equation, side).ok());
            let read = number.is_some();
            let number = number.unwrap_or_else(|| self.zero());
            match side {
                Side::From => imp.from_number.replace(number),
                Side::To => imp.to_number.replace(number),
            };
            if !read {
                match side {
                    Side::From => self.to_unit_changed(),
                    Side::To => self.source_unit_changed(),
                }
            }
            self.show(side, false);
        }
        self.changed();
    }

    /// Converts an entry's edited value to the other, read as the
    /// equation the converter is attached to writes.
    fn entry_changed(&self, equation: &Equation, side: Side) {
        let imp = self.imp();
        if imp.holding.get() {
            return;
        }
        let read = self.read(equation, side);
        let failed = read.is_err();
        let number = read.clone().unwrap_or_else(|_| self.zero());
        let converted = self.converted(&number, side).unwrap_or_else(|| self.zero());
        let other = match side {
            Side::From => {
                imp.from_number.replace(number);
                imp.to_number.replace(converted);
                Side::To
            }
            Side::To => {
                imp.to_number.replace(number);
                imp.from_number.replace(converted);
                Side::From
            }
        };
        let (entry, _) = self.side(other);
        self.say(read.err().and_then(value::Error::text));
        if failed {
            imp.holding.set(true);
            entry.buffer().set_text("");
            imp.holding.set(false);
        } else {
            self.show(
                other,
                other == Side::To && imp.focused.get() == Some(Side::To),
            );
        }
    }

    /// A value converted from one side's unit to the other's.
    fn converted(&self, number: &Number, side: Side) -> Option<Number> {
        let imp = self.imp();
        let category = units::category(&self.category())?;
        let from = chosen_unit(&imp.from_combo)?;
        let to = chosen_unit(&imp.to_combo)?;
        match side {
            Side::From => category.convert(number, from.identifier, to.identifier),
            Side::To => category.convert(number, to.identifier, from.identifier),
        }
    }

    /// The base of a side: its unit's in the number bases, else ten.
    fn base(&self, side: Side) -> u32 {
        let (_, combo) = self.side(side);
        if self.category() == NUMBER_BASE {
            chosen_unit(&combo)
                .and_then(|unit| unit.identifier.parse().ok())
                .unwrap_or(10)
        } else {
            10
        }
    }

    /// An entry's value, as the engine reads it ([`value::read`]): a
    /// number in the entry's base, perhaps times pi, the digit groups'
    /// separators the converter writes read past, in the notation and at
    /// the precision of the equation the converter is attached to.
    fn read(&self, equation: &Equation, side: Side) -> Result<Number, value::Error> {
        let (entry, _) = self.side(side);
        value::read(
            &text_of(&entry.buffer()),
            equation.notation(),
            self.base(side),
            equation.precision(),
        )
    }

    /// Writes a side's value: in the fixed format, or the display's; as
    /// degrees, minutes and seconds in that unit; in the side's base among
    /// the number bases.
    fn show(&self, side: Side, fixed: bool) {
        let imp = self.imp();
        let Some(equation) = self.equation() else {
            return;
        };
        let number = match side {
            Side::From => imp.from_number.borrow().clone(),
            Side::To => imp.to_number.borrow().clone(),
        };
        let (entry, combo) = self.side(side);
        let written = if chosen_unit(&combo).is_some_and(|unit| unit.identifier == DMS) {
            if fixed && number.is_zero() {
                equation.written_fixed(&number, 10)
            } else {
                equation.written_dms(&number, fixed)
            }
        } else if fixed {
            equation.written_fixed(&number, self.base(side))
        } else {
            equation.written(&number, self.base(side))
        };
        imp.holding.set(true);
        entry.buffer().set_text(&written);
        imp.holding.set(false);
        self.say(None);
    }

    /// Opens the first entry's context menu on a secondary click.
    #[template_callback]
    #[expect(
        clippy::wrong_self_convention,
        reason = "the handler's name is the template's, upstream's"
    )]
    fn from_entry_click_cb(&self, _presses: i32, x: f64, y: f64, gesture: &gtk::GestureClick) {
        self.clicked(gesture, Side::From, x, y);
    }

    /// Opens the second entry's context menu on a secondary click.
    #[template_callback]
    fn to_entry_click_cb(&self, _presses: i32, x: f64, y: f64, gesture: &gtk::GestureClick) {
        self.clicked(gesture, Side::To, x, y);
    }

    /// Opens a context menu at a secondary click, the only button the
    /// entries' click gestures take.
    fn clicked(&self, gesture: &gtk::GestureClick, side: Side, x: f64, y: f64) {
        self.show_context_menu(side, Some((x, y)));
        gesture.set_state(gtk::EventSequenceState::Claimed);
    }

    /// The entries' keys, as upstream: Escape clears, the keypad's keys are
    /// digits, Enter does nothing, the radix keys insert the radix, digits
    /// and in the number bases A to F are typed, `-` is a minus, `'` and
    /// `"` are minutes and seconds, Ctrl+P is pi and Ctrl+O or Ctrl+' a
    /// degree.
    #[template_callback]
    fn key_press_cb(
        &self,
        keyval: gtk::gdk::Key,
        _code: u32,
        modifiers: gtk::gdk::ModifierType,
        #[rest] _values: &[glib::Value],
    ) -> glib::Propagation {
        self.key_pressed(keyval, modifiers)
    }

    /// Handles a key of an entry.
    fn key_pressed(
        &self,
        keyval: gtk::gdk::Key,
        modifiers: gtk::gdk::ModifierType,
    ) -> glib::Propagation {
        use gtk::gdk::{Key, ModifierType};
        let state = modifiers & (ModifierType::CONTROL_MASK | ModifierType::ALT_MASK);
        if (keyval == Key::Escape && state.is_empty())
            || (keyval == Key::Delete && modifiers.contains(ModifierType::CONTROL_MASK))
        {
            self.clear();
            return glib::Propagation::Stop;
        }
        if let Some(digit) = crate::display::keypad_digit(keyval) {
            return self.key_pressed(digit, modifiers);
        }
        if keyval == Key::Return || keyval == Key::KP_Enter {
            return glib::Propagation::Stop;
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
            self.insert_numeric_point();
            return glib::Propagation::Stop;
        }
        if state.is_empty() {
            let character = keyval.to_unicode();
            let typed = match character {
                Some(digit @ '0'..='9') => Some(digit.to_string()),
                Some(letter @ ('a'..='f' | 'A'..='F')) if self.category() == NUMBER_BASE => {
                    Some(letter.to_ascii_uppercase().to_string())
                }
                Some('-') => Some(MINUS.to_owned()),
                Some('\'') => Some("\u{2032}".to_owned()),
                Some('"') => Some("\u{2033}".to_owned()),
                _ => None,
            };
            if let Some(typed) = typed {
                self.insert_text(&typed, true);
                return glib::Propagation::Stop;
            }
        }
        if state == ModifierType::CONTROL_MASK {
            if keyval == Key::p {
                self.insert_text("\u{3c0}", true);
                return glib::Propagation::Stop;
            }
            if keyval == Key::o || keyval == Key::apostrophe {
                self.insert_text("\u{b0}", false);
                return glib::Propagation::Stop;
            }
        }
        glib::Propagation::Proceed
    }
}

/// Whether an entry holds a lone zero with the cursor after it, which an
/// insertion replaces.
fn holds_a_lone_zero(buffer: &gtk::TextBuffer) -> bool {
    text_of(buffer) == "0" && buffer.iter_at_mark(&buffer.get_insert()).is_end()
}

/// What the status line announces as it says `said` where it showed
/// `shown`: a failure it did not show yet, once, so that a failure repeated
/// by each keystroke is spoken only the first time.
fn announced<'a>(shown: Option<&str>, said: Option<&'a str>) -> Option<&'a str> {
    said.filter(|said| shown != Some(*said))
}

/// A buffer's whole text.
fn text_of(buffer: &gtk::TextBuffer) -> String {
    buffer
        .text(&buffer.start_iter(), &buffer.end_iter(), false)
        .into()
}

/// The characters of a buffer a paste at its cursor keeps: none of a lone
/// zero it replaces, else all but the selected ones, which it replaces.
fn kept_characters(buffer: &gtk::TextBuffer) -> usize {
    if holds_a_lone_zero(buffer) {
        return 0;
    }
    let selected = buffer
        .selection_bounds()
        .map_or(0, |(start, end)| end.offset() - start.offset());
    usize::try_from(buffer.char_count() - selected).unwrap_or(0)
}

/// The unit a list has chosen.
fn chosen_unit(combo: &gtk::DropDown) -> Option<&'static Unit> {
    combo
        .selected_item()
        .and_downcast_ref::<UnitItem>()
        .and_then(UnitItem::unit)
}

/// The units the settings keep, by the category each is of.
fn by_category(units: &[String]) -> BTreeMap<String, String> {
    units
        .iter()
        .filter_map(|unit| {
            units::categories()
                .iter()
                .find(|category| category.unit(unit).is_some())
                .map(|category| (category.identifier.to_owned(), unit.clone()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::announced;

    #[test]
    fn a_failure_is_announced_once_as_it_is_first_said() {
        // Requirement: a converter's failure reaches a screen reader, as the
        // display's do (archreview-r31 R31-10; the fix round's self-review).
        // Technique: decision table of what the line showed and says.
        // Oracle: one announcement per new failure, none for an ended or a
        // repeated one.
        let failure = "The value to convert is not a number";
        let other = "The value to convert is too long";
        assert_eq!(announced(None, Some(failure)), Some(failure));
        assert_eq!(announced(Some(other), Some(failure)), Some(failure));
        assert_eq!(announced(Some(failure), Some(failure)), None);
        assert_eq!(announced(Some(failure), None), None);
        assert_eq!(announced(None, None), None);
    }
}
