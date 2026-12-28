// SPDX-License-Identifier: GPL-3.0-or-later

//! The converter and the conversion panel: units, entries, keys and menus.

#![expect(
    clippy::disallowed_types,
    reason = "a test reads the stacks of an app's templates (rulebook R20.8)"
)]

use std::cell::{Cell, RefCell};
use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use atomos_calculator::application;
use atomos_calculator::converter::Converter;
use atomos_calculator::settings::{NumberFormat, View};
use atomos_calculator::window::Window;
use atomos_calculator_model::units;
use atomos_calculator_model::workspace::worksheet::{Conversion, Worksheet};
use atomos_desktop_kit::program;
use atomos_desktop_testkit::{picture, translations};
use gtk::gdk::{Key, ModifierType};
use gtk::subclass::prelude::ObjectSubclassIsExt;

use super::{drained, on, press};

/// The minus sign.
const MINUS: &str = "\u{2212}";
/// Pi.
const PI: &str = "\u{3c0}";
/// The degree sign.
const DEGREE: &str = "\u{b0}";
/// The minute sign.
const MINUTE: &str = "\u{2032}";
/// The second sign.
const SECOND: &str = "\u{2033}";

/// The converter's two entries.
fn entries(converter: &Converter) -> (gtk::TextView, gtk::TextView) {
    (
        super::part(converter, "from_entry"),
        super::part(converter, "to_entry"),
    )
}

/// Chooses a unit of the converter's category in one of its lists.
fn choose(converter: &Converter, list: &str, unit: &str) {
    let category = units::category(&converter.category())
        .unwrap_or_else(|| panic!("no category {}", converter.category()));
    let position = category
        .units
        .iter()
        .position(|candidate| candidate.identifier == unit)
        .unwrap_or_else(|| panic!("no unit {unit}"));
    super::part::<gtk::DropDown>(converter, list)
        .set_selected(u32::try_from(position).unwrap_or_else(|_| panic!("{position}")));
    drained();
}

/// The identifier of the unit a list has chosen.
fn chosen(converter: &Converter, list: &str) -> String {
    let category = units::category(&converter.category())
        .unwrap_or_else(|| panic!("no category {}", converter.category()));
    let selected = super::part::<gtk::DropDown>(converter, list).selected();
    usize::try_from(selected)
        .ok()
        .and_then(|index| category.units.get(index))
        .map_or_else(String::new, |unit| unit.identifier.to_owned())
}

/// The units both lists have chosen.
fn both(converter: &Converter) -> (String, String) {
    (
        chosen(converter, "from_combo"),
        chosen(converter, "to_combo"),
    )
}

/// Gives a widget the focus.
fn focus(widget: &impl IsA<gtk::Widget>) {
    assert!(widget.grab_focus(), "the widget took no focus");
    drained();
}

/// Writes text into the edited entry through the panel, as its keys do.
fn entered(window: &Window, text: &str) {
    press(window, "cal.insert-general", Some(&text.to_variant()));
}

/// A key pressed in an entry, as the converter's key controller sees it
/// first, in the capture phase: whether the converter handled it.
fn key(entry: &gtk::TextView, keyval: Key, modifiers: ModifierType) -> bool {
    let controllers = entry.observe_controllers();
    let controller = (0..controllers.n_items())
        .filter_map(|position| {
            controllers
                .item(position)
                .and_downcast::<gtk::EventControllerKey>()
        })
        .find(|controller| controller.propagation_phase() == gtk::PropagationPhase::Capture)
        .unwrap_or_else(|| panic!("the entry has no key controller of the converter's"));
    let handled = controller.emit_by_name::<bool>("key-pressed", &[&keyval, &0_u32, &modifiers]);
    drained();
    handled
}

/// What the converter's status line says where an entry is no number.
const NOT_A_NUMBER: &str = "The value to convert is not a number";

/// What the converter's status line shows: its text where the line is on
/// the screen, nothing where it is not.
fn status(converter: &Converter) -> String {
    let line = super::part::<gtk::Label>(converter, "status");
    if line.is_mapped() {
        line.text().into()
    } else {
        String::new()
    }
}

/// A number in thousands written with the display's separator.
fn grouped(window: &Window, groups: &[&str]) -> String {
    groups.join(&on(window).equation().thousands_separator())
}

/// Activates one of the converter's own actions.
fn act(converter: &Converter, action: &str) {
    WidgetExt::activate_action(converter, action, None)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    drained();
}

/// The display's clipboard.
fn clipboard() -> gtk::gdk::Clipboard {
    gtk::gdk::Display::default()
        .unwrap_or_else(|| panic!("no display"))
        .clipboard()
}

/// The clipboard's text, read as a pasting program reads it; the history's
/// tests read it too.
pub(crate) fn clipboard_text() -> String {
    let slot: Rc<RefCell<Option<String>>> = Rc::default();
    let filled = Rc::clone(&slot);
    clipboard().read_text_async(gio::Cancellable::NONE, move |text| {
        filled.replace(Some(
            text.ok().flatten().map_or_else(String::new, String::from),
        ));
    });
    super::until("the clipboard's read", || slot.borrow().is_some());
    slot.take().unwrap_or_default()
}

/// A conversion window and its converter in a category, its lists on two
/// units, its value cleared.
fn converting(category: &str, from: &str, to: &str) -> (Window, Converter) {
    let window = super::window(View::Conversion);
    let converter = on(&window).converter();
    converter.set_category(category);
    drained();
    choose(&converter, "from_combo", from);
    choose(&converter, "to_combo", to);
    press(&window, "cal.clear", None);
    (window, converter)
}

/// Owned texts, for comparing with `texts()`.
fn pair(from: &str, to: &str) -> (String, String) {
    (from.to_owned(), to.to_owned())
}

/// Owned unit lists, for comparing with `chosen_units()`.
fn lists(sources: &[&str], targets: &[&str]) -> (Vec<String>, Vec<String>) {
    let owned = |units: &[&str]| units.iter().map(|unit| (*unit).to_owned()).collect();
    (owned(sources), owned(targets))
}

/// A length in metres and centimetres: the category and both lists change,
/// either way, and a category's units are kept while another is shown.
pub(crate) fn categories_and_units() {
    let window = super::window(View::Conversion);
    let converter = on(&window).converter();
    assert_eq!(converter.category(), "angle");
    assert_eq!(converter.chosen_units(), lists(&["degree"], &["radian"]));
    converter.set_category("length");
    drained();
    assert_eq!(converter.category(), "length");
    choose(&converter, "from_combo", "meter");
    choose(&converter, "to_combo", "centimeter");
    press(&window, "cal.clear", None);
    entered(&window, "3");
    assert_eq!(converter.texts(), pair("3", "300"));
    choose(&converter, "from_combo", "millimeter");
    assert_eq!(converter.texts(), pair("3000", "300"));
    choose(&converter, "to_combo", "meter");
    assert_eq!(converter.texts(), pair("3000", "3"));
    converter.set_category("angle");
    drained();
    assert_eq!(both(&converter), pair("degree", "radian"));
    converter.set_category("length");
    drained();
    assert_eq!(both(&converter), pair("millimeter", "meter"));
    assert_eq!(
        converter.chosen_units(),
        lists(&["degree", "millimeter"], &["meter", "radian"])
    );
    converter.set_category("length");
    drained();
    assert_eq!(both(&converter), pair("millimeter", "meter"));
    converter.set_category("no-such-category");
    drained();
    assert_eq!(converter.category(), "angle");
    let categories = super::part::<gtk::DropDown>(&converter, "category_combo");
    let names = categories
        .model()
        .and_downcast::<gtk::StringList>()
        .unwrap_or_else(|| panic!("the categories are no strings"));
    let temperature = (0..names.n_items())
        .find(|position| names.string(*position).as_deref() == Some("Temperature"))
        .unwrap_or_else(|| panic!("no Temperature"));
    categories.set_selected(temperature);
    drained();
    assert_eq!(converter.category(), "temperature");
    assert_eq!(both(&converter), pair("degree-celsius", "degree-celsius"));
    let described = format!("{:?}", converter.imp());
    assert!(described.contains("\"temperature\""), "{described}");
    window.destroy();
}

/// A catalogue, in the language of the tests, that names seven categories
/// so that the one order of names and a collation of code points -- GLib's
/// in the build machines' C locale -- put them apart.
const ORDERED_NAMES: &str = concat!(
    "msgid \"\"\nmsgstr \"\"\n",
    "\"Content-Type: text/plain; charset=UTF-8\\n\"\n",
    "\"Plural-Forms: nplurals=2; plural=(n != 1);\\n\"\n\n",
    "msgid \"Angle\"\nmsgstr \"file10\"\n\n",
    "msgid \"Length\"\nmsgstr \"file2\"\n\n",
    "msgid \"Area\"\nmsgstr \"b\"\n\n",
    "msgid \"Volume\"\nmsgstr \"B\"\n\n",
    "msgid \"Mass\"\nmsgstr \"a\"\n\n",
    "msgid \"Speed\"\nmsgstr \"\u{C9}\"\n\n",
    "msgid \"Duration\"\nmsgstr \"e\"\n",
);

/// Verifies: R23.4. Technique: partition, names apart by case, accent and
/// number. Oracle: specification (decision 0205 item 5: the lower case
/// first, an accent beside its letter, numbers by their value; GLib's
/// collation in the C locale would put `B` before `a`, `file10` before
/// `file2` and `\u{C9}` last).
pub(crate) fn categories_ordered() {
    let catalogue = Path::new(env!("CARGO_TARGET_TMPDIR")).join("ordered-categories.po");
    std::fs::write(&catalogue, ORDERED_NAMES)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    let compiled = translations::compiled(
        &catalogue,
        atomos_calculator::messages::DOMAIN,
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    application::PROGRAM.translate_from(compiled.path());
    let window = super::window(View::Conversion);
    let converter = on(&window).converter();
    let categories = super::part::<gtk::DropDown>(&converter, "category_combo")
        .model()
        .and_downcast::<gtk::StringList>()
        .unwrap_or_else(|| panic!("the categories are no strings"));
    let listed: Vec<String> = (0..categories.n_items())
        .filter_map(|position| categories.string(position).map(|name| name.to_string()))
        .collect();
    window.destroy();
    application::PROGRAM.translate_from(Path::new(program::LOCALE_DIRECTORY));
    let named = ["a", "b", "B", "e", "\u{C9}", "file2", "file10"];
    let ordered: Vec<&str> = listed
        .iter()
        .map(String::as_str)
        .filter(|name| named.contains(name))
        .collect();
    assert_eq!(ordered, named, "{listed:?}");
}

/// The category and both units of each category are the workspace's, as
/// its worksheet says them.
pub(crate) fn units_written() {
    let (window, converter) = converting("length", "meter", "inch");
    converter.set_category("weight");
    drained();
    choose(&converter, "from_combo", "kilograms");
    choose(&converter, "to_combo", "pound");
    let conversion = on(&window).worksheet().conversion;
    assert_eq!(conversion.category, "weight");
    assert_eq!(
        (conversion.sources, conversion.targets),
        lists(
            &["degree", "kilograms", "meter"],
            &["inch", "pound", "radian"]
        )
    );
    window.destroy();
}

/// A tab opened on a worksheet's units chooses them; a unit no category
/// has is dropped.
pub(crate) fn units_restored() {
    let window = super::window(View::Conversion);
    let worksheet = Worksheet {
        view: atomos_calculator_model::workspace::view::View::Conversion,
        conversion: Conversion {
            category: "temperature".to_owned(),
            sources: ["degree-celsius", "no-such-unit", "meter"]
                .map(str::to_owned)
                .to_vec(),
            targets: vec!["degree-fahrenheit".to_owned()],
        },
        ..Worksheet::default()
    };
    window.open_tab(&worksheet);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", super::said(&error)));
    drained();
    let converter = on(&window).converter();
    // The restored tab shows its own view's parts, not the Basic view's.
    assert!(converter.is_mapped(), "the converter is shown");
    assert!(!on(&window).display().is_mapped(), "the display is not");
    assert_eq!(converter.category(), "temperature");
    assert_eq!(
        both(&converter),
        pair("degree-celsius", "degree-fahrenheit")
    );
    assert_eq!(
        converter.chosen_units(),
        lists(&["degree-celsius", "meter"], &["degree-fahrenheit"])
    );
    press(&window, "cal.clear", None);
    entered(&window, "100");
    assert_eq!(converter.texts(), pair("100", "212"));
    press(&window, "cal.change-sign", None);
    assert_eq!(converter.texts(), pair("\u{2212}100", "\u{2212}148"));
    window.destroy();
}

/// Degrees and the degree-minute-second form differ only by name: the
/// same angle in both, the second written with its signs; edited, the
/// form's zero is a plain zero.
pub(crate) fn degrees_minutes_seconds() {
    let (window, converter) = converting("angle", "degree", "dms");
    let (from_entry, to_entry) = entries(&converter);
    entered(&window, "1.5");
    assert_eq!(converter.texts(), pair("1.5", "1\u{b0}30\u{2032}0\u{2033}"));
    focus(&to_entry);
    press(&window, "cal.clear", None);
    assert_eq!(converter.texts(), pair("0", "0"));
    for sign in [DEGREE, MINUTE, SECOND] {
        entered(&window, "2");
        press(&window, "cal.insert-dms", None);
        assert!(
            converter.texts().1.ends_with(sign),
            "{:?}",
            converter.texts()
        );
    }
    let full = converter.texts().1;
    press(&window, "cal.insert-dms", None);
    assert_eq!(converter.texts(), pair("2.033888889", full.as_str()));
    focus(&from_entry);
    assert_eq!(
        converter.texts(),
        pair("2.033888889", "2\u{b0}2\u{2032}2\u{2033}")
    );
    window.destroy();
}

/// Pi, alone, signed or times a factor, in radians.
pub(crate) fn multiples_of_pi() {
    let (window, converter) = converting("angle", "radian", "degree");
    let (from_entry, _) = entries(&converter);
    focus(&from_entry);
    // Ctrl+P, upstream's pi, is Print across the desktop (R23.9).
    assert!(!key(&from_entry, Key::p, ModifierType::CONTROL_MASK));
    entered(&window, PI);
    assert_eq!(converter.texts(), pair(PI, "180"));
    press(&window, "cal.change-sign", None);
    assert_eq!(converter.texts(), pair("\u{2212}\u{3c0}", "\u{2212}180"));
    press(&window, "cal.change-sign", None);
    assert_eq!(converter.texts(), pair(PI, "180"));
    press(&window, "cal.clear", None);
    entered(&window, "-");
    entered(&window, PI);
    assert_eq!(converter.texts(), pair("-\u{3c0}", "\u{2212}180"));
    press(&window, "cal.change-sign", None);
    assert_eq!(converter.texts(), pair(PI, "180"));
    press(&window, "cal.clear", None);
    entered(&window, "2");
    entered(&window, PI);
    assert_eq!(converter.texts(), pair("2\u{3c0}", "360"));
    press(&window, "cal.clear", None);
    entered(&window, "x");
    entered(&window, PI);
    assert_eq!(converter.texts(), pair("x\u{3c0}", ""));
    assert_eq!(status(&converter), NOT_A_NUMBER);
    window.destroy();
}

/// Decimal to hexadecimal and back; the letters are digits only there.
pub(crate) fn number_bases() {
    let (window, converter) = converting("numberbase", "10", "16");
    let (from_entry, to_entry) = entries(&converter);
    focus(&from_entry);
    entered(&window, "255");
    assert_eq!(converter.texts(), pair("255", "FF"));
    focus(&to_entry);
    press(&window, "cal.clear", None);
    assert!(key(&to_entry, Key::a, ModifierType::empty()));
    assert!(key(&to_entry, Key::B, ModifierType::empty()));
    press(&window, "cal.insert-digit", Some(&12_i32.to_variant()));
    assert_eq!(converter.texts(), pair("2748", "ABC"));
    assert!(!key(&to_entry, Key::g, ModifierType::empty()));
    assert_eq!(converter.texts(), pair("2748", "ABC"));
    window.destroy();
}

/// Each key an entry handles, and what it writes.
pub(crate) fn entry_keys() {
    let (window, converter) = converting("temperature", "degree-celsius", "degree-kelvin");
    let (from_entry, _) = entries(&converter);
    focus(&from_entry);
    let pressed = |keyval: Key, modifiers: ModifierType| {
        assert!(key(&from_entry, keyval, modifiers), "{keyval:?}");
        converter.texts().0
    };
    let plain = ModifierType::empty();
    assert_eq!(pressed(Key::_1, plain), "1");
    assert_eq!(pressed(Key::KP_End, plain), "11");
    assert_eq!(pressed(Key::period, plain), "11.");
    assert_eq!(pressed(Key::Escape, plain), "0");
    for radix in [
        Key::KP_Decimal,
        Key::KP_Separator,
        Key::decimalpoint,
        Key::comma,
        Key::KP_Delete,
    ] {
        pressed(Key::Escape, plain);
        assert_eq!(pressed(radix, plain), "0.", "{radix:?}");
    }
    assert_eq!(pressed(Key::_5, plain), "0.5");
    assert_eq!(pressed(Key::Return, plain), "0.5");
    assert_eq!(pressed(Key::KP_Enter, plain), "0.5");
    assert_eq!(converter.texts().1, "273.65");
    assert_eq!(pressed(Key::Delete, ModifierType::CONTROL_MASK), "0");
    assert_eq!(pressed(Key::minus, plain), MINUS);
    assert_eq!(pressed(Key::_4, plain), "\u{2212}4");
    assert_eq!(converter.texts().1, "269.15");
    pressed(Key::Escape, plain);
    assert_eq!(pressed(Key::apostrophe, plain), MINUTE);
    pressed(Key::Escape, plain);
    assert_eq!(pressed(Key::quotedbl, plain), SECOND);
    pressed(Key::Escape, plain);
    assert_eq!(pressed(Key::o, ModifierType::CONTROL_MASK), "0\u{b0}");
    assert_eq!(
        pressed(Key::apostrophe, ModifierType::CONTROL_MASK),
        "0\u{b0}\u{b0}"
    );
    window.destroy();
}

/// The keys the converter leaves to the entry and the window.
pub(crate) fn keys_let_through() {
    let (window, converter) = converting("length", "meter", "centimeter");
    let (from_entry, _) = entries(&converter);
    focus(&from_entry);
    entered(&window, "7");
    for (keyval, modifiers) in [
        (Key::a, ModifierType::empty()),
        (Key::Tab, ModifierType::empty()),
        (Key::BackSpace, ModifierType::empty()),
        (Key::x, ModifierType::CONTROL_MASK),
        (Key::_1, ModifierType::ALT_MASK),
        (Key::Escape, ModifierType::CONTROL_MASK),
        (Key::Delete, ModifierType::empty()),
    ] {
        assert!(
            !key(&from_entry, keyval, modifiers),
            "{keyval:?} {modifiers:?}"
        );
        assert_eq!(converter.texts(), pair("7", "700"), "{keyval:?}");
    }
    window.destroy();
}

/// The panel's actions: digits, text, the radix, the sign, backspace,
/// clearing and swapping.
pub(crate) fn panel_actions() {
    let (window, converter) = converting("length", "meter", "centimeter");
    let panel = on(&window)
        .visible_panel()
        .unwrap_or_else(|| panic!("no panel"));
    assert_eq!(
        super::part::<gtk::Button>(&panel, "calc_numeric_point_button")
            .label()
            .as_deref(),
        Some(on(&window).equation().radix().as_str())
    );
    press(&window, "cal.insert-digit", Some(&1_i32.to_variant()));
    press(&window, "cal.insert-numeric-point", None);
    press(&window, "cal.insert-digit", Some(&2_i32.to_variant()));
    assert_eq!(converter.texts(), pair("1.2", "120"));
    press(&window, "cal.backspace", None);
    assert_eq!(converter.texts(), pair("1.", "100"));
    press(&window, "cal.backspace", None);
    assert_eq!(converter.texts(), pair("1", "100"));
    let (from_entry, _) = entries(&converter);
    let buffer = from_entry.buffer();
    entered(&window, "234");
    buffer.select_range(&buffer.iter_at_offset(1), &buffer.iter_at_offset(3));
    press(&window, "cal.backspace", None);
    assert_eq!(converter.texts(), pair("14", "1400"));
    press(&window, "cal.change-sign", None);
    assert_eq!(converter.texts(), pair("\u{2212}14", "\u{2212}1400"));
    press(&window, "cal.change-sign", None);
    assert_eq!(converter.texts(), pair("14", "1400"));
    press(&window, "cal.swap-units", None);
    assert_eq!(both(&converter), pair("centimeter", "meter"));
    assert_eq!(converter.texts(), pair("14", "0.14"));
    press(&window, "cal.clear", None);
    assert_eq!(converter.texts(), pair("0", "0"));
    press(&window, "cal.change-sign", None);
    assert_eq!(converter.texts().0, MINUS);
    window.destroy();
}

/// The name of the mutable key's page shown.
fn page(panel: &gtk::Widget) -> String {
    super::part::<gtk::Stack>(panel, "calc_mutable_button")
        .visible_child()
        .and_then(|child| child.buildable_id())
        .map_or_else(String::new, String::from)
}

/// The mutable key follows the category and the edited entry's unit:
/// degrees, pi, a minus or nothing; also as the view comes back.
pub(crate) fn panel_pages() {
    let (window, converter) = converting("angle", "degree", "radian");
    let panel = on(&window)
        .visible_panel()
        .unwrap_or_else(|| panic!("no panel"));
    let (from_entry, to_entry) = entries(&converter);
    assert_eq!(page(&panel), "calc_dms_button");
    focus(&to_entry);
    assert_eq!(page(&panel), "calc_pi_button");
    choose(&converter, "to_combo", "dms");
    assert_eq!(page(&panel), "calc_dms_button");
    choose(&converter, "to_combo", "gradian");
    assert_eq!(page(&panel), "calc_blank_button");
    focus(&from_entry);
    assert_eq!(page(&panel), "calc_dms_button");
    converter.set_category("temperature");
    drained();
    assert_eq!(page(&panel), "calc_negative_button");
    converter.set_category("numberbase");
    drained();
    assert_eq!(page(&panel), "calc_negative_button");
    converter.set_category("length");
    drained();
    assert_eq!(page(&panel), "calc_blank_button");
    window.set_view(View::Basic);
    drained();
    converter.set_category("angle");
    drained();
    window.set_view(View::Conversion);
    drained();
    assert_eq!(page(&panel), "calc_dms_button");
    window.destroy();
}

/// The digits up to F show in the number bases, each enabled where the
/// edited entry's base has it.
pub(crate) fn panel_digits() {
    let (window, converter) = converting("numberbase", "2", "16");
    let panel = on(&window)
        .visible_panel()
        .unwrap_or_else(|| panic!("no panel"));
    let hex = super::part::<gtk::Grid>(&panel, "hex_buttons");
    let decimal = super::part::<gtk::Grid>(&panel, "dec_buttons");
    let enabled = || {
        (1..=15)
            .filter(|digit| {
                super::part::<gtk::Button>(&panel, &format!("calc_hex_{digit}_button"))
                    .is_sensitive()
            })
            .count()
    };
    let (from_entry, to_entry) = entries(&converter);
    focus(&from_entry);
    assert!(hex.is_visible() && !decimal.is_visible());
    assert_eq!(enabled(), 1);
    focus(&to_entry);
    assert_eq!(enabled(), 15);
    choose(&converter, "to_combo", "8");
    assert_eq!(enabled(), 7);
    converter.set_category("length");
    drained();
    assert!(!hex.is_visible() && decimal.is_visible());
    window.destroy();
}

/// An entry is written in the fixed format while edited and in the
/// display's as the focus leaves; a text that is no number reads back as
/// zero, on either side.
pub(crate) fn focus_moves() {
    let (window, converter) = converting("length", "kilometer", "meter");
    on(&window)
        .equation()
        .set_number_format(NumberFormat::Scientific);
    drained();
    let (from_entry, to_entry) = entries(&converter);
    focus(&from_entry);
    entered(&window, "1234");
    let thousands = "1.234\u{d7}10\u{b3}";
    let millions = "1.234\u{d7}10\u{2076}";
    assert_eq!(converter.texts(), pair("1234", millions));
    focus(&to_entry);
    assert_eq!(converter.texts(), pair(thousands, "1234000"));
    assert!(window.child_focus(gtk::DirectionType::TabForward));
    drained();
    assert_eq!(converter.texts(), pair(thousands, millions));
    focus(&from_entry);
    entered(&window, "x");
    assert_eq!(converter.texts(), pair("1234x", ""));
    assert_eq!(status(&converter), NOT_A_NUMBER);
    focus(&to_entry);
    assert_eq!(converter.texts(), pair("0", "0"));
    entered(&window, "y");
    assert_eq!(converter.texts(), pair("", "y"));
    assert_eq!(status(&converter), NOT_A_NUMBER);
    focus(&from_entry);
    assert_eq!(converter.texts(), pair("0", "0"));
    // An entry written from its value again ends the converter's failure,
    // and an entry emptied says nothing.
    assert_eq!(status(&converter), "");
    entered(&window, "x");
    assert_eq!(status(&converter), NOT_A_NUMBER);
    press(&window, "cal.backspace", None);
    assert_eq!(converter.texts(), pair("", ""));
    assert_eq!(status(&converter), "");
    entered(&window, "5");
    assert_eq!(converter.texts(), pair("5", "5\u{d7}10\u{b3}"));
    assert_eq!(status(&converter), "");
    window.destroy();
}

/// With the digits grouped, an entry left keeps its value: decimal groups
/// of three with the locale's separator, hexadecimal groups of four with a
/// narrow no-break space.
pub(crate) fn grouped_digits() {
    let (window, converter) = converting("numberbase", "10", "16");
    on(&window).equation().set_show_thousands(true);
    drained();
    let (from_entry, to_entry) = entries(&converter);
    focus(&from_entry);
    entered(&window, "65536");
    let decimal = grouped(&window, &["65", "536"]);
    let hexadecimal = "1\u{202f}0000";
    assert_eq!(converter.texts(), pair("65536", hexadecimal));
    focus(&to_entry);
    assert_eq!(converter.texts(), pair(&decimal, hexadecimal));
    focus(&from_entry);
    assert_eq!(converter.texts(), pair(&decimal, hexadecimal));
    focus(&to_entry);
    assert_eq!(converter.texts(), pair(&decimal, hexadecimal));
    window.destroy();
}

/// The entries not edited follow a change of the display's format; the
/// edited one keeps the fixed format.
pub(crate) fn display_format() {
    let (window, converter) = converting("length", "kilometer", "meter");
    let (from_entry, _) = entries(&converter);
    focus(&from_entry);
    entered(&window, "5000");
    let equation = on(&window).equation();
    equation.set_show_thousands(true);
    equation.set_text("1");
    drained();
    assert_eq!(
        converter.texts(),
        pair("5000", &grouped(&window, &["5", "000", "000"]))
    );
    focus(&super::part::<gtk::DropDown>(&converter, "category_combo"));
    equation.set_show_thousands(false);
    equation.set_text("2");
    drained();
    assert_eq!(converter.texts(), pair("5000", "5000000"));
    focus(&entries(&converter).1);
    equation.set_number_format(NumberFormat::Scientific);
    equation.set_text("3");
    drained();
    assert_eq!(converter.texts(), pair("5\u{d7}10\u{b3}", "5000000"));
    window.destroy();
}

/// The capture-phase click gestures of an entry.
fn clicks(entry: &gtk::TextView) -> Vec<gtk::GestureClick> {
    let controllers = entry.observe_controllers();
    (0..controllers.n_items())
        .filter_map(|position| {
            controllers
                .item(position)
                .and_downcast::<gtk::GestureClick>()
        })
        .filter(|gesture| gesture.propagation_phase() == gtk::PropagationPhase::Capture)
        .collect()
}

/// A context menu, from the menu key, selects its entry's text; it is held
/// by the entry's host, which holds the entry's focus; its copy
/// takes that entry's text, though the menu took the focus, without the
/// thousands separators; its paste replaces that entry's text, line breaks
/// as spaces. A secondary click opens its entry's menu.
pub(crate) fn context_menus() {
    let (window, converter) = converting("length", "kilometer", "meter");
    on(&window).equation().set_show_thousands(true);
    let (from_entry, to_entry) = entries(&converter);
    focus(&from_entry);
    entered(&window, "1234");
    focus(&to_entry);
    act(&converter, "context-menu.popup");
    assert!(menu_of(&converter, &to_entry));
    let buffer = to_entry.buffer();
    assert_eq!(
        buffer
            .selection_bounds()
            .map(|(start, end)| buffer.text(&start, &end, false).to_string()),
        Some(converter.texts().1)
    );
    // The entry's focus is told by its host -- a box has no focus
    // controller of its own --, which holds the menu: the focus going into
    // the menu does not leave the entry. GTK tells a controller left only
    // where the focus leaves all its widget contains
    // (`gtkeventcontrollerfocus.c`); the kit's patterns show it with a menu
    // shown, which an app's menu, opened with a grab, is not on the test
    // display.
    let menu = entry_menu(&converter).unwrap_or_else(|| panic!("no menu"));
    let host = menu.parent().unwrap_or_else(|| panic!("no host"));
    assert_eq!(to_entry.parent().as_ref(), Some(&host));
    assert!(
        host.observe_controllers()
            .iter::<glib::Object>()
            .flatten()
            .any(|controller| controller.is::<gtk::EventControllerFocus>())
    );
    menu_closed(&converter);
    focus(&from_entry);
    act(&converter, "context-menu.popup");
    assert!(menu_of(&converter, &from_entry));
    act(&converter, "context-menu.copy");
    assert_eq!(clipboard_text(), "1234");
    menu_closed(&converter);
    focus(&super::part::<gtk::DropDown>(&converter, "category_combo"));
    act(&converter, "context-menu.popup");
    assert!(menu_of(&converter, &to_entry));
    act(&converter, "context-menu.copy");
    menu_closed(&converter);
    assert_eq!(clipboard_text(), "1234000");
    clipboard().set_text("12\n");
    act(&converter, "context-menu.paste");
    super::until("the paste", || converter.texts().1 == "12 ");
    assert_eq!(converter.texts(), pair("0.012", "12 "));
    for entry in [&from_entry, &to_entry] {
        for gesture in clicks(entry) {
            assert_eq!(gesture.button(), 3, "a secondary click");
            gesture.emit_by_name::<()>("pressed", &[&1_i32, &4.0_f64, &4.0_f64]);
            drained();
            assert!(menu_of(&converter, entry));
            menu_closed(&converter);
        }
    }
    window.destroy();
}

/// The context menu the converter shows, if any: the kit's, held by the
/// box around its entry, which presents it as it is allocated, as the kit
/// finds it (`atomos_desktop_kit::menu::shown`).
fn entry_menu(converter: &Converter) -> Option<gtk::PopoverMenu> {
    let (from_entry, to_entry) = entries(converter);
    [from_entry, to_entry]
        .iter()
        .filter_map(|entry| entry.parent().and_downcast::<gtk::Box>())
        .find_map(|host| atomos_desktop_kit::menu::shown(&host))
}

/// Whether the converter shows `entry`'s context menu: one open, pointing
/// into `entry`.
fn menu_of(converter: &Converter, entry: &gtk::TextView) -> bool {
    let Some(menu) = entry_menu(converter) else {
        return false;
    };
    let (_, at) = menu.pointing_to();
    let host = menu
        .parent()
        .unwrap_or_else(|| panic!("the menu has no host"));
    let bounds = entry
        .compute_bounds(&host)
        .unwrap_or_else(|| panic!("the entry is not in the menu's host"));
    let (x, y) = (f64::from(at.x()), f64::from(at.y()));
    menu.is_visible()
        && (f64::from(bounds.x())..f64::from(bounds.x() + bounds.width())).contains(&x)
        && (f64::from(bounds.y())..f64::from(bounds.y() + bounds.height())).contains(&y)
}

/// Closes the converter's open context menu and waits until its host
/// holds it no more.
fn menu_closed(converter: &Converter) {
    if let Some(menu) = entry_menu(converter) {
        menu.popdown();
        super::until("the context menu goes", || menu.parent().is_none());
    }
}

/// Pasting needs an edited entry; the window's paste reaches the
/// converter; a text that would make the entry longer than an expression is
/// refused, and said; a clipboard without text is said and changes
/// nothing, also from the context menu, which replaces the entry's text
/// only once a text has come; a pasted number's digit groups are read past.
pub(crate) fn paste_needs_an_entry() {
    let (window, converter) = converting("length", "meter", "centimeter");
    focus(&super::part::<gtk::DropDown>(&converter, "category_combo"));
    clipboard().set_text("42");
    converter.paste();
    drained();
    assert_eq!(converter.texts(), pair("0", "0"));
    let (from_entry, _) = entries(&converter);
    focus(&from_entry);
    converter.paste();
    super::until("the paste", || converter.texts().0 == "42");
    assert_eq!(converter.texts(), pair("42", "4200"));
    // Requirement: a paste is bounded with the entry's text by the
    // evaluation's input_characters, and its refusal said (archreview-r31
    // R31-10). Technique: boundary values. Oracle: Limits::interactive().
    let bound = atomos_calculator_model::budget::Limits::interactive().input_characters;
    clipboard().set_text(&"9".repeat(bound - 1));
    converter.paste();
    super::until("the refusal", || !status(&converter).is_empty());
    assert_eq!(
        converter.texts(),
        pair("42", "4200"),
        "a paste too long is refused"
    );
    assert_eq!(status(&converter), "The value to convert is too long");
    clipboard()
        .set_content(None::<&gtk::gdk::ContentProvider>)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    // An entry that holds a value again ends the converter's failure.
    from_entry.buffer().set_text("42");
    drained();
    assert_eq!(status(&converter), "");
    converter.paste();
    super::until("the clipboard's failure", || !status(&converter).is_empty());
    assert_eq!(status(&converter), "The clipboard holds no text to paste");
    assert_eq!(converter.texts(), pair("42", "4200"));
    from_entry.buffer().set_text("42");
    drained();
    assert_eq!(status(&converter), "");
    act(&converter, "context-menu.popup");
    act(&converter, "context-menu.paste");
    super::until("the menu's paste", || !status(&converter).is_empty());
    assert_eq!(status(&converter), "The clipboard holds no text to paste");
    assert_eq!(
        converter.texts(),
        pair("42", "4200"),
        "the menu's paste keeps the text"
    );
    menu_closed(&converter);
    focus(&from_entry);
    let buffer = from_entry.buffer();
    buffer.place_cursor(&buffer.end_iter());
    clipboard().set_text(&"9".repeat(bound - 2));
    converter.paste();
    super::until("the paste at the bound", || {
        converter.texts().0.chars().count() == bound
    });
    buffer.set_text("42");
    drained();
    assert_eq!(converter.texts(), pair("42", "4200"));
    clipboard().set_text("7");
    WidgetExt::activate_action(&window, "win.paste", None)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    super::until("the second paste", || converter.texts().0 != "42");
    assert_eq!(converter.texts(), pair("427", "42700"));
    // A lone zero the paste replaces is no character kept (the fix
    // round's self-review): a paste of the bound into a cleared entry.
    press(&window, "cal.clear", None);
    assert_eq!(converter.texts().0, "0");
    clipboard().set_text(&"9".repeat(bound));
    converter.paste();
    super::until("the paste of the bound", || {
        converter.texts().0.chars().count() == bound
    });
    assert_eq!(status(&converter), "");
    let separated = grouped(&window, &["1", "000"]);
    press(&window, "cal.clear", None);
    clipboard().set_text(&separated);
    converter.paste();
    super::until("the third paste", || converter.texts().0 != "0");
    assert_eq!(converter.texts(), pair(&separated, "100000"));
    window.destroy();
}

/// A failure of the converter is said in the view that caused it: on the
/// converter's own status line, an accessible status, never on the
/// display's, which the Conversion view hides; leaving the view ends it.
pub(crate) fn failures_stay_in_their_view() {
    // Requirement: a converter's failure is seen where it happened and
    // cleared when that view is left, and one that comes while the view is
    // left is not said (archreview-r31 R31-10; the coordinator's ruling on
    // the quietfailures review's finding 1). Technique: state transition --
    // failed, view left, failed while hidden, view entered again -- with no
    // entry focused, so that no focus change ends the failure in the
    // handler's place. Oracle: what is mapped on the screen and the line's
    // accessible role.
    let (window, converter) = converting("length", "kilometer", "meter");
    let line = super::part::<gtk::Label>(&converter, "status");
    assert!(!line.is_visible(), "no failure, no line");
    let (from_entry, _) = entries(&converter);
    focus(&from_entry);
    entered(&window, "x");
    assert!(line.is_mapped(), "the converter's line is on the screen");
    assert_eq!(line.accessible_role(), gtk::AccessibleRole::Status);
    assert_eq!(status(&converter), NOT_A_NUMBER);
    assert!(!on(&window).display().is_mapped());
    assert_eq!(on(&window).equation().status(), "");
    focus(&super::part::<gtk::DropDown>(&converter, "category_combo"));
    assert_eq!(status(&converter), "");
    from_entry.buffer().set_text("x");
    drained();
    assert_eq!(status(&converter), NOT_A_NUMBER);
    window.set_view(View::Basic);
    drained();
    assert!(!line.is_visible(), "leaving the view ended the failure");
    assert!(on(&window).display().is_mapped());
    assert_eq!(
        on(&window).equation().status(),
        "",
        "the display does not say the converter's failure"
    );
    from_entry.buffer().set_text("y");
    drained();
    assert!(!line.is_visible(), "a failure while hidden is not said");
    window.set_view(View::Conversion);
    drained();
    assert_eq!(status(&converter), "");
    window.destroy();
}

/// The listeners hear of a category, a unit and a focus changed.
pub(crate) fn listeners() {
    let (window, converter) = converting("length", "meter", "centimeter");
    let heard = Rc::new(Cell::new(0_u32));
    let counter = Rc::clone(&heard);
    converter.connect_changed(move || counter.set(counter.get() + 1));
    let count = |what: &str, change: &dyn Fn()| {
        let before = heard.get();
        change();
        drained();
        assert!(heard.get() > before, "{what} was not heard");
    };
    count("a category", &|| converter.set_category("area"));
    count("a source unit", &|| {
        choose(&converter, "from_combo", "acre");
    });
    count("a target unit", &|| {
        choose(&converter, "to_combo", "square-mile");
    });
    count("a focus", &|| focus(&entries(&converter).1));
    window.destroy();
}

/// A converter not attached to an equation writes nothing, converts
/// nothing and has no category to choose; its first entry takes what is
/// typed.
pub(crate) fn never_attached() {
    let converter: Converter = glib::Object::new();
    assert_eq!(converter.category(), "");
    assert_eq!(converter.focus_unit(), "");
    converter.swap_units();
    assert_eq!(converter.texts(), pair("", ""));
    converter.clear();
    assert_eq!(converter.texts(), pair("0", ""));
    converter.insert_numeric_point();
    assert_eq!(converter.texts(), pair("0.", ""));
    converter.set_category("length");
    assert_eq!(converter.category(), "");
    // Requirement: a converter without an equation to read in takes a
    // focus move and a paste that finds no text, changes neither entry for
    // them and says the paste's failure on its own line (archreview-r31
    // R31-10). Technique: state transition of an unattached converter.
    // Oracle: its texts as they were, and its status line.
    let window = gtk::Window::new();
    window.set_child(Some(&converter));
    window.present();
    let (from_entry, to_entry) = entries(&converter);
    focus(&from_entry);
    clipboard()
        .set_content(None::<&gtk::gdk::ContentProvider>)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    converter.paste();
    super::until("the clipboard's failure", || !status(&converter).is_empty());
    assert_eq!(status(&converter), "The clipboard holds no text to paste");
    focus(&to_entry);
    assert_eq!(converter.texts(), pair("0.", ""));
    window.destroy();
}
