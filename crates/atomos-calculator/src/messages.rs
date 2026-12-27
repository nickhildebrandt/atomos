// SPDX-License-Identifier: GPL-3.0-or-later

//! Every message the program's own code shows, untranslated, as GNOME
//! Calculator 51.1 wrote it (`src/*.vala`, `src/ui/math-shortcuts.blp`) or as
//! the port adds it, and the one way a message is translated: looked up in
//! the program's domain, then filled.
//!
//! A message is the desktop's one [`Message`] (CONTRIBUTING §5d rule 28):
//! its context, its identifier and its plural form, so that the program's,
//! the engine's and the kit's messages are looked up, listed and held to the
//! translation template alike. The messages of the interface definitions
//! are in `data/ui/`, and the engine's in its own listing
//! ([`atomos_calculator_model::text::messages`]).
//!
//! Every placeholder is upstream's `printf` style (`%s`, `%d`), which
//! [`atomos_gettext::filled`] fills, the desktop's one way; a message with a
//! placeholder says to its translator what the placeholder stands for
//! ([`note`]).

use atomos_calculator_model::form::Form;
use atomos_calculator_model::text::Text;
use atomos_desktop_kit::translation;
use atomos_gettext::Message;

/// The program's translation domain.
pub const DOMAIN: &str = "atomos-calculator";

/// The context of the shortcuts dialog's titles, as upstream gives them.
const SHORTCUTS: &str = "shortcuts dialog";

/// The program's name.
pub const CALCULATOR: Message = Message::new("Calculator");
/// The primary menu's item that shows the about dialog, as upstream's.
pub const ABOUT: Message = Message::new("A_bout Calculator");
/// The program's sentence, its desktop entry's comment.
pub const SUMMARY: Message =
    Message::new("Perform arithmetic, scientific or financial calculations");

/// The view `basic`, on the view picker and its button: upstream's mode.
pub const BASIC: Message = Message::new("Basic");
/// The view `scientific` (new in the port: upstream's mode Advanced, named
/// as calculators name it).
pub const SCIENTIFIC: Message = Message::new("Scientific");
/// The view `programming`.
pub const PROGRAMMING: Message = Message::new("Programming");
/// The view `financial`.
pub const FINANCIAL: Message = Message::new("Financial");
/// The view `conversion`.
pub const CONVERSION: Message = Message::new("Conversion");
/// What the view `basic` is for, under its name in the picker (new in the
/// port, as each description below).
pub const BASIC_DESCRIPTION: Message = Message::new("Arithmetic and percentages");
/// What the view `scientific` is for.
pub const SCIENTIFIC_DESCRIPTION: Message =
    Message::new("Functions, powers, logarithms and complex numbers");
/// What the view `programming` is for.
pub const PROGRAMMING_DESCRIPTION: Message =
    Message::new("Bases, bitwise operations and word sizes");
/// What the view `financial` is for.
pub const FINANCIAL_DESCRIPTION: Message = Message::new("Interest, depreciation and payments");
/// What the view `conversion` is for.
pub const CONVERSION_DESCRIPTION: Message =
    Message::new("Units of length, area, mass, time and more");
/// A tab's title, `%d` its number in the window (new in the port: upstream
/// had no tabs).
pub const WORKSHEET: Message = Message::new("Worksheet %d");

/// The option `--view` (new in the port: upstream's `--mode`, its words
/// the views').
pub const OPTION_VIEW: Message =
    Message::new("Start in given view (basic, scientific, programming, financial, conversion)");
/// The option `--solve`.
pub const OPTION_SOLVE: Message = Message::new("Solve given equation");
/// The option `--equation`.
pub const OPTION_EQUATION: Message = Message::new("Start with given equation");
/// The option `--version`.
pub const OPTION_VERSION: Message = Message::new("Show release version");

/// The angle key's tooltip, `%s` the unit.
pub const ANGLE_UNIT: Message = Message::new("Angle Unit: %s");
/// The unit radians.
pub const RADIANS: Message = Message::new("Radians");
/// The unit degrees.
pub const DEGREES: Message = Message::new("Degrees");
/// The unit gradians.
pub const GRADIANS: Message = Message::new("Gradians");

/// The base 2, on the base key.
pub const BINARY: Message = Message::new("Binary");
/// The base 8.
pub const OCTAL: Message = Message::new("Octal");
/// The base 10.
pub const DECIMAL: Message = Message::new("Decimal");
/// The base 16.
pub const HEXADECIMAL: Message = Message::new("Hexadecimal");
/// The word size key, `%d` the bits.
pub const WORD_SIZE: Message = Message::counted("%d-bit", "%d-bit");
/// A bit's toggle, as a screen reader names it (new in the port: upstream's
/// toggles were named "0" and "1"), `%d` the bit's place.
pub const BIT: Message = Message::new("Bit %d");

/// The status where a calculation's thread failed (new in the port:
/// upstream had no such thread).
pub const CALCULATION_FAILED: Message = Message::new("The calculation failed");
/// The toast where the windows of the last session could not be read and
/// their file was renamed, `%s` its new name (new in the port: upstream
/// kept no session).
pub const SESSION_SET_ASIDE: Message = Message::new(
    "The windows of the last session could not be read and were kept as \u{201c}%s\u{201d}",
);
/// The toast where the windows of the last session could neither be read
/// nor renamed, and are never written over.
pub const SESSION_REFUSED: Message = Message::new(
    "The windows of the last session could not be read, and these windows will not be kept",
);
/// The toast where the windows could not be written.
pub const SESSION_UNSAVED: Message = Message::new("The windows could not be kept");
/// The toast where a tab is not opened, as the windows hold as many as a
/// session keeps, `%s` that number (new in the port: upstream had no
/// tabs).
pub const TABS_TOO_MANY: Message =
    Message::new("The windows hold at most %s tabs: close one first");

/// The status where a paste finds no text on the clipboard (new in the
/// port: upstream pasted nothing and said nothing).
pub const CLIPBOARD_WITHOUT_TEXT: Message = Message::new("The clipboard holds no text to paste");
/// A custom function's or variable's edit button.
pub const EDIT: Message = Message::new("Edit");
/// A custom function's or variable's delete button.
pub const DELETE: Message = Message::new("Delete");

/// A function named as a variable or constant.
pub const FUNCTION_NAMED_AS_VARIABLE: Message =
    Message::new("Can not use defined variable or constant names");
/// A function named as a built-in function or operator.
pub const FUNCTION_NAMED_AS_BUILT_IN: Message =
    Message::new("Can not use built-in function or operator names");
/// A function name that starts with a digit.
pub const FUNCTION_NAME_DIGIT: Message = Message::new("Function name can not start with a digit");
/// A function name of other characters.
pub const FUNCTION_NAME_CHARACTERS: Message =
    Message::new("Function name can only contain digits, letters and underscores");
/// A variable named as a function or operator.
pub const VARIABLE_NAMED_AS_FUNCTION: Message =
    Message::new("Can not use defined function or operator names");
/// A variable named as a built-in variable or constant.
pub const VARIABLE_NAMED_AS_BUILT_IN: Message =
    Message::new("Can not use built-in variable or constant names");
/// A variable name that starts with a digit.
pub const VARIABLE_NAME_DIGIT: Message = Message::new("Variable name can not start with a digit");
/// A variable name of other characters.
pub const VARIABLE_NAME_CHARACTERS: Message =
    Message::new("Variable name can only contain digits, letters and underscores");

/// The completion of functions.
pub const DEFINED_FUNCTIONS: Message = Message::new("Defined Functions");
/// The completion of keywords.
pub const BUILT_IN_KEYWORDS: Message = Message::new("Built-in Keywords");
/// The completion of variables.
pub const DEFINED_VARIABLES: Message = Message::new("Defined Variables");
/// The conversion keyword `in`, as the language writes it.
pub const IN: Message = Message::new("in");
/// The conversion keyword `to`, as the language writes it.
pub const TO: Message = Message::new("to");

/// The shortcuts dialog's section of general keys.
pub const SECTION_GENERAL: Message = Message::in_context(SHORTCUTS, "General");
/// Opening a window.
pub const SHORTCUT_NEW_WINDOW: Message = Message::in_context(SHORTCUTS, "Open a New Window");
/// Closing the tab, and the window with its last (the rulebook, R7.1).
pub const SHORTCUT_CLOSE_TAB: Message = Message::in_context(SHORTCUTS, "Close Current Tab");
/// Opening a tab (new in the port, as every key of the tabs).
pub const SHORTCUT_NEW_TAB: Message = Message::in_context(SHORTCUTS, "Open a New Tab");
/// Opening the tab closed last again.
pub const SHORTCUT_REOPEN_TAB: Message = Message::in_context(SHORTCUTS, "Reopen the Closed Tab");
/// Selecting the next tab.
pub const SHORTCUT_NEXT_TAB: Message = Message::in_context(SHORTCUTS, "Switch to the Next Tab");
/// Selecting the previous tab.
pub const SHORTCUT_PREVIOUS_TAB: Message =
    Message::in_context(SHORTCUTS, "Switch to the Previous Tab");
/// Quitting.
pub const SHORTCUT_QUIT: Message = Message::in_context(SHORTCUTS, "Quit the Application");
/// The manual.
pub const SHORTCUT_HELP: Message = Message::in_context(SHORTCUTS, "Show Help");
/// The main menu.
pub const SHORTCUT_MENU: Message = Message::in_context(SHORTCUTS, "Open Menu");
/// The preferences.
pub const SHORTCUT_PREFERENCES: Message = Message::in_context(SHORTCUTS, "Show Preferences");
/// This dialog.
pub const SHORTCUT_SHORTCUTS: Message = Message::in_context(SHORTCUTS, "Keyboard Shortcuts");
/// Showing or hiding the history pane (new in the port: upstream's
/// history was the tape above the display, always shown).
pub const SHORTCUT_HISTORY: Message = Message::in_context(SHORTCUTS, "Show History");
/// Clearing the history.
pub const SHORTCUT_CLEAR_HISTORY: Message = Message::in_context(SHORTCUTS, "Clear History");
/// The section of the views (new in the port, as the views' keys: upstream
/// switched modes).
pub const SECTION_VIEWS: Message = Message::in_context(SHORTCUTS, "Switching Views");
/// The Basic view.
pub const SHORTCUT_BASIC: Message = Message::in_context(SHORTCUTS, "Switch to Basic View");
/// The Scientific view.
pub const SHORTCUT_SCIENTIFIC_VIEW: Message =
    Message::in_context(SHORTCUTS, "Switch to Scientific View");
/// The Programming view.
pub const SHORTCUT_PROGRAMMING: Message =
    Message::in_context(SHORTCUTS, "Switch to Programming View");
/// The Financial view.
pub const SHORTCUT_FINANCIAL: Message = Message::in_context(SHORTCUTS, "Switch to Financial View");
/// The Conversion view.
pub const SHORTCUT_CONVERSION: Message =
    Message::in_context(SHORTCUTS, "Switch to Conversion View");
/// Showing or hiding the keys: upstream's keyboard mode.
pub const SHORTCUT_KEYPAD: Message = Message::in_context(SHORTCUTS, "Show or Hide the Keypad");
/// The section of the programming mode.
pub const SECTION_PROGRAMMING: Message = Message::in_context(SHORTCUTS, "Programming Mode");
/// Base 2.
pub const SHORTCUT_BINARY: Message = Message::in_context(SHORTCUTS, "Switch to Binary");
/// Base 8.
pub const SHORTCUT_OCTAL: Message = Message::in_context(SHORTCUTS, "Switch to Octal");
/// Base 10.
pub const SHORTCUT_DECIMAL: Message = Message::in_context(SHORTCUTS, "Switch to Decimal");
/// Base 16.
pub const SHORTCUT_HEXADECIMAL: Message = Message::in_context(SHORTCUTS, "Switch to Hexadecimal");
/// The section of typing.
pub const SECTION_ENTRY: Message = Message::in_context(SHORTCUTS, "Keyboard Entry");
/// `\u{d7}`.
pub const SHORTCUT_MULTIPLY: Message = Message::in_context(SHORTCUTS, "Multiply (\u{d7})");
/// `\u{f7}`.
pub const SHORTCUT_DIVIDE: Message = Message::in_context(SHORTCUTS, "Divide (\u{f7})");
/// `\u{b2}`.
pub const SHORTCUT_SQUARE: Message = Message::in_context(SHORTCUTS, "Square (\u{b2})");
/// `\u{221a}`.
pub const SHORTCUT_SQUARE_ROOT: Message = Message::in_context(SHORTCUTS, "Square Root (\u{221a})");
/// `\u{207b}\u{b9}`.
pub const SHORTCUT_INVERSE: Message = Message::in_context(SHORTCUTS, "Inverse (\u{207b}\u{b9})");
/// `\u{3c0}`.
pub const SHORTCUT_PI: Message = Message::in_context(SHORTCUTS, "Pi (\u{3c0})");
/// `\u{b0}`.
pub const SHORTCUT_DEGREE: Message = Message::in_context(SHORTCUTS, "Degree (\u{b0})");
/// `\u{230a}\u{230b}`.
pub const SHORTCUT_FLOOR: Message = Message::in_context(SHORTCUTS, "Floor (\u{230a}\u{230b})");
/// `\u{2308}\u{2309}`.
pub const SHORTCUT_CEILING: Message = Message::in_context(SHORTCUTS, "Ceiling (\u{2308}\u{2309})");
/// `\u{d7}10`.
pub const SHORTCUT_SCIENTIFIC: Message =
    Message::in_context(SHORTCUTS, "Enter Numbers in Scientific Format");
/// Subscript digits.
pub const SHORTCUT_SUBSCRIPT: Message = Message::in_context(SHORTCUTS, "Enter Subscript Numbers");
/// Superscript digits.
pub const SHORTCUT_SUPERSCRIPT: Message =
    Message::in_context(SHORTCUTS, "Enter Superscript Numbers");
/// `\u{207b}`.
pub const SHORTCUT_SUPERSCRIPT_MINUS: Message =
    Message::in_context(SHORTCUTS, "Enter Superscript Minus Sign");
/// The section of the equation.
pub const SECTION_EQUATION: Message = Message::in_context(SHORTCUTS, "Equation");
/// Copying.
pub const SHORTCUT_COPY: Message = Message::in_context(SHORTCUTS, "Copy");
/// Pasting.
pub const SHORTCUT_PASTE: Message = Message::in_context(SHORTCUTS, "Paste");
/// Undoing.
pub const SHORTCUT_UNDO: Message = Message::in_context(SHORTCUTS, "Undo");
/// Redoing.
pub const SHORTCUT_REDO: Message = Message::in_context(SHORTCUTS, "Redo");
/// The history's previous equation.
pub const SHORTCUT_PREVIOUS: Message = Message::in_context(SHORTCUTS, "Previous Equation");
/// The history's next equation.
pub const SHORTCUT_NEXT: Message = Message::in_context(SHORTCUTS, "Next Equation");
/// Clearing the display.
pub const SHORTCUT_CLEAR: Message = Message::in_context(SHORTCUTS, "Clear Display");
/// Factorising.
pub const SHORTCUT_FACTORISE: Message = Message::in_context(SHORTCUTS, "Factorize");
/// Switching the result between a decimal and fractions (new in the port,
/// Q-601, as every message below).
pub const SHORTCUT_SWITCH_FORM: Message =
    Message::in_context(SHORTCUTS, "Show Result as Fraction or Decimal");

/// The switch of the result's form, where it shows the decimal next.
pub const SHOW_AS_DECIMAL: Message = Message::new("Show as Decimal");
/// The switch of the result's form, where it shows the improper fraction
/// next.
pub const SHOW_AS_FRACTION: Message = Message::new("Show as Fraction");
/// The switch of the result's form, where it shows the mixed number next.
pub const SHOW_AS_MIXED_NUMBER: Message = Message::new("Show as Mixed Number");
/// The switch's label where it shows the result as a recurring decimal,
/// its period overlined.
pub const SHOW_AS_RECURRING_DECIMAL: Message = Message::new("Show as Recurring Decimal");

/// What switching the result shows it as, when the next form is `form`:
/// the switch's tooltip and accessible name, translated.
#[must_use]
pub fn switch_label(form: Form) -> String {
    translated(match form {
        // The switch never goes to a continued fraction, which only a
        // function asks for: from one it goes on to the decimal.
        Form::Decimal | Form::ContinuedFraction => SHOW_AS_DECIMAL,
        Form::RecurringDecimal => SHOW_AS_RECURRING_DECIMAL,
        Form::ImproperFraction => SHOW_AS_FRACTION,
        Form::MixedNumber => SHOW_AS_MIXED_NUMBER,
    })
}

/// Every message of this module, for the translation template.
#[must_use]
pub fn all() -> Vec<Message> {
    let mut messages = vec![
        CALCULATOR,
        ABOUT,
        SUMMARY,
        BASIC,
        SCIENTIFIC,
        PROGRAMMING,
        FINANCIAL,
        CONVERSION,
        BASIC_DESCRIPTION,
        SCIENTIFIC_DESCRIPTION,
        PROGRAMMING_DESCRIPTION,
        FINANCIAL_DESCRIPTION,
        CONVERSION_DESCRIPTION,
        WORKSHEET,
        OPTION_VIEW,
        OPTION_SOLVE,
        OPTION_EQUATION,
        OPTION_VERSION,
        ANGLE_UNIT,
        RADIANS,
        DEGREES,
        GRADIANS,
        BINARY,
        OCTAL,
        DECIMAL,
        HEXADECIMAL,
        WORD_SIZE,
        BIT,
        CALCULATION_FAILED,
        SESSION_SET_ASIDE,
        SESSION_REFUSED,
        SESSION_UNSAVED,
        TABS_TOO_MANY,
        CLIPBOARD_WITHOUT_TEXT,
        EDIT,
        DELETE,
        FUNCTION_NAMED_AS_VARIABLE,
        FUNCTION_NAMED_AS_BUILT_IN,
        FUNCTION_NAME_DIGIT,
        FUNCTION_NAME_CHARACTERS,
        VARIABLE_NAMED_AS_FUNCTION,
        VARIABLE_NAMED_AS_BUILT_IN,
        VARIABLE_NAME_DIGIT,
        VARIABLE_NAME_CHARACTERS,
        DEFINED_FUNCTIONS,
        BUILT_IN_KEYWORDS,
        DEFINED_VARIABLES,
        IN,
        TO,
    ];
    messages.extend(shortcut_messages());
    messages.extend([
        SHOW_AS_DECIMAL,
        SHOW_AS_RECURRING_DECIMAL,
        SHOW_AS_FRACTION,
        SHOW_AS_MIXED_NUMBER,
    ]);
    messages
}

/// The messages of the keyboard shortcuts dialog: its sections and its rows.
fn shortcut_messages() -> [Message; 50] {
    [
        SECTION_GENERAL,
        SHORTCUT_NEW_WINDOW,
        SHORTCUT_NEW_TAB,
        SHORTCUT_CLOSE_TAB,
        SHORTCUT_REOPEN_TAB,
        SHORTCUT_NEXT_TAB,
        SHORTCUT_PREVIOUS_TAB,
        SHORTCUT_QUIT,
        SHORTCUT_HELP,
        SHORTCUT_MENU,
        SHORTCUT_PREFERENCES,
        SHORTCUT_SHORTCUTS,
        SHORTCUT_HISTORY,
        SHORTCUT_CLEAR_HISTORY,
        SECTION_VIEWS,
        SHORTCUT_BASIC,
        SHORTCUT_SCIENTIFIC_VIEW,
        SHORTCUT_PROGRAMMING,
        SHORTCUT_FINANCIAL,
        SHORTCUT_CONVERSION,
        SHORTCUT_KEYPAD,
        SECTION_PROGRAMMING,
        SHORTCUT_BINARY,
        SHORTCUT_OCTAL,
        SHORTCUT_DECIMAL,
        SHORTCUT_HEXADECIMAL,
        SECTION_ENTRY,
        SHORTCUT_MULTIPLY,
        SHORTCUT_DIVIDE,
        SHORTCUT_SQUARE,
        SHORTCUT_SQUARE_ROOT,
        SHORTCUT_INVERSE,
        SHORTCUT_PI,
        SHORTCUT_DEGREE,
        SHORTCUT_FLOOR,
        SHORTCUT_CEILING,
        SHORTCUT_SCIENTIFIC,
        SHORTCUT_SUBSCRIPT,
        SHORTCUT_SUPERSCRIPT,
        SHORTCUT_SUPERSCRIPT_MINUS,
        SECTION_EQUATION,
        SHORTCUT_COPY,
        SHORTCUT_PASTE,
        SHORTCUT_UNDO,
        SHORTCUT_REDO,
        SHORTCUT_PREVIOUS,
        SHORTCUT_NEXT,
        SHORTCUT_CLEAR,
        SHORTCUT_FACTORISE,
        SHORTCUT_SWITCH_FORM,
    ]
}

/// A message without arguments, in the user's language.
#[must_use]
pub fn translated(message: Message) -> String {
    translation::message(DOMAIN, &message)
}

/// A message in the user's language, its placeholders filled: looked up by
/// its context, and by its count where it is a plural, in the program's
/// domain.
#[must_use]
pub fn text(text: &Text) -> String {
    let template = translation::counted(DOMAIN, &text.message, text.count.unwrap_or(1));
    atomos_gettext::filled(&template, &text.arguments)
}

/// What a message's placeholders stand for, said to its translator in the
/// template, for the messages that have any.
#[must_use]
pub fn note(message: Message) -> Option<&'static str> {
    match message {
        ANGLE_UNIT => Some("Translators: %s is the name of the angle unit, such as Degrees."),
        WORD_SIZE => Some("Translators: %d is the number of bits in a word, such as 64."),
        BIT => Some("Translators: %d is the place of the bit in the word, from 0 to 63."),
        SESSION_SET_ASIDE => Some(
            "Translators: %s is the name of the file the unreadable windows are kept in, such as windows.unreadable.",
        ),
        WORKSHEET => Some("Translators: %d is the number of the tab in its window, such as 2."),
        TABS_TOO_MANY => Some("Translators: %s is the most tabs the windows hold, such as 256."),
        _ => None,
    }
}
