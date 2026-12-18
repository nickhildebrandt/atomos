// SPDX-License-Identifier: GPL-3.0-or-later

//! Every message the program's own code shows, untranslated, as GNOME
//! Calculator 51.1 wrote it (`src/*.vala`, `src/ui/math-shortcuts.blp`) or as
//! the port adds it, and the one way a message is translated: looked up in
//! the program's domain, then filled.
//!
//! A message is the engine's [`Message`]: its context, its identifier and
//! its plural form, so that the program's messages and the engine's are
//! looked up, listed and held to the translation template alike. The
//! messages of the interface definitions are in `data/ui/`, and the
//! engine's in its own listing ([`atomos_calculator_model::text::messages`]).
//!
//! Every placeholder is upstream's `printf` style (`%s`, `%d`), which
//! [`atomos_gettext::filled`] fills, the desktop's one way; a message with a
//! placeholder says to its translator what the placeholder stands for
//! ([`note`]).

use atomos_calculator_model::text::{Message, Text};
use atomos_desktop_kit::translation;

/// The program's translation domain.
pub const DOMAIN: &str = "atomos-calculator";

/// The context of the shortcuts dialog's titles, as upstream gives them.
const SHORTCUTS: &str = "shortcuts dialog";

/// The program's name.
pub const CALCULATOR: Message = Message::new("Calculator");
/// The program's sentence, its desktop entry's comment.
pub const SUMMARY: Message =
    Message::new("Perform arithmetic, scientific or financial calculations");

/// The mode `basic`, on the mode button.
pub const BASIC: Message = Message::new("Basic");
/// The mode `advanced`.
pub const ADVANCED: Message = Message::new("Advanced");
/// The mode `financial`.
pub const FINANCIAL: Message = Message::new("Financial");
/// The mode `programming`.
pub const PROGRAMMING: Message = Message::new("Programming");
/// The mode `keyboard`.
pub const KEYBOARD: Message = Message::new("Keyboard");
/// The mode `conversion`.
pub const CONVERSION: Message = Message::new("Conversion");

/// The option `--mode`.
pub const OPTION_MODE: Message = Message::new(
    "Start in given mode (basic, advanced, financial, programming, keyboard, conversion)",
);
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

/// The heading of the question before closing every window.
pub const CLOSE_ALL: Message = Message::new("Close All?");
/// The question before closing every window.
pub const CLOSE_ALL_QUESTION: Message =
    Message::new("Are you sure you want to close all open windows?");
/// Keeping the windows open.
pub const CANCEL: Message = Message::new("_Cancel");
/// Closing every window.
pub const CLOSE_ALL_RESPONSE: Message = Message::new("Close _All");
/// The toast where the manual could not be opened (new in the port:
/// upstream warned only on its standard error).
pub const MANUAL_UNOPENED: Message = Message::new("The manual could not be opened");

/// The status where a calculation's thread failed (new in the port:
/// upstream had no such thread).
pub const CALCULATION_FAILED: Message = Message::new("The calculation failed");
/// The toast where the saved variables could not be read and their file
/// was renamed, `%s` its new name (new in the port: upstream wrote over
/// it).
pub const VARIABLES_SET_ASIDE: Message =
    Message::new("Saved variables could not be read and were kept as \u{201c}%s\u{201d}");
/// The toast where the saved functions could not be read and their file
/// was renamed, `%s` its new name.
pub const FUNCTIONS_SET_ASIDE: Message =
    Message::new("Saved functions could not be read and were kept as \u{201c}%s\u{201d}");
/// The toast where the saved variables could neither be read nor renamed,
/// and are never written over.
pub const VARIABLES_REFUSED: Message =
    Message::new("Saved variables could not be read, and changes to them will not be saved");
/// The toast where the saved functions could neither be read nor renamed.
pub const FUNCTIONS_REFUSED: Message =
    Message::new("Saved functions could not be read, and changes to them will not be saved");
/// The toast where the variables could not be written (new in the port:
/// upstream said nothing).
pub const VARIABLES_UNSAVED: Message = Message::new("Variables could not be saved");
/// The toast where the functions could not be written.
pub const FUNCTIONS_UNSAVED: Message = Message::new("Functions could not be saved");

/// What the converter shows where an entry is no number.
pub const ERROR: Message = Message::new("Error");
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
/// Closing the window.
pub const SHORTCUT_CLOSE_WINDOW: Message = Message::in_context(SHORTCUTS, "Close Current Window");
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
/// Clearing the history.
pub const SHORTCUT_CLEAR_HISTORY: Message = Message::in_context(SHORTCUTS, "Clear History");
/// The section of the modes.
pub const SECTION_MODES: Message = Message::in_context(SHORTCUTS, "Switching Modes");
/// The basic mode.
pub const SHORTCUT_BASIC: Message = Message::in_context(SHORTCUTS, "Switch to Basic Mode");
/// The advanced mode.
pub const SHORTCUT_ADVANCED: Message = Message::in_context(SHORTCUTS, "Switch to Advanced Mode");
/// The financial mode.
pub const SHORTCUT_FINANCIAL: Message = Message::in_context(SHORTCUTS, "Switch to Financial Mode");
/// The programming mode.
pub const SHORTCUT_PROGRAMMING: Message =
    Message::in_context(SHORTCUTS, "Switch to Programming Mode");
/// The keyboard mode.
pub const SHORTCUT_KEYBOARD: Message = Message::in_context(SHORTCUTS, "Switch to Keyboard Mode");
/// The conversion mode.
pub const SHORTCUT_CONVERSION: Message =
    Message::in_context(SHORTCUTS, "Switch to Conversion Mode");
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
/// `\u{3c4}`.
pub const SHORTCUT_TAU: Message = Message::in_context(SHORTCUTS, "Tau (\u{3c4})");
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

/// Every message of this module, for the translation template.
#[must_use]
pub fn all() -> Vec<Message> {
    vec![
        CALCULATOR,
        SUMMARY,
        BASIC,
        ADVANCED,
        FINANCIAL,
        PROGRAMMING,
        KEYBOARD,
        CONVERSION,
        OPTION_MODE,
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
        CLOSE_ALL,
        CLOSE_ALL_QUESTION,
        CANCEL,
        CLOSE_ALL_RESPONSE,
        MANUAL_UNOPENED,
        CALCULATION_FAILED,
        VARIABLES_SET_ASIDE,
        FUNCTIONS_SET_ASIDE,
        VARIABLES_REFUSED,
        FUNCTIONS_REFUSED,
        VARIABLES_UNSAVED,
        FUNCTIONS_UNSAVED,
        ERROR,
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
        SECTION_GENERAL,
        SHORTCUT_NEW_WINDOW,
        SHORTCUT_CLOSE_WINDOW,
        SHORTCUT_QUIT,
        SHORTCUT_HELP,
        SHORTCUT_MENU,
        SHORTCUT_PREFERENCES,
        SHORTCUT_SHORTCUTS,
        SHORTCUT_CLEAR_HISTORY,
        SECTION_MODES,
        SHORTCUT_BASIC,
        SHORTCUT_ADVANCED,
        SHORTCUT_FINANCIAL,
        SHORTCUT_PROGRAMMING,
        SHORTCUT_KEYBOARD,
        SHORTCUT_CONVERSION,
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
        SHORTCUT_TAU,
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
    ]
}

/// A message without arguments, in the user's language.
#[must_use]
pub fn translated(message: Message) -> String {
    text(&message.text())
}

/// A message in the user's language, its placeholders filled: looked up by
/// its context, or by its count where it is a plural, in the program's
/// domain.
#[must_use]
pub fn text(text: &Text) -> String {
    let message = text.message;
    let template = match (message.context, message.plural) {
        (Some(context), _) => translation::in_context(DOMAIN, context, message.identifier),
        (None, Some(plural)) => {
            translation::plural(DOMAIN, message.identifier, plural, text.count.unwrap_or(1))
        }
        (None, None) => translation::text(DOMAIN, message.identifier),
    };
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
        VARIABLES_SET_ASIDE | FUNCTIONS_SET_ASIDE => Some(
            "Translators: %s is the name of the file the unreadable names are kept in, such as variables.unreadable.",
        ),
        _ => None,
    }
}
