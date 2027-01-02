// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `crates/common/src/lib.rs`; the Apple exception of the
//! console check cut and the help sections cut (the Shell's help is its
//! commands' pages, compiled in), its calls of the system made through std
//! and atomos's shared parts, the brace separators' positions counted in the
//! result and the escape for double quotes made in one pass (faults fish has
//! too), its items documented and named by atomos's rules, its errors'
//! `Result`s written with both parameters, an unknown escape style a typed
//! error, its write retries parted from their call for their tests, its
//! `unwrap`s made constructions that cannot fail, the sorted-table check's
//! comparison a `const fn`, its scoped values given a `Debug`, the Shell's
//! property-test helper named at its root from a module of atomos's own,
//! and its tests named as the sentences they prove.
//!
//! The Shell's common ground: escaping and unescaping its text in the styles
//! `string escape` names, the scoped restoring of a value, and the few calls
//! on the terminal and on descriptors every part of it makes.
//!
//! ```
//! use atomos_aosh_common::{
//!     EscapeStringStyle, UnescapeStringStyle, escape, escape_string, unescape_string,
//! };
//! use atomos_aosh_widestring::L;
//!
//! assert_eq!(escape(L!("two words")), "'two words'");
//! let name = escape_string(L!("a1 b2"), EscapeStringStyle::Var);
//! assert_eq!(name, "a1_20_b2");
//! assert_eq!(
//!     unescape_string(&name, UnescapeStringStyle::Var).as_deref(),
//!     Some(L!("a1 b2"))
//! );
//! ```

use std::{
    cell::{Cell, RefCell},
    cmp, env,
    ffi::OsStr,
    fmt, fs,
    io::{self, IsTerminal, Read},
    ops::{Deref, DerefMut},
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, RawFd},
        unix::ffi::OsStrExt as _,
    },
    rc::Rc,
    sync::{
        Arc, LazyLock, OnceLock,
        atomic::{AtomicU32, Ordering},
    },
    time::{self, Duration},
};

use atomos_aosh_feature_flags::{FeatureFlag, feature_test};
use atomos_aosh_widestring::{
    ANY_CHAR, ANY_STRING, ANY_STRING_RECURSIVE, ASCII_MAX, BRACE_BEGIN, BRACE_END, BRACE_SEP,
    BRACE_SPACE, BYTE_MAX, HOME_DIRECTORY, INTERNAL_SEPARATOR, L, PROCESS_EXPAND_SELF,
    PROCESS_EXPAND_SELF_STR, SLICE_BEGIN, SLICE_END, UCS2_MAX, VARIABLE_EXPAND,
    VARIABLE_EXPAND_SINGLE, WExt as _, WString, bytes2wcstring, decode_byte_from_char,
    fish_reserved_codepoint, wcs2bytes, wstr,
};
use atomos_syscall::io::retry_on_intr;
use atomos_syscall_process::{
    Errno,
    process::{Pid, Signal, SignalAction, getpgrp, set_signal_action},
    termios::{tcgetpgrp, tcsetpgrp},
};
use nix::unistd;

pub use properties::property;

mod properties;

/// The name of this package, as Cargo gives it.
pub const PACKAGE_NAME: &str = env!("CARGO_PKG_NAME");

/// The ways [`escape_string`] escapes a text, the styles `string escape --style` names.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum EscapeStringStyle {
    /// For a script: what `eval` reads back as the text, with the options of the flags.
    Script(EscapeFlags),
    /// For a URL: each byte of the UTF-8 that a URL may not hold written as `%` and its hex.
    Url,
    /// For a variable's name: each byte that is no ASCII letter or digit written as `_`, its
    /// hex and `_`, and an underscore doubled.
    Var,
    /// For a PCRE2 regular expression: each character PCRE2 reserves preceded by a backslash.
    Regex,
}

impl Default for EscapeStringStyle {
    fn default() -> Self {
        Self::Script(EscapeFlags::default())
    }
}

/// A word that names no style of escaping: neither `script`, `var` and `url`, nor, for
/// escaping alone, `regex`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("Invalid escape style")]
pub struct UnknownStyle;

impl TryFrom<&wstr> for EscapeStringStyle {
    type Error = UnknownStyle;
    fn try_from(s: &wstr) -> Result<Self, Self::Error> {
        use EscapeStringStyle::{Regex, Url, Var};
        match s {
            s if s == "script" => Ok(Self::default()),
            s if s == "var" => Ok(Var),
            s if s == "url" => Ok(Url),
            s if s == "regex" => Ok(Regex),
            _ => Err(UnknownStyle),
        }
    }
}

/// Options for the [`escape_string()`] function. These are only applicable when the escape style is
/// [`EscapeStringStyle::Script`].
#[derive(Debug, Clone, Copy, PartialEq, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "five options of a script's escape that a caller sets each by its name and in any combination, no states of one machine"
)]
pub struct EscapeFlags {
    /// Do not escape special fish syntax characters like the semicolon. Only escape non-printable
    /// characters and backslashes.
    pub no_printables: bool,
    /// Do not try to use 'simplified' quoted escapes, and do not use empty quotes as the empty
    /// string.
    pub no_quoted: bool,
    /// Do not escape tildes.
    pub no_tilde: bool,
    /// Replace non-printable control characters with Unicode symbols.
    pub symbolic: bool,
    /// Escape commas.
    pub comma: bool,
}

/// The ways [`unescape_string`] reads a text back, the inverses of [`EscapeStringStyle`]'s
/// but `Regex`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum UnescapeStringStyle {
    /// A script's word, quotes and escapes read with the options of the flags.
    Script(UnescapeFlags),
    /// A URL's `%` and hex of each byte.
    Url,
    /// A variable's name's `_`, hex and `_` of each byte and its doubled underscores.
    Var,
}

impl Default for UnescapeStringStyle {
    fn default() -> Self {
        Self::Script(UnescapeFlags::default())
    }
}

impl TryFrom<&wstr> for UnescapeStringStyle {
    type Error = UnknownStyle;
    fn try_from(s: &wstr) -> Result<Self, Self::Error> {
        use UnescapeStringStyle::{Url, Var};
        match s {
            s if s == "script" => Ok(Self::default()),
            s if s == "var" => Ok(Var),
            s if s == "url" => Ok(Url),
            _ => Err(UnknownStyle),
        }
    }
}

/// Options for the `unescape_string` functions.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "four options of a script's unescape that a caller sets each by its name and in any combination, no states of one machine"
)]
pub struct UnescapeFlags {
    /// Escape special fish syntax characters like the semicolon.
    pub special: bool,
    /// Allow incomplete escape sequences.
    pub incomplete: bool,
    /// Don't handle backslash escapes.
    pub no_backslashes: bool,
    /// Begin unescaping inside a double-quoted string.
    pub initial_double_quotes: bool,
}

/// Replace special characters with backslash escape sequences. Newline is replaced with `\n`, etc.
#[must_use]
pub fn escape(s: &wstr) -> WString {
    escape_string(s, EscapeStringStyle::Script(EscapeFlags::default()))
}

/// Replace special characters with backslash escape sequences. Newline is replaced with `\n`, etc.
#[must_use]
pub fn escape_string(s: &wstr, style: EscapeStringStyle) -> WString {
    match style {
        EscapeStringStyle::Script(flags) => escape_string_script(s, flags),
        EscapeStringStyle::Url => escape_string_url(s),
        EscapeStringStyle::Var => escape_string_var(s),
        EscapeStringStyle::Regex => escape_string_pcre2(s),
    }
}

/// Escape a string in a fashion suitable for using in fish script.
#[expect(
    clippy::too_many_lines,
    reason = "one pass over the characters, each class an arm of one match that shares the pass's counts of quotes and dollars; fish's own"
)]
fn escape_string_script(input: &wstr, flags: EscapeFlags) -> WString {
    let escape_printables = !flags.no_printables;
    let escape_comma = flags.comma;
    let no_quoted = flags.no_quoted;
    let no_tilde = flags.no_tilde;
    let no_qmark = feature_test(FeatureFlag::QuestionMarkNoGlob);
    let symbolic = flags.symbolic;

    assert!(
        !symbolic || !escape_printables,
        "symbolic implies escape-no-printables"
    );

    let mut need_escape = false;
    let mut need_complex_escape = no_tilde && input.char_at(0) == '~';
    let mut double_quotes = 0;
    let mut single_quotes = 0;
    let mut dollars = 0;

    if !no_quoted && input.is_empty() {
        return L!("''").to_owned();
    }

    let mut out = WString::with_capacity(input.len());

    for (i, c) in input.chars().enumerate() {
        if let Some(val) = decode_byte_from_char(c) {
            out += "\\X";

            // The byte's two hexadecimal digits, in lowercase.
            let (high, low) = byte_to_hex(val);
            out.push(high.to_ascii_lowercase());
            out.push(low.to_ascii_lowercase());
            need_escape = true;
            need_complex_escape = true;
            continue;
        }
        match c {
            '\t' => {
                if symbolic {
                    out.push('\u{2409}'); // the symbol for horizontal tabulation
                } else {
                    out += L!("\\t");
                }
                need_escape = true;
                need_complex_escape = true;
            }
            '\n' => {
                if symbolic {
                    out.push('\u{2424}'); // the symbol for newline
                } else {
                    out += L!("\\n");
                }
                need_escape = true;
                need_complex_escape = true;
            }
            '\x08' => {
                if symbolic {
                    out.push('\u{2408}'); // the symbol for backspace
                } else {
                    out += L!("\\b");
                }
                need_escape = true;
                need_complex_escape = true;
            }
            '\r' => {
                if symbolic {
                    out.push('\u{240D}'); // the symbol for carriage return
                } else {
                    out += L!("\\r");
                }
                need_escape = true;
                need_complex_escape = true;
            }
            '\x1B' => {
                if symbolic {
                    out.push('\u{241B}'); // the symbol for escape
                } else {
                    out += L!("\\e");
                }
                need_escape = true;
                need_complex_escape = true;
            }
            '\x7F' => {
                if symbolic {
                    out.push('\u{2421}'); // the symbol for delete
                } else {
                    out += L!("\\x7f");
                }
                need_escape = true;
                need_complex_escape = true;
            }
            '\\' | '\'' => {
                need_escape = true;
                if c == '\'' {
                    single_quotes += 1;
                }
                if escape_printables || (c == '\\' && !symbolic) {
                    out.push('\\');
                }
                out.push(c);
            }
            ANY_CHAR => {
                // See fish-shell issue 1614
                out.push('?');
            }
            ANY_STRING => {
                out.push('*');
            }
            ANY_STRING_RECURSIVE => {
                out += L!("**");
            }
            ',' => {
                if escape_comma {
                    need_escape = true;
                    out.push('\\');
                }
                out.push(c);
            }

            '&' | '$' | ' ' | '#' | '<' | '>' | '(' | ')' | '[' | ']' | '{' | '}' | '?' | '*'
            | '|' | ';' | '"' | '%' | '~' => {
                if c == '"' {
                    double_quotes += 1;
                }
                if c == '$' {
                    dollars += 1;
                }
                let char_is_normal = (c == '~' && no_tilde)
                    || (c == '?' && no_qmark)
                    || (c == '#'
                        && i.checked_sub(1)
                            .is_some_and(|previous| input.char_at(previous).is_alphanumeric()));
                if !char_is_normal {
                    need_escape = true;
                    if escape_printables {
                        out.push('\\');
                    }
                }
                out.push(c);
            }
            '\x00'..='\x19' => {
                let cval = u32::from(c);
                need_escape = true;
                need_complex_escape = true;

                // Each sum below is a character for every `cval` of this arm, so that no
                // fallback is ever taken.
                if symbolic {
                    // Unicode's control pictures, U+2400 to U+2419.
                    out.push(char::from_u32(0x2400 + cval).unwrap_or(char::REPLACEMENT_CHARACTER));
                    continue;
                }

                if cval < 27 && cval != 0 {
                    out.push('\\');
                    out.push('c');
                    out.push(
                        char::from_u32(u32::from(b'a') + cval - 1)
                            .unwrap_or(char::REPLACEMENT_CHARACTER),
                    );
                    continue;
                }

                let nibble = cval % 16;
                out.push('\\');
                out.push('x');
                out.push(if cval > 15 { '1' } else { '0' });
                out.push(char::from_digit(nibble, 16).unwrap_or(char::REPLACEMENT_CHARACTER));
            }
            _ => out.push(c),
        }
    }

    // Use quoted escaping if possible, since most people find it easier to read.
    if !no_quoted && need_escape && !need_complex_escape && escape_printables {
        let quote = if single_quotes > double_quotes + dollars {
            '"'
        } else {
            '\''
        };
        out.clear();
        out.reserve(2 + input.len());
        out.push(quote);
        out.push_utfstr(&escape_string_with_quote(
            input,
            Some(quote),
            EscapeFlags::default(),
        ));
        out.push(quote);
    }

    out
}

/// Attempts to escape the string 'cmd' using the given quote type, as determined by the quote
/// character. The quote can be a single quote or double quote, or `None` to indicate no quoting
/// (and thus escaping should be with backslashes). Optionally do not escape tildes.
#[must_use]
pub fn escape_string_with_quote(
    cmd: &wstr,
    quote: Option<char>,
    escape_flags: EscapeFlags,
) -> WString {
    let Some(quote) = quote else {
        return escape_string(cmd, EscapeStringStyle::Script(escape_flags));
    };
    // Here we are going to escape a string with quotes.
    // A few characters cannot be represented inside quotes, e.g. newlines. In that case,
    // terminate the quote and then re-enter it.
    let mut result = WString::new();
    result.reserve(cmd.len());
    for c in cmd.chars() {
        match c {
            '\n' => {
                for c in [quote, '\\', 'n', quote] {
                    result.push(c);
                }
            }
            '\t' => {
                for c in [quote, '\\', 't', quote] {
                    result.push(c);
                }
            }
            '\x08' => {
                for c in [quote, '\\', 'b', quote] {
                    result.push(c);
                }
            }
            '\r' => {
                for c in [quote, '\\', 'r', quote] {
                    result.push(c);
                }
            }
            '\\' => {
                result.push_str("\\\\");
            }
            '$' => {
                if quote == '"' {
                    result.push('\\');
                }
                result.push('$');
            }
            _ => {
                if c == quote {
                    result.push('\\');
                }
                result.push(c);
            }
        }
    }
    result
}

/// Test whether the char is a valid hex digit as used by the `escape_string_*()` functions.
/// Note this only considers uppercase characters.
fn is_upper_hex_digit(c: char) -> bool {
    matches!(c, '0'..='9' | 'A'..='F')
}

/// Return the high and low nibbles of a byte, as uppercase hex characters.
fn byte_to_hex(byte: u8) -> (char, char) {
    const HEX: [u8; 16] = *b"0123456789ABCDEF";
    let high = byte >> 4;
    let low = byte & 0xF;
    (HEX[usize::from(high)].into(), HEX[usize::from(low)].into())
}

/// The byte the hexadecimal digits `d1` and `d2` (each below 16) name.
fn byte_of_digits(d1: u32, d2: u32) -> u8 {
    // Two hexadecimal digits are a byte: the fallback is never taken.
    u8::try_from(16 * d1 + d2).unwrap_or(u8::MAX)
}

/// Escape a string in a fashion suitable for using as a URL.
fn escape_string_url(input: &wstr) -> WString {
    let narrow = wcs2bytes(input);
    let mut out = WString::new();
    for byte in narrow {
        if (byte & 0x80) == 0 {
            let c = char::from(byte);
            if c.is_alphanumeric() || b"/.~-_".contains(&byte) {
                // The above characters don't need to be encoded.
                out.push(c);
                continue;
            }
        }
        // All other chars need to have their narrow representation encoded in hex.
        let (high, low) = byte_to_hex(byte);
        out.push('%');
        out.push(high);
        out.push(low);
    }
    out
}

/// Escape a string in a fashion suitable for using as a fish var name.
fn escape_string_var(input: &wstr) -> WString {
    let mut prev_was_hex_encoded = false;
    let narrow = wcs2bytes(input);
    let mut out = WString::new();
    for c in narrow {
        let ch: char = c.into();
        if ((c & 0x80) == 0 && ch.is_alphanumeric())
            && (!prev_was_hex_encoded || !is_upper_hex_digit(ch))
        {
            // ASCII alphanumerics don't need to be encoded.
            if prev_was_hex_encoded {
                out.push('_');
                prev_was_hex_encoded = false;
            }
            out.push(ch);
        } else if c == b'_' {
            // Underscores are encoded by doubling them.
            out.push_str("__");
            prev_was_hex_encoded = false;
        } else {
            // All other chars need to have their narrow representation encoded in hex.
            let (high, low) = byte_to_hex(c);
            out.push('_');
            out.push(high);
            out.push(low);
            prev_was_hex_encoded = true;
        }
    }
    if prev_was_hex_encoded {
        out.push('_');
    }
    out
}

/// Escapes a string for use in a regex string. Not safe for use with `eval` as only
/// characters reserved by PCRE2 are escaped.
/// `input` is the raw string to be searched for literally when substituted in a PCRE2 expression.
fn escape_string_pcre2(input: &wstr) -> WString {
    let mut out = WString::new();
    out.reserve(input.len() + input.len() / 2);

    for c in input.chars() {
        if c == '\n' {
            out.push_str("\\n");
            continue;
        }
        if [
            '.', '^', '$', '*', '+', '(', ')', '?', '[', '{', '}', '\\', '|',
            // these two only *need* to be escaped within a character class, and technically it
            // makes no sense to ever use process substitution output to compose a character class,
            // but...
            '-', ']',
        ]
        .contains(&c)
        {
            out.push('\\');
        }
        out.push(c);
    }

    out
}

/// Escape a string so that it may be inserted into a double-quoted string: a backslash before
/// each backslash, dollar and double quote, in one pass, so that the work grows linearly with
/// the input (fish inserts each backslash into the middle of the copy, quadratic in it).
#[must_use]
pub fn escape_string_for_double_quotes(input: &wstr) -> WString {
    // We need to escape backslashes, double quotes, and dollars only.
    let mut result = WString::with_capacity(input.len());
    for character in input.chars() {
        if matches!(character, '\\' | '$' | '"') {
            result.push('\\');
        }
        result.push(character);
    }
    result
}

/// The text `input` stands for, read in `style`, or `None` where it is no valid text of that
/// style.
#[must_use]
pub fn unescape_string(input: &wstr, style: UnescapeStringStyle) -> Option<WString> {
    match style {
        UnescapeStringStyle::Script(flags) => unescape_string_internal(input, flags),
        UnescapeStringStyle::Url => unescape_string_url(input),
        UnescapeStringStyle::Var => unescape_string_var(input),
    }
}

/// Returns the unescaped version of input, or None on error.
#[expect(
    clippy::too_many_lines,
    reason = "one state machine over the three quoting modes, fish's own, whose arms share the loop's position, braces and result"
)]
fn unescape_string_internal(input: &wstr, flags: UnescapeFlags) -> Option<WString> {
    #[derive(PartialEq)]
    enum Mode {
        Unquoted,
        SingleQuotes,
        DoubleQuotes,
    }

    let mut result = WString::new();
    result.reserve(input.len());

    let unescape_special = flags.special;
    let allow_incomplete = flags.incomplete;
    let ignore_backslashes = flags.no_backslashes;
    let allow_percent_self = !feature_test(FeatureFlag::RemovePercentSelf);

    // The positions of open braces in the result.
    let mut braces = vec![];
    // The positions of variable expansions or brace ","s in the result, so that they compare
    // with the braces' where an escape or a `**` makes the result shorter than the input.
    // We only read braces as expanders if there's a variable expansion or "," in them.
    let mut vars_or_seps = vec![];
    let mut brace_count = 0;
    let mut potential_word_start = None;

    let mut errored = false;
    let mut mode = if flags.initial_double_quotes {
        Mode::DoubleQuotes
    } else {
        Mode::Unquoted
    };

    let mut input_position = 0;
    while input_position < input.len() && !errored {
        let c = input.char_at(input_position);
        // Here's the character we'll append to result, or none() to suppress it.
        let mut to_append_or_none = Some(c);
        if mode == Mode::Unquoted {
            match c {
                '\\' if !ignore_backslashes => {
                    // Backslashes (escapes) are complicated and may result in errors, or
                    // appending INTERNAL_SEPARATORs, so we have to handle them specially.
                    if let Some(escape_chars) = unescape_one(
                        &input[input_position..],
                        &mut result,
                        allow_incomplete,
                        unescape_special,
                    ) {
                        // Skip over the characters we read, minus one because the outer loop
                        // will increment it.
                        assert!(escape_chars > 0);
                        input_position += escape_chars - 1;
                    } else {
                        // A none() return indicates an error.
                        errored = true;
                    }
                    // We've already appended, don't append anything else.
                    to_append_or_none = None;
                }
                '~' if unescape_special
                    && (input_position == 0 || Some(input_position) == potential_word_start) =>
                {
                    to_append_or_none = Some(HOME_DIRECTORY);
                }
                '%' if allow_percent_self
                    && unescape_special
                    && input_position == 0
                    && input == PROCESS_EXPAND_SELF_STR =>
                // Note that this only recognises %self if the string is literally %self.
                // %self/foo will NOT match this.
                {
                    to_append_or_none = Some(PROCESS_EXPAND_SELF);
                    input_position += PROCESS_EXPAND_SELF_STR.len() - 1; // skip over 'self's
                }
                '*' if unescape_special => {
                    // In general, this is ANY_STRING. But as a hack, if the last appended char
                    // is ANY_STRING, delete the last char and store ANY_STRING_RECURSIVE to
                    // reflect the fact that ** is the recursive wildcard.
                    if result.chars().next_back() == Some(ANY_STRING) {
                        assert!(!result.is_empty());
                        result.truncate(result.len() - 1);
                        to_append_or_none = Some(ANY_STRING_RECURSIVE);
                    } else {
                        to_append_or_none = Some(ANY_STRING);
                    }
                }
                '?' if unescape_special && !feature_test(FeatureFlag::QuestionMarkNoGlob) => {
                    to_append_or_none = Some(ANY_CHAR);
                }
                '$' if unescape_special => {
                    let is_cmdsub = input_position + 1 < input.len()
                        && input.char_at(input_position + 1) == '(';
                    if !is_cmdsub {
                        to_append_or_none = Some(VARIABLE_EXPAND);
                        vars_or_seps.push(result.len());
                    }
                }
                '{' if unescape_special => {
                    brace_count += 1;
                    to_append_or_none = Some(BRACE_BEGIN);
                    // We need to store where the brace *ends up* in the output.
                    braces.push(result.len());
                    potential_word_start = Some(input_position + 1);
                }
                '}' if unescape_special => {
                    // HACK: The completion machinery sometimes hands us partial tokens.
                    // We can't parse them properly, but it shouldn't hurt,
                    // so we don't assert here.
                    // See fish-shell issue 4954.
                    // assert(brace_count > 0 && "imbalanced brackets are a tokeniser error, we
                    // shouldn't be able to get here");
                    brace_count -= 1;
                    to_append_or_none = Some(BRACE_END);
                    if let Some(brace) = braces.pop() {
                        // HACK: To reduce accidental use of brace expansion, treat a brace
                        // with zero or one items as literal input. See fish-shell issue 4632.
                        // (The hack is doing it here and like this.)
                        if vars_or_seps.last().is_none_or(|i| *i < brace) {
                            result.as_char_slice_mut()[brace] = '{';
                            // We also need to turn all spaces back.
                            for i in brace + 1..result.len() {
                                if result.char_at(i) == BRACE_SPACE {
                                    result.as_char_slice_mut()[i] = ' ';
                                }
                            }
                            to_append_or_none = Some('}');
                        }
                        // Remove all seps inside the current brace pair, so if we have a
                        // surrounding pair we only get seps inside *that*.
                        if !vars_or_seps.is_empty() {
                            while vars_or_seps.last().is_some_and(|i| *i > brace) {
                                vars_or_seps.pop();
                            }
                        }
                    }
                }
                '[' if unescape_special => {
                    to_append_or_none = Some(SLICE_BEGIN);
                }
                ']' if unescape_special => {
                    to_append_or_none = Some(SLICE_END);
                }
                ',' if unescape_special && brace_count > 0 => {
                    to_append_or_none = Some(BRACE_SEP);
                    vars_or_seps.push(result.len());
                    potential_word_start = Some(input_position + 1);
                }
                ' ' if unescape_special && brace_count > 0 => {
                    to_append_or_none = Some(BRACE_SPACE);
                }
                '\'' => {
                    mode = Mode::SingleQuotes;
                    to_append_or_none = if unescape_special {
                        Some(INTERNAL_SEPARATOR)
                    } else {
                        None
                    };
                }
                '"' => {
                    mode = Mode::DoubleQuotes;
                    to_append_or_none = if unescape_special {
                        Some(INTERNAL_SEPARATOR)
                    } else {
                        None
                    };
                }
                _ => (),
            }
        } else if mode == Mode::SingleQuotes {
            if c == '\\' {
                // A backslash may or may not escape something in single quotes.
                match input.char_at(input_position + 1) {
                    '\\' | '\'' => {
                        to_append_or_none = Some(input.char_at(input_position + 1));
                        input_position += 1; // skip over the backslash
                    }
                    '\0' => {
                        if allow_incomplete {
                            // PCA this line had the following cryptic comment: 'We may ever escape
                            // a NULL character, but still appending a \ in case I am wrong.' Not
                            // sure what it means or the importance of this.
                            input_position += 1; /* Skip over the backslash */
                            to_append_or_none = Some('\\');
                        } else {
                            errored = true;
                        }
                    }
                    _ => {
                        // Literal backslash that doesn't escape anything! Leave things alone; we'll
                        // append the backslash itself.
                    }
                }
            } else if c == '\'' {
                to_append_or_none = if unescape_special {
                    Some(INTERNAL_SEPARATOR)
                } else {
                    None
                };
                mode = Mode::Unquoted;
            }
        } else {
            // In double quotes, the one mode left.
            match c {
                '"' => {
                    mode = Mode::Unquoted;
                    to_append_or_none = if unescape_special {
                        Some(INTERNAL_SEPARATOR)
                    } else {
                        None
                    };
                }
                '\\' => {
                    match input.char_at(input_position + 1) {
                        '\0' => {
                            if allow_incomplete {
                                to_append_or_none = Some('\0');
                            } else {
                                errored = true;
                            }
                        }
                        '\\' | '$' | '"' => {
                            to_append_or_none = Some(input.char_at(input_position + 1));
                            input_position += 1; /* Skip over the backslash */
                        }
                        '\n' => {
                            /* Swallow newline */
                            to_append_or_none = None;
                            input_position += 1; /* Skip over the backslash */
                        }
                        _ => {
                            /* Literal backslash that doesn't escape anything! Leave things alone;
                             * we'll append the backslash itself */
                        }
                    }
                }
                '$' if unescape_special => {
                    to_append_or_none = Some(VARIABLE_EXPAND_SINGLE);
                    vars_or_seps.push(result.len());
                }
                '[' if unescape_special => {
                    to_append_or_none = Some(SLICE_BEGIN);
                }
                ']' if unescape_special => {
                    to_append_or_none = Some(SLICE_END);
                }
                _ => (),
            }
        }

        // Now maybe append the char.
        if let Some(c) = to_append_or_none {
            result.push(c);
        }
        input_position += 1;
    }

    // Return the string by reference, and then success.
    if errored {
        return None;
    }
    Some(result)
}

/// Reverse the effects of `escape_string_url()`. By definition the input should consist of just
/// ASCII chars.
fn unescape_string_url(input: &wstr) -> Option<WString> {
    let mut result: Vec<u8> = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let c = input.char_at(i);
        if c > '\u{7F}' {
            return None; // invalid character means we can't decode the string
        }
        if c == '%' {
            let c1 = input.char_at(i + 1);
            if c1 == '\0' {
                return None;
            } else if c1 == '%' {
                result.push(b'%');
                i += 1;
            } else {
                let d1 = c1.to_digit(16)?;
                let c2 = input.char_at(i + 2);
                let d2 = c2.to_digit(16)?; // also fails if '\0' i.e. premature end
                result.push(byte_of_digits(d1, d2));
                i += 2;
            }
        } else {
            result.push(c as u8);
        }
        i += 1;
    }

    Some(bytes2wcstring(&result))
}

/// Reverse the effects of `escape_string_var()`. By definition the string should consist of just
/// ASCII chars.
fn unescape_string_var(input: &wstr) -> Option<WString> {
    let mut result: Vec<u8> = Vec::with_capacity(input.len());
    let mut prev_was_hex_encoded = false;
    let mut i = 0;
    while i < input.len() {
        let c = input.char_at(i);
        if c > '\u{7F}' {
            return None; // invalid character means we can't decode the string
        }
        if c == '_' {
            let c1 = input.char_at(i + 1);
            if c1 == '\0' {
                if prev_was_hex_encoded {
                    break;
                }
                return None; // found unexpected escape char at end of string
            } else if c1 == '_' {
                result.push(b'_');
                i += 1;
            } else if is_upper_hex_digit(c1) {
                // An uppercase hexadecimal digit: the fallback is never taken.
                let d1 = c1.to_digit(16).unwrap_or(0);
                let c2 = input.char_at(i + 2);
                let d2 = c2.to_digit(16)?; // also fails if '\0' i.e. premature end
                result.push(byte_of_digits(d1, d2));
                i += 2;
                prev_was_hex_encoded = true;
            }
            // No "else" clause because if the first char after an underscore is not another
            // underscore or a valid hex character then the underscore is there to improve
            // readability after we've encoded a character not valid in a var name.
        } else {
            result.push(c as u8);
        }
        i += 1;
    }

    Some(bytes2wcstring(&result))
}

/// Given a string starting with a backslash, read the escape as if it is unquoted, appending
/// to result. Return the number of characters consumed, or none on error.
///
/// # Panics
///
/// Where `input` does not start with a backslash.
#[expect(
    clippy::too_many_lines,
    reason = "one match over the escapes the language defines, each an arm, fish's own"
)]
pub fn unescape_one(
    input: &wstr,
    result: &mut WString,
    allow_incomplete: bool,
    unescape_special: bool,
) -> Option<usize> {
    assert_eq!(input.char_at(0), '\\', "not an escape");

    // Here's the character we'll ultimately append, or none. Note that '\0' is a
    // valid thing to append.
    let mut result_char_or_none: Option<char> = None;

    let mut errored = false;
    // in_pos always tracks the next character to read
    // (and therefore the number of characters read so far)
    let mut in_pos = 1;

    // For multibyte \X sequences.
    let mut pending_bytes: Vec<u8> = vec![];

    loop {
        let c = input.char_at(in_pos);
        in_pos += 1;
        match c {
            // A null character after a backslash is an error.
            '\0' => {
                // Adjust in_pos to only include the backslash.
                assert!(in_pos > 0);
                in_pos -= 1;

                // It's an error, unless we're allowing incomplete escapes.
                if !allow_incomplete {
                    errored = true;
                }
            }
            // Numeric escape sequences. No prefix means octal escape, otherwise hexadecimal.
            '0'..='7' | 'u' | 'U' | 'x' | 'X' => {
                let mut res: u64 = 0;
                let mut chars = 2;
                let mut base = 16;
                let mut byte_literal = false;
                let mut max_val = ASCII_MAX;

                match c {
                    'u' => {
                        chars = 4;
                        max_val = UCS2_MAX;
                    }
                    'U' => {
                        chars = 8;
                        // Don't exceed the largest Unicode code point - see fish-shell issue 1107.
                        max_val = char::MAX;
                    }
                    'x' | 'X' => {
                        byte_literal = true;
                        max_val = BYTE_MAX;
                    }
                    _ => {
                        base = 8;
                        chars = 3;
                        // Note that in_pos currently is just after the first post-backslash
                        // character; we want to start our escape from there.
                        assert!(in_pos > 0);
                        in_pos -= 1;
                    }
                }

                for i in 0..chars {
                    let Some(d) = input.char_at(in_pos).to_digit(base) else {
                        // If we have no digit, this is a tokeniser error.
                        if i == 0 {
                            errored = true;
                        }
                        break;
                    };

                    res = (res * u64::from(base)) + u64::from(d);
                    in_pos += 1;
                }

                if !errored && res <= u64::from(max_val) {
                    if byte_literal {
                        // Multibyte encodings necessitate that we keep adjacent byte escapes.
                        // - `\Xc3\Xb6` is "o" with a diaeresis (U+00F6), but only together.
                        // (this assumes a valid codepoint can't consist of multiple bytes
                        // that are valid on their own, which is true for UTF-8)
                        // `res` is at most `BYTE_MAX`: the fallback is never taken.
                        pending_bytes.push(u8::try_from(res).unwrap_or(u8::MAX));
                        result_char_or_none = None;
                        if input[in_pos..].starts_with("\\X") || input[in_pos..].starts_with("\\x")
                        {
                            in_pos += 1;
                            continue;
                        }
                    } else {
                        result_char_or_none = Some(
                            u32::try_from(res)
                                .ok()
                                .and_then(char::from_u32)
                                .unwrap_or('\u{FFFD}'),
                        );
                    }
                } else {
                    errored = true;
                }
            }
            // \a means bell (alert).
            'a' => {
                result_char_or_none = Some('\x07');
            }
            // \b means backspace.
            'b' => {
                result_char_or_none = Some('\x08');
            }
            // \cX means control sequence X.
            'c' => {
                let sequence_char = u32::from(input.char_at(in_pos));
                in_pos += 1;
                // Range covers:
                //   @ABCDEFGHIJKLMNOPQRSTUVWXYZ[\]^_
                //   `abcdefghijklmnopqrstuvwxyz{|}~
                // `\c<0x7f>` (lowercase version of `\c_`) is not supported since
                // `0x7f` a control character to begin with.
                if (u32::from('@')..0x7f).contains(&sequence_char) {
                    // A remainder of 32 is a character: the fallback is never taken.
                    let control =
                        char::from_u32(sequence_char % 32).unwrap_or(char::REPLACEMENT_CHARACTER);
                    result_char_or_none = Some(control);
                } else {
                    errored = true;
                }
            }
            // \x1B means escape.
            'e' => {
                result_char_or_none = Some('\x1B');
            }
            // \f means form feed.
            'f' => {
                result_char_or_none = Some('\x0C');
            }
            // \n means newline.
            'n' => {
                result_char_or_none = Some('\n');
            }
            // \r means carriage return.
            'r' => {
                result_char_or_none = Some('\x0D');
            }
            // \t means tab.
            't' => {
                result_char_or_none = Some('\t');
            }
            // \v means vertical tab.
            'v' => {
                result_char_or_none = Some('\x0b');
            }
            // If a backslash is followed by an actual newline, swallow them both.
            '\n' => {
                result_char_or_none = None;
            }
            _ => {
                if unescape_special {
                    result.push(INTERNAL_SEPARATOR);
                }
                result_char_or_none = Some(c);
            }
        }

        if errored {
            return None;
        }

        if !pending_bytes.is_empty() {
            result.push_utfstr(&bytes2wcstring(&pending_bytes));
        }

        break;
    }

    if let Some(c) = result_char_or_none {
        if fish_reserved_codepoint(c) {
            return None;
        }
        result.push(c);
    }

    Some(in_pos)
}

/// This function attempts to distinguish between a console session (at the actual login vty) and a
/// session within a terminal emulator inside a desktop environment or over SSH. Unfortunately
/// there are few values of $TERM that we can interpret as being exclusively console sessions, and
/// most common operating systems do not use them. The value is cached for the duration of the fish
/// session. We err on the side of assuming it's not a console session. This approach isn't
/// bullet-proof and that's OK.
#[must_use]
pub fn is_console_session() -> bool {
    // TODO(terminal-workaround)
    static IS_CONSOLE_SESSION: LazyLock<bool> = LazyLock::new(|| {
        // No terminal reads as the empty path, which is no console.
        let path = terminal_path(&io::stdin()).unwrap_or_default();
        is_console(path.as_os_str().as_bytes(), env::var_os("TERM").as_deref())
    });
    *IS_CONSOLE_SESSION
}

/// The path of the terminal `stream` is: the link proc(5) keeps for its descriptor in
/// `/proc/self/fd`, read where `stream` is a terminal; none where it is none or the link cannot
/// be read. `ttyname(3)` reads the same link on Linux, and where it cannot, searches `/dev`: a
/// machine of atomos's always has `/proc`, so that search is not made (a departure from fish,
/// which calls `ttyname`, named in the crate's ATTRIBUTION.md).
fn terminal_path(stream: &(impl AsFd + IsTerminal)) -> Option<std::path::PathBuf> {
    stream
        .is_terminal()
        .then(|| fs::read_link(format!("/proc/self/fd/{}", stream.as_fd().as_raw_fd())).ok())
        .flatten()
}

/// Whether the terminal at `tty` with the `TERM` `term` is a console: [`is_console_session`]'s
/// answer, apart from the standard input and the environment for its tests.
fn is_console(tty: &[u8], term: Option<&OsStr>) -> bool {
    // Check if the tty matches /dev/(console|dcons|tty[uv\d])
    let is_console_tty = match tty {
        b"/dev/console" | b"/dev/dcons" => true,
        bytes => bytes
            .strip_prefix(b"/dev/tty")
            .is_some_and(|rest| matches!(rest.first(), Some(b'u' | b'v' | b'0'..=b'9'))),
    };

    // and that $TERM is simple, e.g. `xterm` or `vt100`, not `xterm-something` or
    // `sun-color`.
    is_console_tty && term.is_none_or(|t| !t.as_bytes().contains(&b'-'))
}

/// Exits without invoking destructors (via _exit), useful for code after fork.
pub fn exit_without_destructors(code: libc::c_int) -> ! {
    // SAFETY: `_exit` takes a status and ends the process at once: it runs no exit handler and
    // flushes no stream, so it touches no lock another thread may have held at a fork; it
    // reads no memory of the caller's.
    unsafe { libc::_exit(code) };
}

/// The character `read --silent` shows in place of each one typed, as a code point; only pub for
/// the Shell's `src/common.rs`, which stores it from a `char`.
pub static OBFUSCATION_READ_CHAR: AtomicU32 = AtomicU32::new(0);

/// The character `read --silent` shows in place of each one typed, [`OBFUSCATION_READ_CHAR`]
/// read back. A value stored there that is no code point reads as U+FFFD, the replacement
/// character; the Shell stores only characters.
#[must_use]
pub fn get_obfuscation_read_char() -> char {
    char::from_u32(OBFUSCATION_READ_CHAR.load(Ordering::Relaxed))
        .unwrap_or(char::REPLACEMENT_CHARACTER)
}

/// Reads up to `buffer`'s length from `fd` by `read(2)`, asked again for as long as a signal
/// interrupts it: the number of bytes read, nought at the end of the input.
///
/// # Errors
///
/// What `read(2)` answers but `EINTR`: `EAGAIN` where a descriptor that does not wait has nothing,
/// `EBADF` where `fd` is no descriptor open for reading.
pub fn read_blocked(fd: RawFd, buffer: &mut [u8]) -> Result<usize, Errno> {
    // SAFETY: the descriptor is borrowed for the calls of this function alone, and every caller
    // hands one it holds open across them: the reader's input, a builtin's redirected standard
    // input, a crash report's terminal (`BorrowedFd::borrow_raw` asks that it stay open while
    // borrowed, and never be -1). The borrow goes once the callers hold typed descriptors.
    let fd = unsafe { BorrowedFd::borrow_raw(fd) };
    retry_on_intr(|| atomos_syscall::io::read(fd, &mut *buffer))
}

/// Reading that an interruption ends: for a read a signal is meant to stop.
pub trait ReadExt {
    /// Like [`std::io::Read::read_to_end`], but does not retry on EINTR.
    ///
    /// # Errors
    ///
    /// The error of the read that failed, an interruption among them.
    fn read_to_end_interruptible(&mut self, buffer: &mut Vec<u8>) -> Result<(), std::io::Error>;
}

impl<T: Read + ?Sized> ReadExt for T {
    fn read_to_end_interruptible(&mut self, buffer: &mut Vec<u8>) -> Result<(), std::io::Error> {
        let mut chunk = [0_u8; 4096];
        loop {
            match self.read(&mut chunk)? {
                0 => return Ok(()),
                n => buffer.extend_from_slice(&chunk[..n]),
            }
        }
    }
}

/// A rusty port of the C++ `write_loop()` function from `common.cpp`. This should be deprecated in
/// favour of native rust read/write methods at some point.
///
/// # Errors
///
/// The error of `write(2)` but `EAGAIN` and `EINTR`, which it writes again after, such as
/// `EBADF` or `EPIPE`.
pub fn write_loop<Fd: AsRawFd>(fd: &Fd, bytes: &[u8]) -> Result<(), nix::Error> {
    // SAFETY: the descriptor is borrowed for the loop's calls alone, and every caller hands one
    // it holds open across them: the terminal, a redirected output (`BorrowedFd::borrow_raw` asks
    // that it stay open while borrowed, and never be -1). The borrow goes once the callers hold
    // typed descriptors.
    let fd = unsafe { BorrowedFd::borrow_raw(fd.as_raw_fd()) };
    write_all_retrying(bytes, |rest| unistd::write(fd, rest))
}

/// Hands `write` what of `bytes` is not written yet until all is, asking
/// again after `EAGAIN` and `EINTR`: the loop of [`write_loop`], apart from
/// the call so that a test can hand it the answers a full descriptor and a
/// signal would make.
fn write_all_retrying(
    bytes: &[u8],
    mut write: impl FnMut(&[u8]) -> Result<usize, nix::Error>,
) -> Result<(), nix::Error> {
    let mut total = 0;
    while total < bytes.len() {
        match write(&bytes[total..]) {
            Ok(written) => total += written,
            Err(nix::Error::EAGAIN | nix::Error::EINTR) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Stored in blocks to reference the file which created the block.
pub type FilenameRef = Arc<WString>;

/// A point in time: seconds since the Unix epoch.
pub type Timepoint = f64;

/// Return the number of seconds from the UNIX epoch, negative before it, in whole seconds (fish
/// 4.10.0's count: its upstream comment's "subsecond precision" is not what it computes).
#[must_use]
pub fn timef() -> Timepoint {
    seconds_since_epoch(time::SystemTime::now())
}

/// The whole seconds from the Unix epoch to `now`, negative before it: [`timef`]'s count, apart
/// from the clock for its tests.
fn seconds_since_epoch(now: time::SystemTime) -> Timepoint {
    // A whole number of seconds as a `Duration`, its `f64` exact up to 2^53 seconds.
    match now.duration_since(time::UNIX_EPOCH) {
        Ok(difference) => Duration::from_secs(difference.as_secs()).as_secs_f64(),
        Err(until_epoch) => -Duration::from_secs(until_epoch.duration().as_secs()).as_secs_f64(),
    }
}

/// The process group that held the terminal of the standard input when the Shell started, which
/// it gives the terminal back to as it exits: set once, at the start, where the terminal has a
/// foreground group.
static INITIAL_FG_PROCESS_GROUP: OnceLock<Pid> = OnceLock::new();

/// Save the value of tcgetpgrp so we can restore it on exit: the first call alone keeps it, and a
/// standard input that is no terminal, or one with no foreground group, keeps nothing.
pub fn save_term_foreground_process_group() {
    keep_foreground_group(tcgetpgrp(io::stdin()), &INITIAL_FG_PROCESS_GROUP);
}

/// The foreground group `answer` names, kept in `kept` where it names one and nothing is kept
/// yet: [`save_term_foreground_process_group`]'s rule, apart from the terminal for its tests.
fn keep_foreground_group(answer: Result<Option<Pid>, Errno>, kept: &OnceLock<Pid>) {
    if let Ok(Some(group)) = answer {
        _ = kept.set(group);
    }
}

/// Give the terminal back to the process group that held it when the Shell started, as the
/// Shell exits, where another holds it now.
pub fn restore_term_foreground_process_group_for_exit() {
    // We wish to restore the tty to the initial owner. There's two ways this can go wrong:
    //  1. We may steal the tty from someone else (fish-shell issue 7060).
    //  2. The call to tcsetpgrp may deliver SIGSTOP to us, and we will not exit.
    // Hanging on exit seems worse, so ensure that SIGTTOU is ignored so we do not get SIGSTOP.
    // A group of nought, possible with Linux's PID namespaces, is no group and was not kept.
    // This is called during shutdown. We don't bother to complain on failure because doing so is
    // unlikely to be noticed.
    _ = give_foreground_back(io::stdin(), &INITIAL_FG_PROCESS_GROUP);
}

/// The terminal `terminal` given to the group `kept` holds, `SIGTTOU` ignored first, where a
/// group is kept and it is not the Shell's own: what `tcsetpgrp(3)` answered, none where nothing
/// was asked. [`restore_term_foreground_process_group_for_exit`]'s rule, apart from the standard
/// input for its tests.
fn give_foreground_back(terminal: impl AsFd, kept: &OnceLock<Pid>) -> Option<Result<(), Errno>> {
    let &initial_fg_process_group = kept.get()?;
    (getpgrp() != Ok(initial_fg_process_group)).then(|| {
        _ = set_signal_action(Signal::TTOU, SignalAction::Ignore);
        tcsetpgrp(terminal, initial_fg_process_group)
    })
}

/// A wrapper around `Rc<Cell>` which supports modifying the contents, scoped to a region of code.
/// This provides a somewhat nicer API than `ScopedRefCell` because you can directly modify the
/// value, instead of requiring an accessor function which returns a mutable reference to a field.
pub struct ScopedCell<T>(Rc<Cell<T>>);

impl<T: Copy + fmt::Debug> fmt::Debug for ScopedCell<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ScopedCell").field(&self.get()).finish()
    }
}

impl<T> Deref for ScopedCell<T> {
    type Target = Cell<T>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T: Copy> ScopedCell<T> {
    /// A cell holding `value`.
    pub fn new(value: T) -> Self {
        Self(Rc::new(Cell::new(value)))
    }

    /// Temporarily modify a value in the `ScopedCell`, restoring it when the returned object is dropped.
    ///
    /// This is useful when you want to apply a change for the duration of a scope
    /// without having to manually restore the previous value.
    ///
    /// # Example
    ///
    /// ```
    /// use atomos_aosh_common::ScopedCell;
    ///
    /// let cell = ScopedCell::new(5);
    /// assert_eq!(cell.get(), 5);
    ///
    /// {
    ///     let _guard = cell.scoped_mod(|v| *v += 10);
    ///     assert_eq!(cell.get(), 15);
    /// }
    ///
    /// // Restored after scope
    /// assert_eq!(cell.get(), 5);
    /// ```
    pub fn scoped_mod<Modifier: FnOnce(&mut T)>(
        &self,
        modifier: Modifier,
    ) -> impl DerefMut + use<T, Modifier> {
        let mut val = self.get();
        modifier(&mut val);
        let saved = self.replace(val);
        let inner = Rc::clone(&self.0);
        ScopeGuard::new((), move |()| inner.set(saved))
    }
}

/// A wrapper around `Rc<RefCell>` which supports modifying the contents, scoped to a region
/// of code.
#[derive(Debug, Default)]
pub struct ScopedRefCell<T>(Rc<RefCell<T>>);

impl<T> Deref for ScopedRefCell<T> {
    type Target = RefCell<T>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> ScopedRefCell<T> {
    /// A cell holding `value`.
    pub fn new(value: T) -> Self {
        Self(Rc::new(RefCell::new(value)))
    }

    /// Temporarily modify a field in the `ScopedRefCell`, restoring it when the returned guard is dropped.
    ///
    /// This is useful when you want to change part of a data structure for the duration of a scope,
    /// and automatically restore the original value afterward.
    ///
    /// The `accessor` function selects the field to modify by returning a mutable reference to it.
    ///
    /// # Example
    /// ```
    /// use atomos_aosh_common::ScopedRefCell;
    ///
    /// struct State { flag: bool }
    ///
    /// let cell = ScopedRefCell::new(State { flag: false });
    /// assert_eq!(cell.borrow().flag, false);
    ///
    /// {
    ///     let _guard = cell.scoped_set(true, |s| &mut s.flag);
    ///     assert_eq!(cell.borrow().flag, true);
    /// }
    ///
    /// // Restored after scope
    /// assert_eq!(cell.borrow().flag, false);
    /// ```
    pub fn scoped_set<Accessor, Value>(
        &self,
        value: Value,
        accessor: Accessor,
    ) -> impl DerefMut + use<T, Accessor, Value>
    where
        Accessor: Fn(&mut T) -> &mut Value,
    {
        let mut data = self.borrow_mut();
        let mut saved = std::mem::replace(accessor(&mut data), value);
        let inner = Rc::clone(&self.0);
        ScopeGuard::new((), move |()| {
            let mut inner = inner.borrow_mut();
            std::mem::swap((accessor)(&mut inner), &mut saved);
        })
    }

    /// Convenience method for replacing the entire contents of the `ScopedRefCell`, restoring it when dropped.
    ///
    /// Equivalent to `scoped_set(value, |s| s)`.
    ///
    /// # Example
    /// ```
    /// use atomos_aosh_common::ScopedRefCell;
    ///
    /// let cell = ScopedRefCell::new(10);
    /// assert_eq!(*cell.borrow(), 10);
    ///
    /// {
    ///     let _guard = cell.scoped_replace(99);
    ///     assert_eq!(*cell.borrow(), 99);
    /// }
    ///
    /// assert_eq!(*cell.borrow(), 10);
    /// ```
    pub fn scoped_replace(&self, value: T) -> impl DerefMut + use<T> {
        self.scoped_set(value, |s| s)
    }
}

/// A RAII cleanup object. Unlike in C++ where there is no borrow checker, we can't just provide a
/// callback that modifies live objects willy-nilly because then there would be two &mut references
/// to the same object - the original variables we keep around to use and their captured references
/// held by the closure until its scope expires.
///
/// Instead we have a `ScopeGuard` type that takes exclusive ownership of (a mutable reference to)
/// the object to be managed. In lieu of keeping the original value around, we obtain a regular or
/// mutable reference to it via `ScopeGuard`'s [`Deref`] and [`DerefMut`] impls.
///
/// The `ScopeGuard` is considered to be the exclusively owner of the passed value for the
/// duration of its lifetime. If you need to use the value again, use `ScopeGuard` to shadow the
/// value and obtain a reference to it via the `ScopeGuard` itself:
///
/// ```rust
/// use std::io::prelude::*;
/// use atomos_aosh_common::ScopeGuard;
///
/// let file = std::fs::File::create("/dev/null").unwrap();
/// // Create a scope guard to write to the file when the scope expires.
/// // To be able to still use the file, shadow `file` with the ScopeGuard itself.
/// let mut file = ScopeGuard::new(file, |mut file| file.write_all(b"goodbye\n").unwrap());
/// // Now write to the file normally "through" the capturing ScopeGuard instance.
/// file.write_all(b"hello\n").unwrap();
///
/// // hello will be written first, then goodbye.
/// ```
pub struct ScopeGuard<T, F: FnOnce(T)>(Option<(T, F)>);

impl<T, F: FnOnce(T)> ScopeGuard<T, F> {
    /// Creates a new `ScopeGuard` wrapping `value`. The `on_drop` callback is executed when the
    /// `ScopeGuard`'s lifetime expires or when it is manually dropped.
    pub fn new(value: T, on_drop: F) -> Self {
        Self(Some((value, on_drop)))
    }
}

impl<T: fmt::Debug, F: FnOnce(T)> fmt::Debug for ScopeGuard<T, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = self.0.as_ref().map(|(value, _)| value);
        f.debug_tuple("ScopeGuard").field(&value).finish()
    }
}

impl<T, F: FnOnce(T)> Deref for ScopeGuard<T, F> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        // A guard's value is taken only by its drop, after which nothing derefs it.
        self.0
            .as_ref()
            .map_or_else(|| unreachable!("a dropped guard"), |(value, _)| value)
    }
}

impl<T, F: FnOnce(T)> DerefMut for ScopeGuard<T, F> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // A guard's value is taken only by its drop, after which nothing derefs it.
        self.0
            .as_mut()
            .map_or_else(|| unreachable!("a dropped guard"), |(value, _)| value)
    }
}

impl<T, F: FnOnce(T)> Drop for ScopeGuard<T, F> {
    fn drop(&mut self) {
        // Dropped once, so the value is there to take.
        self.0
            .take()
            .into_iter()
            .for_each(|(value, on_drop)| on_drop(value));
    }
}

/// Compiles only where `T` is `Send`: a static check, `const _: () = assert_send::<T>();`.
pub const fn assert_send<T: Send>() {}

/// Compiles only where `T` is `Sync`: a static check, `const _: () = assert_sync::<T>();`.
pub const fn assert_sync<T: Sync>() {}

/// The order of two slices of characters: character by character, then the shorter first, as
/// `Ord` orders slices. A `const fn`, so that [`assert_sorted_by_name!`] compares a table's
/// names as the build compiles.
#[must_use]
pub const fn compare_char_slices(left: &[char], right: &[char]) -> cmp::Ordering {
    let mut index = 0;
    while index < left.len() && index < right.len() {
        if left[index] < right[index] {
            return cmp::Ordering::Less;
        }
        if left[index] > right[index] {
            return cmp::Ordering::Greater;
        }
        index += 1;
    }
    if left.len() < right.len() {
        cmp::Ordering::Less
    } else if left.len() > right.len() {
        cmp::Ordering::Greater
    } else {
        cmp::Ordering::Equal
    }
}

/// Asserts that a slice is alphabetically sorted by a <code>&[wstr]</code> `name` field.
///
/// Mainly useful for static asserts/const eval. A macro, since the field it reads is named at
/// the place of use, for tables of any type, and no `const fn` can take a field's name; the
/// comparison itself is the function [`compare_char_slices`].
///
/// # Panics
///
/// This function panics if the given slice is unsorted.
///
/// # Examples
///
/// ```
/// use atomos_aosh_widestring::{L, wstr};
/// use atomos_aosh_common::assert_sorted_by_name;
///
/// const COLOURS: &[(&wstr, u32)] = &[
///     // must be in alphabetical order
///     (L!("blue"), 0x0000ff),
///     (L!("green"), 0x00ff00),
///     (L!("red"), 0xff0000),
/// ];
///
/// assert_sorted_by_name!(COLOURS, 0);
/// ```
///
/// While this example would fail to compile:
///
/// ```compile_fail
/// use atomos_aosh_widestring::{L, wstr};
/// use atomos_aosh_common::assert_sorted_by_name;
///
/// const COLOURS: &[(&wstr, u32)] = &[
///     // not in alphabetical order
///     (L!("green"), 0x00ff00),
///     (L!("blue"), 0x0000ff),
///     (L!("red"), 0xff0000),
/// ];
///
/// assert_sorted_by_name!(COLOURS, 0);
/// ```
#[macro_export]
macro_rules! assert_sorted_by_name {
    ($slice:expr, $field:tt) => {
        const _: () = {
            let mut i = 1;
            while i < $slice.len() {
                let prev = $slice[i - 1].$field.as_char_slice();
                let cur = $slice[i].$field.as_char_slice();
                if matches!(
                    $crate::compare_char_slices(prev, cur),
                    ::std::cmp::Ordering::Greater
                ) {
                    panic!("array must be sorted");
                }
                i += 1;
            }
        };
    };
    ($slice:expr) => {
        $crate::assert_sorted_by_name!($slice, name);
    };
}

/// An entry of a table sorted by name, which [`get_by_sorted_name`] finds by it.
pub trait Named {
    /// The entry's name, by which its table is sorted.
    fn name(&self) -> &'static wstr;
}

/// Return a reference to the first entry with the given name, assuming the entries are sorted by
/// name. Return None if not found.
#[must_use]
pub fn get_by_sorted_name<T: Named>(name: &wstr, vals: &'static [T]) -> Option<&'static T> {
    match vals.binary_search_by_key(&name, |val| val.name()) {
        Ok(index) => Some(&vals[index]),
        Err(_) => None,
    }
}

/// Given an input string, return a prefix of the string up to the first NUL character,
/// or the entire string if there is no NUL character.
#[must_use]
pub fn truncate_at_nul(input: &wstr) -> &wstr {
    match input.chars().position(|c| c == '\0') {
        Some(nul_pos) => &input[..nul_pos],
        None => input,
    }
}

#[cfg(test)]
mod tests {
    use std::{
        cell::Cell,
        env,
        ffi::OsStr,
        fs::File,
        io::{self, Read as _, Write as _},
        os::{
            fd::{AsRawFd as _, OwnedFd},
            unix::ffi::OsStrExt as _,
        },
        sync::{
            Mutex, OnceLock, PoisonError,
            atomic::{AtomicUsize, Ordering},
        },
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    use atomos_aosh_feature_flags::{FeatureFlag, with_overridden_feature};
    use atomos_aosh_widestring::{
        ANY_CHAR, ANY_STRING, ANY_STRING_RECURSIVE, BRACE_BEGIN, BRACE_END, BRACE_SEP,
        INTERNAL_SEPARATOR, L, PROCESS_EXPAND_SELF, SLICE_BEGIN, SLICE_END, VARIABLE_EXPAND,
        VARIABLE_EXPAND_SINGLE, WExt as _, WString, bytes2wcstring, wcs2bytes, wstr,
    };
    use atomos_syscall::{
        fs::{Mode, OFlags, fcntl_setfl},
        pseudo_terminal,
    };
    use atomos_syscall_process::{
        Errno,
        process::{
            Disposition, Pid, Signal, SignalAction, getpgrp, set_signal_action, signal_disposition,
        },
        termios::tcgetpgrp,
    };
    use rand::{RngExt as _, rngs::SmallRng};

    use super::{
        EscapeFlags, EscapeStringStyle, Named, OBFUSCATION_READ_CHAR, ReadExt as _, ScopeGuard,
        ScopedCell, ScopedRefCell, UnescapeFlags, UnescapeStringStyle, UnknownStyle, assert_send,
        assert_sync, byte_of_digits, byte_to_hex, compare_char_slices, escape, escape_string,
        escape_string_for_double_quotes, escape_string_with_quote, get_by_sorted_name,
        get_obfuscation_read_char, give_foreground_back, is_console, is_console_session,
        keep_foreground_group, property, read_blocked,
        restore_term_foreground_process_group_for_exit, save_term_foreground_process_group,
        seconds_since_epoch, terminal_path, timef, truncate_at_nul, unescape_string,
        write_all_retrying, write_loop,
    };

    /// `text` with each stand-in written as the marker it stands for: `<`, `|` and `>` a brace
    /// pair's begin, separator and end, `@` the recursive wildcard, `%` and `&` a variable's
    /// expansion unquoted and in double quotes, `(` and `)` a slice's brackets, and `^` the
    /// separator where a quote stood.
    fn marked(text: &str) -> WString {
        text.chars()
            .map(|character| match character {
                '<' => BRACE_BEGIN,
                '|' => BRACE_SEP,
                '>' => BRACE_END,
                '@' => ANY_STRING_RECURSIVE,
                '%' => VARIABLE_EXPAND,
                '&' => VARIABLE_EXPAND_SINGLE,
                '(' => SLICE_BEGIN,
                ')' => SLICE_END,
                '^' => INTERNAL_SEPARATOR,
                other => other,
            })
            .collect()
    }

    /// The script style with the default flags.
    fn script() -> UnescapeStringStyle {
        UnescapeStringStyle::Script(UnescapeFlags::default())
    }

    /// The script style that reads wildcards, braces and variables as the language's.
    fn special() -> UnescapeStringStyle {
        UnescapeStringStyle::Script(UnescapeFlags {
            special: true,
            ..UnescapeFlags::default()
        })
    }

    /// Asserts that `text`, escaped in `escape_style`, reads back as `text` in `unescape_style`.
    fn assert_round_trip(
        text: &wstr,
        escape_style: EscapeStringStyle,
        unescape_style: UnescapeStringStyle,
    ) {
        let escaped = escape_string(text, escape_style);
        assert_eq!(
            unescape_string(&escaped, unescape_style).as_deref(),
            Some(text),
            "{escaped:?} of {text:?}"
        );
    }

    /// The texts the escapes are tried on: each class of character the script style treats
    /// apart, and bytes that are no UTF-8.
    fn texts() -> Vec<WString> {
        let mut texts: Vec<WString> = [
            "",
            "plain",
            "two words",
            "it's",
            "\"quoted\"",
            "$HOME",
            "a\tb\nc\r\x08",
            "~user",
            "#comment",
            "a#b",
            "back\\slash",
            "\x01\x1b\x7f\0",
            "brace{a,b}",
            "star*",
            "q?",
            "a,b",
            "\u{e9}t\u{e9}",
        ]
        .iter()
        .map(WString::from_str)
        .collect();
        texts.push(bytes2wcstring(b"caf\xe9 \xff"));
        texts
    }

    /// Verifies: REQ-SHELL-459. Technique: state-transition. Oracle: specification.
    ///
    /// A change of a scoped cell holds while its guard lives and the value before it returns
    /// when the guard is dropped.
    #[test]
    fn a_scoped_cell_change_ends_with_its_guard() {
        let cell = ScopedCell::new(42);

        {
            let _guard = cell.scoped_mod(|x| *x += 1);
            assert_eq!(cell.get(), 43);
        }

        assert_eq!(cell.get(), 42);
    }

    /// Verifies: REQ-SHELL-459. Technique: state-transition. Oracle: specification.
    ///
    /// A field set and a whole value replaced in a scoped `RefCell` hold while their guards
    /// live, and the values before them return when the guards are dropped.
    #[test]
    fn a_scoped_ref_cell_restores_a_field_and_a_whole_value() {
        #[derive(Debug, Clone, PartialEq)]
        struct Data {
            x: i32,
            y: i32,
        }

        let cell = ScopedRefCell::new(Data { x: 1, y: 2 });

        {
            let _guard = cell.scoped_set(10, |d| &mut d.x);
            assert_eq!(cell.borrow().x, 10);
        }
        assert_eq!(cell.borrow().x, 1);

        {
            let _guard = cell.scoped_replace(Data { x: 42, y: 99 });
            assert_eq!(*cell.borrow(), Data { x: 42, y: 99 });
        }
        assert_eq!(*cell.borrow(), Data { x: 1, y: 2 });
    }

    /// Verifies: REQ-SHELL-459. Technique: state-transition. Oracle: specification.
    ///
    /// A scope guard calls its callback once, when it is dropped, with the value as the guard
    /// left it, and not before.
    #[test]
    fn a_scope_guard_calls_its_callback_once_when_dropped() {
        let relaxed = Ordering::Relaxed;
        let counter = AtomicUsize::new(0);
        {
            let guard = ScopeGuard::new(123, |arg| {
                assert_eq!(arg, 123);
                counter.fetch_add(1, relaxed);
            });
            assert_eq!(counter.load(relaxed), 0);
            drop(guard);
            assert_eq!(counter.load(relaxed), 1);
        }
        // The callback is invoked on drop
        {
            let guard = ScopeGuard::new(123, |arg| {
                assert_eq!(arg, 123);
                counter.fetch_add(1, relaxed);
            });
            assert_eq!(counter.load(relaxed), 1);
            drop(guard);
            assert_eq!(counter.load(relaxed), 2);
        }
        // The value is used and changed through the guard.
        let seen = Cell::new(0);
        {
            let mut guard = ScopeGuard::new(1, |arg| seen.set(arg));
            *guard += 1;
            assert_eq!(*guard, 2);
        }
        assert_eq!(seen.get(), 2);
        // A guard over a value and an action that may go to another thread may go itself.
        assert_send::<ScopeGuard<i32, fn(i32)>>();
        assert_sync::<ScopeGuard<i32, fn(i32)>>();
    }

    /// Verifies: REQ-SHELL-468. Technique: partition. Oracle: specification.
    ///
    /// A scoped cell, a scoped `RefCell` and a scope guard show the value they hold in their
    /// `Debug` text.
    #[test]
    fn scoped_values_show_what_they_hold_in_their_debug_text() {
        assert_eq!(format!("{:?}", ScopedCell::new(5)), "ScopedCell(5)");
        assert!(format!("{:?}", ScopedRefCell::new(6)).contains('6'));
        let guard = ScopeGuard::new(7, |_| {});
        assert_eq!(format!("{guard:?}"), "ScopeGuard(Some(7))");
    }

    /// Verifies: REQ-SHELL-457. Technique: boundary. Oracle: specification.
    ///
    /// A text ends at its first NUL, and a text without one is whole.
    #[test]
    fn a_text_ends_at_its_first_nul() {
        assert_eq!(truncate_at_nul(L!("abc\0def")), L!("abc"));
        assert_eq!(truncate_at_nul(L!("abc")), L!("abc"));
        assert_eq!(truncate_at_nul(L!("\0abc")), L!(""));
    }

    /// Verifies: REQ-SHELL-329, REQ-SHELL-330. Technique: partition. Oracle: relation.
    ///
    /// Each text escaped for a script reads back as itself, with quotes and without, its
    /// commas escaped or not -- bytes that are no UTF-8 among them.
    #[test]
    fn a_script_escape_reads_back_as_its_text() {
        let unquoted = EscapeFlags {
            no_quoted: true,
            ..EscapeFlags::default()
        };
        let commas = EscapeFlags {
            comma: true,
            ..EscapeFlags::default()
        };
        for text in texts() {
            assert_round_trip(&text, EscapeStringStyle::default(), script());
            assert_round_trip(&text, EscapeStringStyle::Script(unquoted), script());
            assert_round_trip(&text, EscapeStringStyle::Script(commas), script());
        }
        let bytes = bytes2wcstring(b"\xff");
        assert_eq!(escape(&bytes), "\\Xff");
        let read = unescape_string(&escape(&bytes), script()).unwrap_or_default();
        assert_eq!(wcs2bytes(&read), b"\xff");
    }

    /// A text of up to 12 characters the escapes must carry: the language's
    /// own characters (quotes, `$`, `\`, `~`, `#`, braces, wildcards, `,`,
    /// space), control characters and NUL, letters, a character beyond ASCII,
    /// and bytes that are no UTF-8 (kept as characters of the Shell's range).
    fn drawn_text(random: &mut SmallRng) -> WString {
        const SPECIALS: &[u8] = b" \t\n\r\x07\x08\x1b\x7f\0'\"$\\~#{},*?()[]<>&|;%^@!=-_./";
        let mut bytes = Vec::new();
        for _ in 0..random.random_range(0..=12) {
            match random.random_range(0..6) {
                0 | 1 => bytes.push(SPECIALS[random.random_range(0..SPECIALS.len())]),
                2 => bytes.push(random.random_range(b'a'..=b'z')),
                3 => bytes.extend_from_slice("\u{e9}".as_bytes()),
                4 => bytes.push(random.random_range(0x80..=0xff)),
                _ => bytes.push(random.random()),
            }
        }
        bytes2wcstring(&bytes)
    }

    /// fish's escape for double quotes, the oracle of the Shell's: each backslash inserted into
    /// the copy in place, its tail shifted, which takes time quadratic in the text.
    fn escaped_by_insertion(input: &wstr) -> WString {
        let mut result = input.to_owned();
        let mut index = result.len();
        while index > 0 {
            index -= 1;
            if ['\\', '$', '"'].contains(&result.char_at(index)) {
                result.insert(index, '\\');
            }
        }
        result
    }

    /// Verifies: REQ-SHELL-497. Technique: property (drawn texts) and boundary (security review
    /// S2-06's 2 MiB of `$`). Oracle: relation (fish's escape by insertion) and specification
    /// (a backslash before each `$`, in at most twice the room: sizes, no clock; fish's form
    /// takes minutes for it).
    #[test]
    fn an_escape_for_double_quotes_is_fishs_made_in_one_pass() {
        property(
            "an_escape_for_double_quotes_is_fishs_made_in_one_pass",
            drawn_text,
            |text| {
                let escaped = escape_string_for_double_quotes(text);
                let inserted = escaped_by_insertion(text);
                (escaped == inserted)
                    .then_some(())
                    .ok_or(format!("{escaped:?}, by insertion {inserted:?}"))
            },
        );

        let dollars = WString::from_chars(vec!['$'; 2 << 20]);
        let escaped = escape_string_for_double_quotes(&dollars);
        assert_eq!(escaped.len(), 2 * dollars.len());
        assert!(escaped.capacity() <= 2 * escaped.len());
        let mut pairs = escaped.as_char_slice().chunks(2);
        assert!(pairs.all(|pair| pair == ['\\', '$']));
    }

    /// Verifies: REQ-SHELL-329, REQ-SHELL-330. Technique: property (texts of the language's
    /// characters, controls, NUL and bytes that are no UTF-8). Oracle: relation (a text
    /// escaped in a style reads back as itself in the same style).
    #[test]
    fn every_text_escaped_in_a_style_reads_back_as_itself() {
        let unquoted = EscapeFlags {
            no_quoted: true,
            ..EscapeFlags::default()
        };
        let commas = EscapeFlags {
            comma: true,
            ..EscapeFlags::default()
        };
        let styles = [
            (EscapeStringStyle::default(), script()),
            (EscapeStringStyle::Script(unquoted), script()),
            (EscapeStringStyle::Script(commas), script()),
            (EscapeStringStyle::Var, UnescapeStringStyle::Var),
            (EscapeStringStyle::Url, UnescapeStringStyle::Url),
        ];
        property(
            "every_text_escaped_in_a_style_reads_back_as_itself",
            drawn_text,
            |text| {
                styles
                    .iter()
                    .try_for_each(|&(escape_style, unescape_style)| {
                        let escaped = escape_string(text, escape_style);
                        let read = unescape_string(&escaped, unescape_style);
                        (read.as_deref() == Some(&**text))
                            .then_some(())
                            .ok_or(format!(
                                "{escape_style:?} wrote {escaped:?}, read back as {read:?}"
                            ))
                    })
            },
        );
    }

    /// Verifies: REQ-SHELL-329. Technique: partition. Oracle: relation.
    ///
    /// Each text escaped as a variable's name or a URL reads back as itself in the same style.
    #[test]
    fn a_variable_name_and_a_url_escape_read_back_as_their_text() {
        for text in texts() {
            assert_round_trip(&text, EscapeStringStyle::Var, UnescapeStringStyle::Var);
            assert_round_trip(&text, EscapeStringStyle::Url, UnescapeStringStyle::Url);
        }
    }

    /// Verifies: REQ-SHELL-143, REQ-SHELL-329. Technique: partition. Oracle: specification.
    ///
    /// The examples of `string escape`'s documentation: a bell as `\cg`, and `a1 b2` and the
    /// character U+6161 as a variable's name with each other byte as `_`, hex and `_`; a URL
    /// keeps its letters and `/.~-_` and writes other bytes as `%` and hex; a regular
    /// expression's reserved characters take a backslash.
    #[test]
    fn the_documented_escapes_of_each_style() {
        assert_eq!(escape(L!("\x07")), "\\cg");
        assert_eq!(
            escape_string(L!("a1 b2\u{6161}"), EscapeStringStyle::Var),
            "a1_20_b2_E6_85_A1_"
        );
        assert_eq!(escape_string(L!("a_b"), EscapeStringStyle::Var), "a__b");
        assert_eq!(
            escape_string(L!("a b/c.d~e-f_g\u{e9}"), EscapeStringStyle::Url),
            "a%20b/c.d~e-f_g%C3%A9"
        );
        assert_eq!(
            escape_string(L!("a.b*c\n(d)-[e]"), EscapeStringStyle::Regex),
            "a\\.b\\*c\\n\\(d\\)\\-\\[e\\]"
        );
        assert_eq!(escape(L!("\0")), "\\x00");
        assert_eq!(escape(L!("a#b")), "a#b");
        assert_eq!(escape(L!("#b")), "'#b'");
        assert_eq!(escape(L!("")), "''");
    }

    /// Verifies: REQ-SHELL-143. Technique: partition (the error as a caller propagates it
    /// and as a person reads it). Oracle: specification (§5d rule 22: a library's error is
    /// a `std::error::Error` that says its fault).
    #[test]
    fn an_unknown_style_is_an_error_that_says_so() {
        let error: Box<dyn std::error::Error> = EscapeStringStyle::try_from(L!("bogus"))
            .map(|_style| ())
            .expect_err("no style is named bogus")
            .into();
        assert_eq!(error.to_string(), "Invalid escape style");
        assert!(error.source().is_none());
    }

    /// Verifies: REQ-SHELL-143. Technique: partition. Oracle: specification.
    ///
    /// Only the documented styles are known by name, `regex` for escaping alone.
    #[test]
    fn only_the_documented_styles_are_known_by_name() {
        assert_eq!(
            EscapeStringStyle::try_from(L!("script")),
            Ok(EscapeStringStyle::default())
        );
        assert_eq!(
            EscapeStringStyle::try_from(L!("var")),
            Ok(EscapeStringStyle::Var)
        );
        assert_eq!(
            EscapeStringStyle::try_from(L!("url")),
            Ok(EscapeStringStyle::Url)
        );
        assert_eq!(
            EscapeStringStyle::try_from(L!("regex")),
            Ok(EscapeStringStyle::Regex)
        );
        assert_eq!(EscapeStringStyle::try_from(L!("bogus")), Err(UnknownStyle));
        assert_eq!(UnescapeStringStyle::try_from(L!("script")), Ok(script()));
        assert_eq!(
            UnescapeStringStyle::try_from(L!("var")),
            Ok(UnescapeStringStyle::Var)
        );
        assert_eq!(
            UnescapeStringStyle::try_from(L!("url")),
            Ok(UnescapeStringStyle::Url)
        );
        assert_eq!(
            UnescapeStringStyle::try_from(L!("regex")),
            Err(UnknownStyle)
        );
    }

    /// Verifies: REQ-SHELL-143, REQ-SHELL-329. Technique: exhaustive (every byte). Oracle:
    /// specification (the high digit names the byte's sixteens, the low one the rest, each an
    /// upper-case hexadecimal digit; the two digits read back as the byte).
    #[test]
    fn every_byte_is_written_as_its_two_hexadecimal_digits_and_read_back() {
        let digit = |character: char| character.to_digit(16).expect("a hexadecimal digit");
        for byte in 0..=u8::MAX {
            let (high, low) = byte_to_hex(byte);
            assert!(!high.is_lowercase() && !low.is_lowercase(), "{high}{low}");
            assert_eq!(
                (digit(high), digit(low)),
                (u32::from(byte / 16), u32::from(byte % 16))
            );
            assert_eq!(byte_of_digits(digit(high), digit(low)), byte);
        }
    }

    /// Verifies: REQ-SHELL-143. Technique: boundary. Oracle: specification.
    ///
    /// `string unescape` leaves out what is no escape of its style: a URL's `%` without two
    /// hexadecimal digits or a character beyond ASCII, a variable name's `_` at its end or
    /// before one digit only; a doubled `%` or `_` is the character itself.
    #[test]
    fn what_is_no_escape_of_its_style_reads_as_none() {
        let url = |text| unescape_string(text, UnescapeStringStyle::Url);
        assert_eq!(url(L!("%zz")), None);
        assert_eq!(url(L!("%")), None);
        assert_eq!(url(L!("%4")), None);
        assert_eq!(url(L!("\u{e9}")), None);
        assert_eq!(url(L!("%%")).as_deref(), Some(L!("%")));
        assert_eq!(url(L!("a%20b")).as_deref(), Some(L!("a b")));

        let var = |text| unescape_string(text, UnescapeStringStyle::Var);
        assert_eq!(var(L!("a_")), None);
        assert_eq!(var(L!("_4")), None);
        assert_eq!(var(L!("\u{e9}")), None);
        assert_eq!(var(L!("__")).as_deref(), Some(L!("_")));
        assert_eq!(var(L!("a_20_b")).as_deref(), Some(L!("a b")));
    }

    /// Verifies: REQ-SHELL-329. Technique: partition. Oracle: relation.
    ///
    /// An escape for a quote suits it: inside single quotes a single quote and a backslash take
    /// a backslash, inside double quotes also a dollar, and a newline closes and reopens the
    /// quote around `\n`; each reads back as its text between its quotes.
    #[test]
    fn an_escape_for_a_quote_reads_back_between_its_quotes() {
        assert_eq!(
            escape_string_with_quote(L!("a'b\\"), Some('\''), EscapeFlags::default()),
            "a\\'b\\\\"
        );
        assert_eq!(
            escape_string_with_quote(L!("$x\"y"), Some('"'), EscapeFlags::default()),
            "\\$x\\\"y"
        );
        assert_eq!(
            escape_string_with_quote(L!("a\nb"), Some('\''), EscapeFlags::default()),
            "a'\\n'b"
        );
        assert_eq!(
            escape_string_with_quote(L!("a b"), None, EscapeFlags::default()),
            escape(L!("a b"))
        );
        for text in texts() {
            for quote in ['\'', '"'] {
                let mut quoted = WString::new();
                quoted.push(quote);
                quoted.push_utfstr(&escape_string_with_quote(
                    &text,
                    Some(quote),
                    EscapeFlags::default(),
                ));
                quoted.push(quote);
                assert_eq!(
                    unescape_string(&quoted, script()).as_deref(),
                    Some(text.as_ref()),
                    "{quoted:?}"
                );
            }
            let mut quoted = WString::from_str("\"");
            quoted.push_utfstr(&escape_string_for_double_quotes(&text));
            quoted.push('"');
            assert_eq!(
                unescape_string(&quoted, script()).as_deref(),
                Some(text.as_ref()),
                "{quoted:?}"
            );
        }
    }

    /// Verifies: REQ-SHELL-134. Technique: partition. Oracle: specification.
    ///
    /// A symbolic escape shows each control character as its control picture: U+2400 and on
    /// for the C0 controls, U+2421 for delete.
    #[test]
    fn a_symbolic_escape_shows_control_characters_as_their_pictures() {
        let symbolic = EscapeStringStyle::Script(EscapeFlags {
            symbolic: true,
            no_printables: true,
            ..EscapeFlags::default()
        });
        assert_eq!(
            escape_string(L!("\t\n\x08\r\x1b\x7f\x01\x19\0"), symbolic),
            "\u{2409}\u{2424}\u{2408}\u{240d}\u{241b}\u{2421}\u{2401}\u{2419}\u{2400}"
        );
    }

    /// Verifies: REQ-SHELL-449. Technique: decision-table. Oracle: specification.
    ///
    /// An unescaped `*` is a wildcard, `**` the recursive one, and `?` one only while
    /// `qmark-noglob` is off; their backslash-escaped forms are the characters themselves.
    /// Escaping writes a wildcard back as its character and quotes a literal `*`.
    #[test]
    fn unescaped_wildcards_are_wildcards_and_escaped_ones_characters() {
        let read = |text| unescape_string(text, special()).unwrap_or_default();
        assert_eq!(read(L!("*")), WString::from_chars([ANY_STRING]));
        assert_eq!(read(L!("**")), marked("@"));
        assert_eq!(read(L!("\\*")), marked("^*"));
        with_overridden_feature(FeatureFlag::QuestionMarkNoGlob, false, || {
            assert_eq!(read(L!("?")), WString::from_chars([ANY_CHAR]));
            assert_eq!(escape(L!("?")), "'?'");
        });
        with_overridden_feature(FeatureFlag::QuestionMarkNoGlob, true, || {
            assert_eq!(read(L!("?")), L!("?"));
            assert_eq!(escape(L!("?")), "?");
        });
        assert_eq!(
            escape(&WString::from_chars([
                ANY_STRING_RECURSIVE,
                ANY_STRING,
                ANY_CHAR
            ])),
            "***?"
        );
        assert_eq!(escape(L!("*")), "'*'");
    }

    /// Verifies: REQ-SHELL-47. Technique: decision-table. Oracle: specification.
    ///
    /// A brace pair is read as an expansion only with a comma or a variable between its braces;
    /// one with a single item is literal text, its spaces kept.
    #[test]
    fn a_brace_pair_expands_only_with_a_comma_or_a_variable() {
        let read = |text| unescape_string(text, special()).unwrap_or_default();
        assert_eq!(read(L!("{a,b}")), marked("<a|b>"));
        assert_eq!(read(L!("{a}")), L!("{a}"));
        assert_eq!(read(L!("{a b}")), L!("{a b}"));
        assert_eq!(read(L!("{x,{a}}")), marked("<x|{a}>"));
        assert_eq!(read(L!("{$x}")), marked("<%x>"));
    }

    /// Verifies: REQ-SHELL-47. Technique: fault-injection (an outer brace's comma before an
    /// inner brace, where `**`s or byte escapes make the word read shorter than written, as the
    /// fuzz target of brace expansion found on 2026-12-31). Oracle: specification (a brace pair
    /// with a comma between its braces expands, nested pairs each by their own commas).
    ///
    /// A comma of an outer brace pair stays its separator when an inner pair closes, however
    /// much shorter than the input the word reads before it.
    #[test]
    fn an_outer_comma_stays_its_braces_separator_after_an_inner_pair_closes() {
        let read = |text| unescape_string(text, special()).unwrap_or_default();
        assert_eq!(read(L!("{a****,{b,c}}")), marked("<a@@|<b|c>>"));
        assert_eq!(read(L!("{\\x41\\x41,{b,c}}")), marked("<AA|<b|c>>"));
        assert_eq!(read(L!("{\\x41\\x41\\x41,{$y}}")), marked("<AAA|<%y>>"));
        assert_eq!(read(L!("{{\\x41\\x41,{b,c}},d}")), marked("<<AA|<b|c>>|d>"));
        // The two words the fuzz target found, read as the language's text and as the raw
        // characters its report shows: no separator is left outside an expanding pair.
        for word in [
            L!("{a*****,{b,c}d}\\x92\\nf"),
            L!("{a*****,{b,c}d}\u{92}\nf"),
            L!("b~\\~\\\\\\x07Cb=\\\\\\x07Cb{a@a,}x"),
            L!("b~\\~\\\\\x07Cb=\\\\\x07Cb{a@a,}x"),
        ] {
            let read = unescape_string(word, special()).unwrap_or_default();
            assert!(
                separators_lie_inside_expanding_braces(&read),
                "{word:?} read as {read:?}"
            );
        }
    }

    /// Whether every brace separator of `word` stands inside a brace pair read as an
    /// expansion: the begin markers before it outnumber the end markers that close one.
    fn separators_lie_inside_expanding_braces(word: &wstr) -> bool {
        let mut depth = 0_usize;
        word.chars().all(|character| {
            match character {
                BRACE_BEGIN => depth += 1,
                BRACE_END => depth = depth.saturating_sub(1),
                BRACE_SEP => return depth > 0,
                _ => {}
            }
            true
        })
    }

    /// A word of up to 16 pieces of the language's brace syntax: braces, commas, variables,
    /// wildcards, byte escapes that read shorter than written, spaces and letters (no quotes,
    /// inside which a byte escape is no escape); and the same word with each byte escape
    /// written as the letters it stands for.
    fn drawn_brace_word(random: &mut SmallRng) -> (WString, WString) {
        const PIECES: &[(&str, &str)] = &[
            ("{", "{"),
            ("}", "}"),
            (",", ","),
            ("$x", "$x"),
            ("*", "*"),
            ("**", "**"),
            ("\\x41", "A"),
            ("\\x41\\x42", "AB"),
            ("\\,", "\\,"),
            ("\\}", "\\}"),
            (" ", " "),
            ("a", "a"),
            ("~", "~"),
        ];
        let mut word = String::new();
        let mut plain = String::new();
        for _ in 0..random.random_range(0..=16) {
            let (escaped, letters) = PIECES[random.random_range(0..PIECES.len())];
            word.push_str(escaped);
            plain.push_str(letters);
        }
        (WString::from_str(&word), WString::from_str(&plain))
    }

    /// Verifies: REQ-SHELL-47. Technique: property (words of braces, commas, variables,
    /// wildcards and escapes that read shorter than written). Oracle: relation and invariant
    /// (a byte escape reads as the letters it stands for, so the word reads as the same word
    /// written with those letters, its braces and separators at their places; and a brace
    /// separator lies inside a pair read as an expansion, so that the expansion leaves no
    /// marker of the Shell's private range in a word).
    #[test]
    fn a_word_reads_its_braces_alike_with_escapes_or_their_letters() {
        property(
            "a_word_reads_its_braces_alike_with_escapes_or_their_letters",
            drawn_brace_word,
            |(word, plain)| {
                let read = unescape_string(word, special());
                let letters = unescape_string(plain, special());
                let holds = read == letters
                    && read
                        .as_deref()
                        .is_none_or(separators_lie_inside_expanding_braces);
                holds.then_some(()).ok_or(format!(
                    "{word:?} read as {read:?}, its letters as {letters:?}"
                ))
            },
        );
    }

    /// Verifies: REQ-SHELL-5. Technique: boundary. Oracle: specification.
    ///
    /// A backslash that ends the text inside quotes is an unterminated escape, read only where
    /// incomplete escapes are allowed.
    #[test]
    fn a_backslash_at_the_end_inside_quotes_needs_incomplete_escapes() {
        let incomplete = UnescapeStringStyle::Script(UnescapeFlags {
            incomplete: true,
            ..UnescapeFlags::default()
        });
        assert_eq!(unescape_string(L!("'a\\"), script()), None);
        assert_eq!(read(L!("'a\\"), incomplete), "a\\");
        assert_eq!(unescape_string(L!("\"a\\"), script()), None);
        assert!(unescape_string(L!("\"a\\"), incomplete).is_some());
        assert_eq!(read(L!("'it\\'s'"), script()), "it's");
    }

    /// Verifies: REQ-SHELL-5. Technique: boundary. Oracle: specification.
    ///
    /// Outside quotes too, a backslash that ends the text is an unterminated escape, read as
    /// nothing only where incomplete escapes are allowed, and a numeric escape cut short by a
    /// character no digit of it reads the digits before.
    #[test]
    fn a_backslash_at_the_end_outside_quotes_needs_incomplete_escapes() {
        let incomplete = UnescapeStringStyle::Script(UnescapeFlags {
            incomplete: true,
            ..UnescapeFlags::default()
        });
        assert_eq!(unescape_string(L!("a\\"), script()), None);
        assert_eq!(read(L!("a\\"), incomplete), "a");
        assert_eq!(read(L!("\\x4g"), script()), "\x04g");
    }

    /// `text` read in `style`, the empty text where it cannot be read: for the tests whose
    /// readings are not empty.
    fn read(text: &wstr, style: UnescapeStringStyle) -> WString {
        unescape_string(text, style).unwrap_or_default()
    }

    /// Verifies: REQ-SHELL-4. Technique: partition (each quote, with and without the
    /// language's markers, and each kind of backslash inside it). Oracle: specification.
    ///
    /// Quotes are taken away from a word, a separator marking where each stood where the
    /// language's markers are read; inside single quotes a backslash escapes only a backslash
    /// and a single quote, inside double quotes also a dollar and a newline, and another
    /// backslash is itself. A word read as begun inside double quotes ends them at its first.
    #[test]
    fn quotes_are_taken_away_and_a_backslash_in_them_escapes_only_what_they_name() {
        assert_eq!(read(L!("'a\\b'\"c\\d\""), script()), "a\\bc\\d");
        assert_eq!(read(L!("\"a\\\nb\\$\""), script()), "ab$");
        let inside = UnescapeStringStyle::Script(UnescapeFlags {
            initial_double_quotes: true,
            ..UnescapeFlags::default()
        });
        assert_eq!(read(L!("a'b\"c"), inside), "a'bc");
        assert_eq!(read(L!("'a'\"b\""), special()), marked("^a^^b^"));
    }

    /// Verifies: REQ-SHELL-49, REQ-SHELL-50. Technique: partition (unquoted and in double
    /// quotes). Oracle: specification.
    ///
    /// A variable and its slice's brackets are marked for expansion, unquoted and in double
    /// quotes, the quoted variable as one word; a `$` before `(` is a command substitution's
    /// and stays as written.
    #[test]
    fn a_variable_and_its_slice_are_marked_and_a_substitution_left_as_written() {
        assert_eq!(read(L!("$x[1]"), special()), marked("%x(1)"));
        assert_eq!(read(L!("\"$x[1]\""), special()), marked("^&x(1)^"));
        assert_eq!(read(L!("$(a)"), special()), "$(a)");
    }

    /// Verifies: REQ-SHELL-460. Technique: decision-table (the `remove-percent-self` feature
    /// off and on, by a word `%self` alone and in a longer word). Oracle: specification (fish
    /// 4.10.0's manual: with the feature on, `%self` is no longer expanded).
    ///
    /// The word `%self` alone is marked as the Shell's own process while the feature is off,
    /// and is text while it is on and in a longer word.
    #[test]
    fn percent_self_alone_is_the_shells_process_while_its_feature_is_off() {
        with_overridden_feature(FeatureFlag::RemovePercentSelf, false, || {
            let process = WString::from_chars([PROCESS_EXPAND_SELF]);
            assert_eq!(read(L!("%self"), special()), process);
            assert_eq!(read(L!("%self/a"), special()), "%self/a");
        });
        with_overridden_feature(FeatureFlag::RemovePercentSelf, true, || {
            assert_eq!(read(L!("%self"), special()), "%self");
        });
    }

    /// Verifies: REQ-SHELL-134. Technique: partition (a quote, a backslash and a character
    /// the language reads, plainly and symbolically). Oracle: specification (only a control
    /// character is shown as other than itself).
    ///
    /// An escape for showing, printable characters left unescaped, writes quotes and the
    /// language's characters as they are, with no quotes around them; a backslash is doubled
    /// unless shown symbolically, where it is itself too.
    #[test]
    fn an_escape_for_showing_leaves_printable_characters_as_they_are() {
        let shown = |symbolic| {
            EscapeStringStyle::Script(EscapeFlags {
                no_printables: true,
                symbolic,
                ..EscapeFlags::default()
            })
        };
        assert_eq!(escape_string(L!("a'b c\\d"), shown(false)), "a'b c\\\\d");
        assert_eq!(escape_string(L!("a'b c\\d"), shown(true)), "a'b c\\d");
    }

    /// Verifies: REQ-SHELL-332, REQ-SHELL-402. Technique: decision-table
    /// (each kind of terminal path by a `TERM` absent, simple and with a
    /// `-`). Oracle: specification (a console is `/dev/console`, `/dev/dcons`
    /// or `/dev/tty` and `u`, `v` or a digit, with a `TERM` without `-`).
    #[test]
    fn a_console_is_a_virtual_console_path_with_a_simple_or_no_term() {
        let consoles: [&[u8]; 5] = [
            b"/dev/console",
            b"/dev/dcons",
            b"/dev/tty1",
            b"/dev/ttyu0",
            b"/dev/ttyv0",
        ];
        let others: [&[u8]; 4] = [b"/dev/ttyS0", b"/dev/tty", b"/dev/pts/0", b"/dev/consoles"];
        let simple = Some(OsStr::new("vt100"));
        let compound = Some(OsStr::new("xterm-256color"));
        for tty in consoles {
            assert!(is_console(tty, None), "{tty:?}");
            assert!(is_console(tty, simple), "{tty:?}");
            assert!(!is_console(tty, compound), "{tty:?}");
        }
        for tty in others {
            for term in [None, simple, compound] {
                assert!(!is_console(tty, term), "{tty:?} {term:?}");
            }
        }
    }

    /// Verifies: REQ-SHELL-332, REQ-SHELL-402. Technique: partition (a pipe, a
    /// pseudo-terminal's terminal side). Oracle: specification (proc(5): a descriptor's link
    /// in `/proc/self/fd` names the file it is open on, `/dev/pts/<number>` for a
    /// pseudo-terminal's, pts(4)).
    #[test]
    fn a_terminal_is_named_by_its_path_and_a_pipe_by_none() {
        let (reader, _writer) = io::pipe().expect("a pipe is made");
        assert_eq!(terminal_path(&File::from(OwnedFd::from(reader))), None);

        let terminal = pseudo_terminal::open().expect("a pseudo-terminal");
        let side = File::from(
            atomos_syscall::fs::open(
                terminal.path(),
                OFlags::RDWR | OFlags::NOCTTY,
                Mode::empty(),
            )
            .expect("its terminal side is opened"),
        );
        assert_eq!(terminal_path(&side), Some(terminal.path()));
    }

    /// Verifies: REQ-SHELL-332, REQ-SHELL-402. Technique: partition (the test's own standard
    /// input, whatever it is). Oracle: relation (the session's answer is the console rule
    /// applied to its standard input's terminal path and `TERM`, the same when asked again;
    /// no terminal reads as the empty path, which is no console).
    #[test]
    fn the_session_is_a_console_by_its_standard_input_and_term() {
        let path = terminal_path(&io::stdin()).unwrap_or_default();
        let expected = is_console(path.as_os_str().as_bytes(), env::var_os("TERM").as_deref());
        assert!(!is_console(b"", None));
        assert_eq!(is_console_session(), expected);
        assert_eq!(is_console_session(), expected);
    }

    /// Verifies: REQ-SHELL-488. Technique: decision-table (no terminal, no foreground
    /// group, a group, a second group). Oracle: specification (`tcgetpgrp(3)`; the group
    /// held when the Shell started is the first one read).
    #[test]
    fn the_first_foreground_group_read_is_kept_and_nothing_else() {
        let kept = OnceLock::new();
        keep_foreground_group(Err(Errno::NOTTY), &kept);
        keep_foreground_group(Ok(None), &kept);
        assert_eq!(kept.get(), None);
        let first = Pid::from_raw(4_000).expect("a process group's ID");
        let second = Pid::from_raw(5_000).expect("a process group's ID");
        keep_foreground_group(Ok(Some(first)), &kept);
        keep_foreground_group(Ok(Some(second)), &kept);
        assert_eq!(kept.get(), Some(&first));
    }

    /// Verifies: REQ-SHELL-488. Technique: decision-table (nothing kept, the Shell's own
    /// group kept, another group kept). Oracle: specification (`tcsetpgrp(3)` answers
    /// `ENOTTY` for a descriptor that is no terminal; `SIGTTOU` ignored before it, as
    /// `sigaction(2)` reads it back).
    ///
    /// The test leaves `SIGTTOU`'s disposition as it found it.
    #[test]
    fn the_terminal_goes_back_only_to_another_group_with_sigttou_ignored() {
        let before = keeping_sigttou(|| {
            let (_reader, writer) = io::pipe().expect("a pipe is made");
            let nothing = OnceLock::new();
            assert_eq!(give_foreground_back(&writer, &nothing), None);

            let own = OnceLock::new();
            own.set(getpgrp().expect("this process's group"))
                .expect("a group is kept");
            assert_eq!(give_foreground_back(&writer, &own), None);

            let other = OnceLock::new();
            let group = Pid::from_raw(i32::MAX).expect("a process group's ID");
            assert_ne!(getpgrp(), Ok(group));
            other.set(group).expect("a group is kept");
            assert_eq!(
                give_foreground_back(&writer, &other),
                Some(Err(Errno::NOTTY))
            );
            assert_eq!(signal_disposition(Signal::TTOU), Ok(Disposition::Ignored));
        });
        assert_eq!(signal_disposition(Signal::TTOU), Ok(before));
    }

    /// Verifies: REQ-SHELL-488. Technique: state-transition (the Shell's start, then its exit,
    /// on the test's own standard input). Oracle: invariant (the group that held the terminal
    /// at the start holds it after the exit; a standard input that is no terminal stays one
    /// with no group).
    #[test]
    fn the_group_kept_at_the_start_holds_the_terminal_after_the_exit() {
        let disposition = keeping_sigttou(|| {
            let before = tcgetpgrp(io::stdin());
            save_term_foreground_process_group();
            restore_term_foreground_process_group_for_exit();
            assert_eq!(tcgetpgrp(io::stdin()), before);
        });
        assert_eq!(signal_disposition(Signal::TTOU), Ok(disposition));
    }

    /// Runs `body` alone among the tests that change `SIGTTOU`'s disposition and gives back the
    /// one it found (none caught here), by a guard so that a failed `body` does too: each test
    /// leaves the process as it found it. Answers that disposition.
    fn keeping_sigttou(body: impl FnOnce()) -> Disposition {
        static CHANGING_SIGTTOU: Mutex<()> = Mutex::new(());
        let _alone = CHANGING_SIGTTOU
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let before = signal_disposition(Signal::TTOU).expect("SIGTTOU's disposition is read");
        assert_ne!(before, Disposition::Caught);
        let ignored = before == Disposition::Ignored;
        let action = [SignalAction::Default, SignalAction::Ignore][usize::from(ignored)];
        let _give_back = ScopeGuard::new(action, |action| {
            set_signal_action(Signal::TTOU, action).expect("SIGTTOU's disposition is set");
        });
        body();
        before
    }

    /// Verifies: REQ-SHELL-461. Technique: boundary values (the epoch, a
    /// time a second and a half on either side of it). Oracle: specification
    /// (whole seconds, signed by the side of the epoch).
    #[test]
    fn a_time_point_counts_whole_seconds_from_the_epoch_on_either_side() {
        let off = Duration::from_millis(1_500);
        assert_eq!(seconds_since_epoch(UNIX_EPOCH).to_bits(), 0.0_f64.to_bits());
        assert_eq!(
            seconds_since_epoch(UNIX_EPOCH + off).to_bits(),
            1.0_f64.to_bits()
        );
        assert_eq!(
            seconds_since_epoch(UNIX_EPOCH - off).to_bits(),
            (-1.0_f64).to_bits()
        );
    }

    /// Verifies: REQ-SHELL-461. Technique: boundary. Oracle: observation.
    ///
    /// The time point is the system clock's whole seconds since the Unix epoch, read between two
    /// readings of the clock taken around it.
    #[test]
    fn the_time_point_is_the_clocks_whole_seconds_since_the_epoch() {
        let seconds = || {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("the clock reads after 1970")
                .as_secs()
        };
        let before = seconds();
        let now = Duration::try_from_secs_f64(timef()).expect("the clock reads after 1970");
        let after = seconds();
        assert_eq!(now.subsec_nanos(), 0, "{now:?}");
        assert!(
            before <= now.as_secs() && now.as_secs() <= after,
            "{before} <= {now:?} <= {after}"
        );
    }

    /// Verifies: REQ-SHELL-332, REQ-SHELL-402. Technique: partition. Oracle: specification.
    ///
    /// The character hidden input is shown as reads back as it was stored, `*` or U+25CF, and a
    /// stored value that is no character as U+FFFD.
    #[test]
    fn the_hidden_input_character_reads_back_as_stored() {
        let stored = OBFUSCATION_READ_CHAR.load(Ordering::Relaxed);
        for shown in ['*', '\u{25cf}'] {
            OBFUSCATION_READ_CHAR.store(u32::from(shown), Ordering::Relaxed);
            assert_eq!(get_obfuscation_read_char(), shown);
        }
        OBFUSCATION_READ_CHAR.store(0xD800, Ordering::Relaxed);
        assert_eq!(get_obfuscation_read_char(), char::REPLACEMENT_CHARACTER);
        OBFUSCATION_READ_CHAR.store(stored, Ordering::Relaxed);
    }

    /// Verifies: REQ-SHELL-24. Technique: boundary. Oracle: specification.
    ///
    /// Character slices order character by character, then the shorter first; a table sorted
    /// by that order finds each of its entries by name and nothing else.
    #[test]
    fn a_table_sorted_by_name_finds_each_entry_by_it() {
        struct Entry(&'static wstr);
        impl Named for Entry {
            fn name(&self) -> &'static wstr {
                self.0
            }
        }
        const TABLE: &[Entry] = &[Entry(L!("ab")), Entry(L!("abc")), Entry(L!("b"))];
        crate::assert_sorted_by_name!(TABLE, 0);

        let order = |left: &str, right: &str| {
            let left: Vec<char> = left.chars().collect();
            let right: Vec<char> = right.chars().collect();
            compare_char_slices(&left, &right)
        };
        assert_eq!(order("ab", "ab"), std::cmp::Ordering::Equal);
        assert_eq!(order("ab", "abc"), std::cmp::Ordering::Less);
        assert_eq!(order("abc", "ab"), std::cmp::Ordering::Greater);
        assert_eq!(order("b", "abc"), std::cmp::Ordering::Greater);
        assert_eq!(order("abc", "b"), std::cmp::Ordering::Less);
        assert_eq!(order("", ""), std::cmp::Ordering::Equal);
        for entry in TABLE {
            assert!(get_by_sorted_name(entry.0, TABLE).is_some_and(|found| found.0 == entry.0));
        }
        assert!(get_by_sorted_name(L!("a"), TABLE).is_none());
    }

    /// Verifies: REQ-SHELL-463. Technique: fault-injection (the answers of a write a
    /// signal interrupts, of a full descriptor and of a short write, then of a closed
    /// reader). Oracle: specification (POSIX `write`: `EINTR` and `EAGAIN` write nothing, a
    /// short write wrote a part; the loop writes on until every byte is written).
    #[test]
    fn a_write_goes_on_after_eintr_eagain_and_short_writes_and_stops_at_other_errors() {
        let mut answers = vec![
            Err(nix::Error::EINTR),
            Ok(2),
            Err(nix::Error::EAGAIN),
            Err(nix::Error::EINTR),
            Ok(1),
            Ok(3),
        ]
        .into_iter();
        let mut written = Vec::new();
        let result = write_all_retrying(b"abcdef", |rest| {
            let answer = answers
                .next()
                .expect("the loop asks no more than the script answers");
            if let Ok(count) = answer {
                written.extend_from_slice(&rest[..count]);
            }
            answer
        });
        assert_eq!(result, Ok(()));
        assert_eq!(written, b"abcdef");
        assert_eq!(answers.next(), None, "every answer was asked for");

        let mut asked = 0;
        let refused = write_all_retrying(b"abc", |_rest| {
            asked += 1;
            if asked == 1 {
                Err(nix::Error::EINTR)
            } else {
                Err(nix::Error::EPIPE)
            }
        });
        assert_eq!(refused, Err(nix::Error::EPIPE));
        assert_eq!(
            asked, 2,
            "the loop stops at the first error other than EAGAIN and EINTR"
        );
        assert_eq!(
            write_all_retrying(b"", |_rest| Err(nix::Error::EPIPE)),
            Ok(())
        );
    }

    /// Verifies: REQ-SHELL-463 (its reading; the read asked again after `EINTR` is
    /// atomos-syscall's `retry_on_intr`, shown by its own test). Technique: partition (a pipe
    /// that holds bytes, one whose writer has closed, a descriptor that does not wait with
    /// nothing to read). Oracle: specification (POSIX `read`: the bytes written, then nought
    /// at the end of the input; `EAGAIN` from a descriptor with `O_NONBLOCK` and nothing in
    /// it, handed back at once).
    #[test]
    fn a_read_gives_the_bytes_then_the_end_and_hands_back_eagain() {
        let (reader, mut writer) = io::pipe().expect("a pipe is made");
        fcntl_setfl(&reader, OFlags::NONBLOCK).expect("the reader is made non-blocking");
        let mut buffer = [0_u8; 8];
        assert_eq!(
            read_blocked(reader.as_raw_fd(), &mut buffer),
            Err(Errno::AGAIN),
            "an empty pipe that does not wait answers EAGAIN"
        );
        writer
            .write_all(b"abc")
            .expect("the pipe takes three bytes");
        drop(writer);
        assert_eq!(read_blocked(reader.as_raw_fd(), &mut buffer), Ok(3));
        assert_eq!(&buffer[..3], b"abc");
        assert_eq!(
            read_blocked(reader.as_raw_fd(), &mut buffer),
            Ok(0),
            "a pipe whose writer has closed reads as its end"
        );
    }

    /// Verifies: REQ-SHELL-463. Technique: fault-injection (a non-blocking pipe written
    /// past its capacity, so that the descriptor answers `EAGAIN` until a reader drains
    /// it). Oracle: specification (every byte written arrives, in order).
    #[test]
    fn a_full_non_blocking_pipe_is_written_whole_as_its_reader_drains_it() {
        let (reader, writer) = io::pipe().expect("a pipe is made");
        fcntl_setfl(&writer, OFlags::NONBLOCK).expect("the writer is made non-blocking");
        let drained = std::thread::spawn(move || {
            let mut read = Vec::new();
            let mut reader = reader;
            reader
                .read_to_end(&mut read)
                .expect("the pipe is read to its end");
            read
        });
        // Four times the 64 KiB a Linux pipe holds by default.
        let bytes: Vec<u8> = (0..4 * 65_536_u32).map(|at| at.to_le_bytes()[0]).collect();
        write_loop(&writer, &bytes).expect("every byte is written");
        drop(writer);
        assert!(drained.join().expect("the reader ends") == bytes);
    }

    /// Verifies: REQ-SHELL-463. Technique: fault-injection (an end of a pipe not open for
    /// the call, a pipe whose reader has closed). Oracle: specification (POSIX `read` and
    /// `write`: `EBADF` for a descriptor not open for the call; `EPIPE` for a write to a pipe
    /// with no reader, the Rust runtime having set `SIGPIPE` to be ignored).
    ///
    /// Bytes written whole to a pipe are read back as written, and a descriptor that cannot be
    /// written or read, or a pipe no one reads any longer, is said as its error.
    #[test]
    fn bytes_written_to_a_pipe_read_back_and_a_closed_end_is_said() {
        let (reader, writer) = io::pipe().expect("a pipe is made");
        write_loop(&writer, b"hello").expect("the pipe takes five bytes");
        let mut buffer = [0_u8; 16];
        let count = read_blocked(reader.as_raw_fd(), &mut buffer).expect("the pipe is read");
        assert_eq!(&buffer[..count], b"hello");

        assert_eq!(write_loop(&reader, b"x"), Err(nix::Error::EBADF));
        assert_eq!(
            read_blocked(writer.as_raw_fd(), &mut buffer),
            Err(Errno::BADF)
        );
        drop(reader);
        assert_eq!(write_loop(&writer, b"x"), Err(nix::Error::EPIPE));

        let mut read = Vec::new();
        (&b"all of it"[..])
            .read_to_end_interruptible(&mut read)
            .expect("a slice is read");
        assert_eq!(read, b"all of it");
    }

    mod unescape_one {
        use atomos_aosh_widestring::{L, WString, bytes2wcstring, wstr};

        use super::super::unescape_one;

        /// Asserts that `escaped` is one whole escape that reads as `expected`.
        fn test_good(escaped: &wstr, expected: &wstr) {
            let mut unescaped = WString::new();
            let consumed = unescape_one(escaped, &mut unescaped, false, false);
            assert_eq!(consumed, Some(escaped.len()));
            assert_eq!(unescaped, expected, "{escaped} -> {unescaped:?}");
        }

        /// Asserts that `escaped` is no escape.
        fn test_bad(escaped: &wstr) {
            let mut unescaped = WString::new();
            let consumed = unescape_one(escaped, &mut unescaped, false, false);
            assert_eq!(consumed, None, "{escaped} -> {unescaped:?}");
        }

        /// Verifies: REQ-SHELL-143. Technique: boundary. Oracle: specification.
        ///
        /// `\c` and a character from `@` to `~` is the control character of its place in its
        /// row of 32; any other character after it is no escape.
        #[test]
        fn a_control_escape_names_the_control_character_of_its_letter() {
            test_bad(L!("\\c?"));
            test_good(L!("\\c@"), L!("\x00"));
            test_good(L!("\\cA"), L!("\x01"));
            test_good(L!("\\c_"), L!("\x1f"));
            test_good(L!("\\c`"), L!("\x00"));
            test_good(L!("\\ca"), L!("\x01"));
            test_bad(L!("\\c\x7f"));
            test_bad(L!("\\c\u{0080}"));
        }

        /// Verifies: REQ-SHELL-143, REQ-SHELL-330. Technique: boundary. Oracle: specification.
        ///
        /// A numeric escape names its character -- octal up to `\177`, `\u` four hexadecimal
        /// digits, `\U` eight up to the last code point -- or, as `\x` and `\X`, a byte, adjacent
        /// bytes read together as UTF-8; a value beyond its bound, no digit at all and a
        /// character the Shell reserves are no escape.
        #[test]
        fn a_numeric_escape_names_its_character_or_byte() {
            test_good(L!("\\101"), L!("A"));
            test_good(L!("\\177"), L!("\x7f"));
            test_bad(L!("\\200"));
            test_good(L!("\\x41"), L!("A"));
            test_good(L!("\\X41"), L!("A"));
            test_good(L!("\\xc3\\xb6"), L!("\u{f6}"));
            test_good(L!("\\xff"), &bytes2wcstring(b"\xff"));
            test_bad(L!("\\xZZ"));
            test_good(L!("\\u00e9"), L!("\u{e9}"));
            test_good(L!("\\U0001F600"), L!("\u{1f600}"));
            test_good(L!("\\U0010FFFF"), L!("\u{10ffff}"));
            test_bad(L!("\\U00110000"));
            test_bad(L!("\\uFDD0"));
        }

        /// Verifies: REQ-SHELL-143. Technique: partition. Oracle: specification.
        ///
        /// Each letter escape names its character, a backslash before a newline joins the lines,
        /// another character after a backslash is itself, and a backslash at the end is
        /// unterminated.
        #[test]
        fn a_letter_escape_names_its_character() {
            test_good(L!("\\a"), L!("\x07"));
            test_good(L!("\\b"), L!("\x08"));
            test_good(L!("\\e"), L!("\x1b"));
            test_good(L!("\\f"), L!("\x0c"));
            test_good(L!("\\n"), L!("\n"));
            test_good(L!("\\r"), L!("\r"));
            test_good(L!("\\t"), L!("\t"));
            test_good(L!("\\v"), L!("\x0b"));
            test_good(L!("\\\n"), L!(""));
            test_good(L!("\\q"), L!("q"));
            test_bad(L!("\\"));
        }
    }
}
