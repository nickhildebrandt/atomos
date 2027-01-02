// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/common.rs`; the Windows Subsystem for Linux code
//! cut, the program's name falling back to `aosh`; its names by atomos's rules
//! and its tests split by concern.
//!
//! What most parts of the Shell share and no single part owns: the
//! program's name, the terminal modes the Shell runs with, the marks it
//! draws for an omitted newline and hidden input, the names a variable and
//! a function may have, a paragraph broken to the terminal's width, and the
//! flush of the Shell's standard streams.

use std::io::Write as _;
use std::sync::{MutexGuard, OnceLock, PoisonError, atomic::Ordering};

use atomos_aosh_common::{OBFUSCATION_READ_CHAR, is_console_session};
use atomos_aosh_fallback::fish_wcwidth;
use nix::sys::termios::Termios;

use crate::global_safety::{AtomicRef, RelaxedAtomicBool};
use crate::prelude::*;
use crate::terminal::Outputter;
use crate::termsize::Termsize;
use crate::wutil::fish_iswalnum;

/// The directory Cargo builds the Shell in: a Shell running from it reads
/// the sources' `share` and `etc` (`crate::env::config_paths`), and the
/// tests keep their files there.
pub const BUILD_DIR: &str = env!("FISH_RESOLVED_BUILD_DIR");

/// The terminal modes the Shell runs its own line editor with, held while
/// a caller reads or changes them. A holder that panicked leaves the modes
/// as it left them, and the next caller takes them so.
pub fn shell_modes() -> MutexGuard<'static, Termios> {
    crate::reader::SHELL_MODES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// The mark drawn where the output did not end with a newline.
pub fn get_omitted_newline_str() -> &'static str {
    OMITTED_NEWLINE_STR.load()
}

/// The mark drawn where the output did not end with a newline, set at the
/// start by [`init_special_chars_once`].
static OMITTED_NEWLINE_STR: AtomicRef<str> = AtomicRef::new(&"");

/// Whether commands are profiled (`--profile`, `--profile-startup`).
pub static PROFILING_ACTIVE: RelaxedAtomicBool = RelaxedAtomicBool::new(false);

/// The program's name, which the program sets at its start.
pub static PROGRAM_NAME: OnceLock<&'static wstr> = OnceLock::new();

/// The name the Shell has, `aosh` (the coordinator's ruling 7 of
/// 2026-12-29).
const SHELL_NAME: &wstr = L!("aosh");

/// The program's name, which messages that name the program say: the one
/// the program set, and the Shell's own where none was set (the library's
/// tests start no program).
pub fn get_program_name() -> &'static wstr {
    PROGRAM_NAME.get().copied().unwrap_or(SHELL_NAME)
}

/// A check whether the work under way is to be cancelled: true where it
/// is.
pub type CancelChecker = Box<dyn Fn() -> bool>;

/// The mark for an omitted newline and the character hidden input is
/// shown as: plain ASCII on a console, whose font may lack the others.
fn special_chars(console: bool) -> (&'static &'static str, char) {
    if console {
        (&"^J", '*')
    } else {
        // The return symbol and the black circle.
        (&"\u{23ce}", '\u{25cf}')
    }
}

/// Sets the mark for an omitted newline and the character hidden input is
/// shown as, for the terminal the Shell runs on; the environment calls it
/// once the terminal is known.
pub fn init_special_chars_once() {
    let (omitted_newline, obfuscation) = special_chars(is_console_session());
    OMITTED_NEWLINE_STR.store(omitted_newline);
    OBFUSCATION_READ_CHAR.store(u32::from(obfuscation), Ordering::Relaxed);
}

/// Whether `name` may name a function: not empty, not starting with `-`,
/// and, as a function's file is named by it, holding no `/` and no NUL.
#[must_use]
pub fn valid_func_name(name: &wstr) -> bool {
    !(name.is_empty() || name.starts_with('-') || name.contains('/') || name.contains('\0'))
}

/// Writes out what Rust's standard streams keep, so that it reaches the
/// Shell's standard output and error before what comes next: the screen's
/// drawing, a builtin's output handed to its job, or the Shell's own exit.
#[expect(
    clippy::disallowed_methods,
    reason = "the Shell's own standard streams, flushed before the screen draws, before a builtin's output is written to its redirections and after a job's summary was printed, so that nothing the Shell printed through them is left behind"
)]
pub(crate) fn flush_standard_streams() {
    _ = std::io::stdout().flush();
    _ = std::io::stderr().flush();
}

/// An [`Outputter`] taken as a writer of formatted text; its writes cannot
/// fail.
struct OutputterWriteAdapter<'outputter>(&'outputter mut Outputter);

impl std::fmt::Write for OutputterWriteAdapter<'_> {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        self.0.write_bytes(text.as_bytes());
        Ok(())
    }
}

/// Writes the formatted `arguments` to `writer`, as [`write_to_output!`]
/// does. A value whose formatting fails leaves what it wrote before.
pub(crate) fn do_write_to_output(writer: &mut Outputter, arguments: std::fmt::Arguments<'_>) {
    // The adapter never fails; only a value's own formatting can, and what
    // it wrote stays written, as with a terminal.
    _ = std::fmt::write(&mut OutputterWriteAdapter(writer), arguments);
}

/// Writes formatted text to an [`Outputter`], as `write!` writes to a
/// writer, without a result to handle: the terminal's control sequences
/// are written so.
#[macro_export]
macro_rules! write_to_output {
    ($out:expr, $($arguments:tt)*) => {{
        $crate::common::do_write_to_output($out, format_args!($($arguments)*));
    }};
}

/// The paragraph `message` broken into lines that fit the terminal's
/// width: between words, a word wider than a line split with a `-` at the
/// line's end; a newline after it.
#[must_use]
pub fn reformat_for_screen(message: &wstr, termsize: &Termsize) -> WString {
    let mut formatted = WString::new();
    let screen_width = termsize.width();
    let mut start = 0;
    let mut position = start;
    let mut line_width = 0;
    while position < message.len() {
        let mut overflow = false;
        let mut token_width = 0;

        // The word's end, and its width; a word wider than a line ends
        // where the line does.
        while position < message.len()
            && ![' ', '\n', '\r', '\t'].contains(&message.char_at(position))
        {
            let width = fish_wcwidth(message.char_at(position)).unwrap_or_default();
            if token_width + width > screen_width - 1 {
                overflow = true;
                break;
            }
            token_width += width;
            position += 1;
        }

        if position == start {
            // White space, which the line breaks replace.
            position += 1;
        } else if overflow {
            // A word wider than a line, on lines of its own.
            let token = &message[start..position];
            if line_width != 0 {
                formatted.push('\n');
            }
            formatted += &sprintf!("%s-\n", token)[..];
            line_width = 0;
        } else {
            let token = &message[start..position];
            let mut space = usize::from(line_width != 0);
            if line_width + space + token_width > screen_width {
                // A new line, which the word begins without a space.
                formatted.push('\n');
                line_width = 0;
                space = 0;
            }
            if line_width != 0 {
                formatted += L!(" ");
            }
            formatted += token;
            line_width += space + token_width;
        }
        start = position;
    }
    formatted.push('\n');
    formatted
}

/// Whether `character` may stand in a variable's name: a letter, a digit
/// or `_`.
#[must_use]
pub fn valid_var_name_char(character: char) -> bool {
    fish_iswalnum(character) || character == '_'
}

/// Whether `name` may name a variable: not empty, and only letters,
/// digits and `_` (a NUL included is refused).
#[must_use]
pub fn valid_var_name(name: &wstr) -> bool {
    !name.is_empty() && name.chars().all(valid_var_name_char)
}

/// The highest character the escaping tests draw.
#[cfg(test)]
pub(crate) const ESCAPE_TEST_CHAR: usize = 4000;

#[cfg(test)]
mod tests {
    /// The tests of the names a variable and a function may have.
    mod names {
        use crate::common::{valid_func_name, valid_var_name, valid_var_name_char};
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-328. Technique: partition. Oracle: specification.
        /// The oracle: fish 4.10.0's `doc_src/language.rst`, "Variable names", letters, digits and underscores.
        #[test]
        fn a_variable_name_is_letters_digits_and_underscores() {
            for name in ["a", "PATH", "fish_color_cwd", "_", "x1", "\u{e9}t\u{e9}"] {
                assert!(valid_var_name(&WString::from_str(name)), "{name:?}");
            }
            for name in ["", "a-b", "a b", "a.b", "$a", "a\0", "a/b"] {
                assert!(!valid_var_name(&WString::from_str(name)), "{name:?}");
            }
            assert!(valid_var_name_char('_'));
            assert!(!valid_var_name_char('-'));
        }

        /// Verifies: REQ-SHELL-328. Technique: partition. Oracle: specification.
        /// The oracle: fish 4.10.0's `doc_src/cmds/function.rst`: a function is autoloaded from a file of its name.
        #[test]
        fn a_function_name_holds_no_slash_no_nul_and_starts_with_no_dash() {
            for name in ["ls", "a-b", "_x", "fish_prompt", "a.b", "1"] {
                assert!(valid_func_name(&WString::from_str(name)), "{name:?}");
            }
            for name in ["", "-a", "a/b", "/", "a\0b"] {
                assert!(!valid_func_name(&WString::from_str(name)), "{name:?}");
            }
        }
    }

    /// The tests of what the Shell draws and how it names itself.
    mod terminal {
        use std::num::NonZeroU16;

        use atomos_aosh_common::{get_obfuscation_read_char, is_console_session};

        use crate::common::{
            do_write_to_output, get_omitted_newline_str, get_program_name, init_special_chars_once,
            reformat_for_screen, shell_modes, special_chars,
        };
        use crate::prelude::*;
        use crate::terminal::Outputter;
        use crate::termsize::Termsize;
        use crate::tests::prelude::serial;

        /// A terminal `width` columns wide.
        fn terminal_of(width: u16) -> Termsize {
            Termsize::new(
                NonZeroU16::new(width).expect("a width"),
                NonZeroU16::new(24).expect("a height"),
            )
        }

        /// Verifies: REQ-SHELL-331. Technique: boundary. Oracle: invariant.
        /// The oracle: every line at most the width, the words in their order, and every
        /// break needed -- a line, a space and the next line's first word are wider than
        /// the terminal ("bbb cccc" is 8 columns, so at 8 it stays one line).
        #[test]
        fn a_paragraph_is_broken_between_words_to_fit_the_width() {
            for (text, width) in [
                ("one two three", 80),
                ("one two three", 7),
                ("one  two\tthree\nfour", 9),
                ("", 10),
                ("   ", 10),
                ("aaaaaa bbb cccc", 8),
                ("aaa bbb", 7),
            ] {
                let formatted = reformat_for_screen(
                    &WString::from_str(text),
                    &terminal_of(u16::try_from(width).expect("a width")),
                )
                .to_string();
                let columns = |line: &str| line.chars().count();
                let narrow = formatted.lines().all(|line| columns(line) <= width);
                let words: Vec<_> = formatted.split_whitespace().collect();
                let needed =
                    formatted
                        .lines()
                        .zip(formatted.lines().skip(1))
                        .all(|(line, next)| {
                            columns(line) + 1 + next.split(' ').next().map_or(0, columns) > width
                        });
                assert!(
                    narrow && needed && formatted.ends_with('\n'),
                    "{formatted:?}"
                );
                assert_eq!(words, text.split_whitespace().collect::<Vec<_>>());
            }
        }

        /// Verifies: REQ-SHELL-331. Technique: boundary. Oracle: invariant.
        /// The oracle: no line wider than the terminal.
        #[test]
        fn a_word_wider_than_a_line_is_split_with_a_dash() {
            let reformat = |text: &str, width| {
                reformat_for_screen(&WString::from_str(text), &terminal_of(width)).to_string()
            };
            assert_eq!(reformat("abcdefgh", 5), "abcd-\nefgh\n");
            assert_eq!(reformat("ab abcdefgh", 5), "ab\nabcd-\nefgh\n");
            // Wide characters count two columns.
            assert_eq!(
                reformat("\u{4e00}\u{4e00}\u{4e00}", 5),
                "\u{4e00}\u{4e00}-\n\u{4e00}\n"
            );
        }

        /// Verifies: REQ-SHELL-332. Technique: partition. Oracle: specification.
        /// The oracle: fish 4.10.0's `doc_src/cmds/read.rst`, `--silent`, and its
        /// `doc_src/interactive.rst`, the omitted newline.
        #[test]
        fn a_console_gets_ascii_marks() {
            assert_eq!(special_chars(true), (&"^J", '*'));
        }

        /// Verifies: REQ-SHELL-402. Technique: partition. Oracle: specification.
        /// The oracle: fish 4.10.0's `doc_src/cmds/read.rst`, `--silent`, and its
        /// `doc_src/interactive.rst`, the omitted newline.
        #[test]
        fn another_terminal_gets_the_return_symbol_and_the_black_circle() {
            assert_eq!(special_chars(false), (&"\u{23ce}", '\u{25cf}'));
        }

        /// Verifies: REQ-SHELL-332, REQ-SHELL-402. Technique: partition. Oracle: specification.
        /// The oracle: the marks the terminal the test runs on is to get, as
        /// `is_console_session` classes it.
        #[test]
        fn the_marks_set_are_those_of_the_terminal_the_shell_runs_on() {
            let _serial = serial();
            init_special_chars_once();
            let (omitted_newline, obfuscation) = special_chars(is_console_session());
            assert_eq!(get_omitted_newline_str(), *omitted_newline);
            assert_eq!(get_obfuscation_read_char(), obfuscation);
        }

        /// Verifies: REQ-SHELL-333. Technique: partition. Oracle: specification.
        /// The oracle: the coordinator's ruling 7 of 2026-12-29 (the program says `aosh`),
        /// for the fallback alone: where no program set a name, as in the library's tests.
        /// The program's own name, `aosh --version`, is held by the program test
        /// that the Shell's harness crate (the plan's D1) takes over.
        #[test]
        fn the_name_where_no_program_set_one_is_aosh() {
            assert_eq!(get_program_name(), L!("aosh"));
        }

        /// Verifies: REQ-SHELL-411. Technique: partition. Oracle: specification.
        /// The oracle: the standard library's `std::fmt` documentation, the text `format!`
        /// makes of the same format and arguments.
        #[test]
        fn formatted_output_is_written_to_the_outputter() {
            let mut outputter = Outputter::new_buffering();
            do_write_to_output(&mut outputter, format_args!("\x1b[{}S", 3));
            crate::write_to_output!(&mut outputter, "{}", "!");
            assert_eq!(outputter.contents(), b"\x1b[3S!");
        }

        /// Verifies: REQ-SHELL-410. Technique: state-transition. Oracle: invariant.
        /// The oracle: while one caller holds the modes, no other takes them; once
        /// released, they are taken again.
        #[test]
        fn the_shell_s_terminal_modes_are_held_by_one_caller_at_a_time() {
            let modes = shell_modes();
            assert!(crate::reader::SHELL_MODES.try_lock().is_err());
            drop(modes);
            drop(shell_modes());
        }
    }

    /// The tests of escaping and unescaping, fish's own (fish 4.10.0's
    /// `src/common.rs`), of `atomos-aosh-common`'s functions.
    mod escaping {
        use atomos_aosh_common::{
            EscapeFlags, EscapeStringStyle, UnescapeStringStyle, escape_string,
            escape_string_with_quote, unescape_string,
        };
        use rand::RngExt as _;

        use crate::common::ESCAPE_TEST_CHAR;
        use crate::prelude::*;
        use crate::tests::prelude::{property, serial, test_init};

        /// Verifies: REQ-SHELL-329. Technique: partition. Oracle: specification.
        /// The oracle: fish's own test: `test_escape_string`, fish 4.10.0.
        #[test]
        fn a_regular_expression_escape_matches_the_text_literally() {
            for (text, escaped) in [
                ("hello world!", "hello world!"),
                (".ext", "\\.ext"),
                ("{word}", "\\{word\\}"),
                ("hola-mundo", "hola\\-mundo"),
                ("$17.42 is your total?", "\\$17\\.42 is your total\\?"),
                ("not really escaped\\?", "not really escaped\\\\\\?"),
            ] {
                assert_eq!(
                    escape_string(&WString::from_str(text), EscapeStringStyle::Regex),
                    WString::from_str(escaped)
                );
            }
        }

        /// Verifies: REQ-SHELL-329. Technique: partition. Oracle: specification.
        /// The oracle: fish's own test: `test_unescape_sane`, fish 4.10.0.
        #[test]
        fn quotes_and_escapes_unescape_as_the_language_reads_them() {
            for (text, unescaped) in [
                ("abcd", "abcd"),
                ("'abcd'", "abcd"),
                ("'abcd\\n'", "abcd\\n"),
                ("\"abcd\\n\"", "abcd\\n"),
                ("\\143", "c"),
                ("'\\143'", "\\143"),
                ("\\n", "\n"),
            ] {
                let output =
                    unescape_string(&WString::from_str(text), UnescapeStringStyle::default());
                assert_eq!(output, Some(WString::from_str(unescaped)), "{text:?}");
            }
        }

        /// Verifies: REQ-SHELL-329. Technique: partition. Oracle: specification.
        /// The oracle: fish's own test: `test_escape_var`, fish 4.10.0.
        #[test]
        fn a_variable_name_escape_writes_other_characters_in_hexadecimal() {
            for (text, escaped) in [
                (" a", "_20_a"),
                ("a B ", "a_20_42_20_"),
                ("a b ", "a_20_b_20_"),
                (" B", "_20_42_"),
                (" f", "_20_f"),
                (" 1", "_20_31_"),
                ("a\nghi_", "a_0A_ghi__"),
            ] {
                assert_eq!(
                    escape_string(&WString::from_str(text), EscapeStringStyle::Var),
                    WString::from_str(escaped)
                );
            }
        }

        /// Texts of up to 200 characters below [`ESCAPE_TEST_CHAR`], 80 of
        /// them, escaped in `escape` and unescaped in `unescape`, each the
        /// text again.
        fn escaping_round_trips(
            name: &str,
            escape: EscapeStringStyle,
            unescape: UnescapeStringStyle,
        ) {
            property(
                name,
                |random| {
                    (0..80)
                        .map(|_| {
                            (0..random.random_range(0..=200))
                                .filter_map(|_| {
                                    u32::try_from(random.random_range(1..=ESCAPE_TEST_CHAR))
                                        .ok()
                                        .and_then(char::from_u32)
                                })
                                .collect::<WString>()
                        })
                        .collect::<Vec<_>>()
                },
                |texts| {
                    texts
                        .iter()
                        .find(|text| {
                            unescape_string(&escape_string(text, escape), unescape).as_ref()
                                != Some(*text)
                        })
                        .map_or(Ok(()), |text| Err(format!("{text:?} does not come back")))
                },
            );
        }

        /// Verifies: REQ-SHELL-329. Technique: property. Oracle: relation.
        /// The oracle: fish's own test: `test_escape_random_script`, fish 4.10.0.
        #[test]
        fn a_script_escape_unescapes_to_the_text() {
            escaping_round_trips(
                "a_script_escape_unescapes_to_the_text",
                EscapeStringStyle::default(),
                UnescapeStringStyle::default(),
            );
        }

        /// Verifies: REQ-SHELL-329. Technique: property. Oracle: relation.
        /// The oracle: fish's own test: `test_escape_random_var`, fish 4.10.0.
        #[test]
        fn a_variable_name_escape_unescapes_to_the_text() {
            escaping_round_trips(
                "a_variable_name_escape_unescapes_to_the_text",
                EscapeStringStyle::Var,
                UnescapeStringStyle::Var,
            );
        }

        /// Verifies: REQ-SHELL-329. Technique: property. Oracle: relation.
        /// The oracle: fish's own test: `test_escape_random_url`, fish 4.10.0.
        #[test]
        fn a_url_escape_unescapes_to_the_text() {
            escaping_round_trips(
                "a_url_escape_unescapes_to_the_text",
                EscapeStringStyle::Url,
                UnescapeStringStyle::Url,
            );
        }

        /// Verifies: REQ-SHELL-329. Technique: partition. Oracle: specification.
        /// The oracle: fish's own test: `test_escape_no_printables`, fish 4.10.0;
        /// fish-shell issue 3892.
        #[test]
        fn an_escape_without_printables_escapes_backslashes_too() {
            let text = L!("line 1\\n\nline 2").to_owned();
            let escaped = escape_string(
                &text,
                EscapeStringStyle::Script(EscapeFlags {
                    no_printables: true,
                    no_quoted: true,
                    ..EscapeFlags::default()
                }),
            );
            assert_eq!(
                unescape_string(&escaped, UnescapeStringStyle::default()),
                Some(text)
            );
        }

        /// Verifies: REQ-SHELL-329. Technique: decision-table. Oracle: specification.
        /// The oracle: fish's own test: `test_escape_quotes`, fish 4.10.0.
        #[test]
        fn a_text_is_escaped_for_the_quote_it_stands_in() {
            let _serial = serial();
            test_init();
            // The text, the quote it stands in, whether it is written
            // unquoted, whether a tilde stays, and the escape.
            for (text, quote, no_quoted, no_tilde, escaped) in [
                ("abc~def", None, false, false, "'abc~def'"),
                ("abc~def", None, false, true, "abc~def"),
                ("~abc", None, false, false, "'~abc'"),
                ("~abc", None, false, true, "~abc"),
                ("abc", None, true, false, "abc"),
                ("abc~def", None, true, false, "abc\\~def"),
                ("abc~def", None, true, true, "abc~def"),
                ("abc\\~def", None, true, false, "abc\\\\\\~def"),
                ("abc\\~def", None, true, true, "abc\\\\~def"),
                ("~abc", None, true, false, "\\~abc"),
                ("~abc", None, true, true, "~abc"),
                ("~abc|def", None, true, false, "\\~abc\\|def"),
                ("|abc~def", None, true, false, "\\|abc\\~def"),
                ("|abc~def", None, true, true, "\\|abc~def"),
                ("foo\nbar", None, true, false, "foo\\nbar"),
                // A tilde is not expanded inside quotes.
                ("abc", Some('\''), true, false, "abc"),
                ("abc\\def", Some('\''), true, false, "abc\\\\def"),
                ("abc'def", Some('\''), true, false, "abc\\'def"),
                ("~abc'def", Some('\''), true, false, "~abc\\'def"),
                ("~abc'def", Some('\''), true, true, "~abc\\'def"),
                ("foo\nba'r", Some('\''), true, false, "foo'\\n'ba\\'r"),
                ("foo\\\\bar", Some('\''), true, false, "foo\\\\\\\\bar"),
                ("abc", Some('"'), true, false, "abc"),
                ("abc\\def", Some('"'), true, false, "abc\\\\def"),
                ("~abc'def", Some('"'), true, false, "~abc'def"),
                ("~abc'def", Some('"'), true, true, "~abc'def"),
                ("foo\nba'r", Some('"'), true, false, "foo\"\\n\"ba'r"),
                ("foo\\\\bar", Some('"'), true, false, "foo\\\\\\\\bar"),
            ] {
                let flags = EscapeFlags {
                    no_quoted,
                    no_tilde,
                    ..EscapeFlags::default()
                };
                assert_eq!(
                    escape_string_with_quote(&WString::from_str(text), quote, flags),
                    WString::from_str(escaped),
                    "{text:?} in {quote:?}"
                );
            }
        }
    }

    /// The tests of bytes read into the Shell's text and written back,
    /// fish's own (fish 4.10.0's `src/common.rs`), of
    /// `atomos-aosh-widestring`'s functions.
    mod bytes {
        use atomos_aosh_widestring::{
            ENCODE_DIRECT_BASE, ENCODE_DIRECT_END, bytes2wcstring, decode_with_replacement,
            wcs2bytes,
        };
        use rand::{Rng as _, RngExt as _};

        use crate::prelude::*;
        use crate::tests::prelude::property;

        /// Verifies: REQ-SHELL-330. Technique: property. Oracle: relation.
        /// The oracle: fish's own test: `test_convert`, fish 4.10.0.
        #[test]
        fn any_bytes_read_as_text_are_written_back_unchanged() {
            property(
                "any_bytes_read_as_text_are_written_back_unchanged",
                |random| {
                    (0..80)
                        .map(|_| {
                            let mut bytes = vec![0; random.random_range(0..=200)];
                            random.fill_bytes(&mut bytes);
                            bytes
                        })
                        .collect::<Vec<_>>()
                },
                |samples| {
                    samples
                        .iter()
                        .find(|bytes| wcs2bytes(&bytes2wcstring(bytes)) != **bytes)
                        .map_or(Ok(()), |bytes| Err(format!("{bytes:x?}")))
                },
            );
        }

        /// Verifies: REQ-SHELL-330. Technique: partition. Oracle: specification.
        /// The oracle: fish's own test: `test_convert_nulls`, fish 4.10.0.
        #[test]
        fn an_embedded_nul_survives_the_conversions() {
            let input = L!("AAA\0BBB");
            let bytes = wcs2bytes(input);
            assert_eq!(bytes, b"AAA\0BBB");
            assert_eq!(bytes2wcstring(&bytes), input);
        }

        /// Verifies: REQ-SHELL-330. Technique: boundary. Oracle: specification.
        /// The oracle: fish's own test: `test_convert_ascii`, fish 4.10.0.
        #[test]
        fn ascii_at_every_alignment_survives_the_conversions() {
            let mut bytes: Vec<u8> = (0..4096_u16)
                .map(|index| b'0' + u8::try_from(index % 10).expect("a digit"))
                .collect();
            for left in 0..16 {
                for right in 0..16 {
                    let input = &bytes[left..bytes.len() - right];
                    assert_eq!(wcs2bytes(&bytes2wcstring(input)), input);
                }
            }
            // A byte that is no UTF-8 at each place.
            for index in 0..bytes.len() {
                let saved = bytes[index];
                bytes[index] = 0xf7;
                assert_eq!(wcs2bytes(&bytes2wcstring(&bytes)), bytes);
                bytes[index] = saved;
            }
        }

        /// Verifies: REQ-SHELL-330. Technique: boundary. Oracle: specification.
        /// The oracle: fish's own test: `test_convert_private_use`, fish 4.10.0;
        /// fish-shell issue 7723.
        #[test]
        fn text_in_the_private_use_range_the_shell_uses_for_bytes_comes_back() {
            for character in ENCODE_DIRECT_BASE..ENCODE_DIRECT_END {
                let mut encoded = [0_u8; 4];
                let bytes = character.encode_utf8(&mut encoded).as_bytes();
                // Each byte is held directly, so that the text comes back.
                let text = bytes2wcstring(bytes);
                assert_eq!(text.len(), bytes.len());
                assert_eq!(wcs2bytes(&text), bytes);
            }
        }

        /// Verifies: REQ-SHELL-330. Technique: decision-table. Oracle: specification.
        /// The oracle: fish's own test: `test_decode`, fish 4.10.0.
        #[test]
        fn text_decodes_alike_from_either_end_bytes_that_are_no_utf8_replaced() {
            let replacement = '\u{fffd}';
            for (input, expected) in [
                (&b"asdf"[..], vec!['a', 's', 'd', 'f']),
                ("\u{f630}".as_bytes(), vec!['\u{f630}']),
                (&[0xff], vec![replacement]),
                (&[0xef, 0x98, 0x80], vec!['\u{f600}']),
                (
                    &[0xef, 0xef, 0x98, 0x80, 0x61],
                    vec![replacement, '\u{f600}', 'a'],
                ),
                (&[0x98, 0xef, 0xef, 0x80], vec![replacement; 4]),
                (&[0xff, 0xef, 0x98, 0x80], vec![replacement, '\u{f600}']),
            ] {
                let encoded = bytes2wcstring(input);
                let forward: Vec<char> = decode_with_replacement(&encoded).collect();
                assert_eq!(forward, expected);
                let backward: Vec<char> = decode_with_replacement(&encoded).rev().collect();
                assert_eq!(backward, expected.iter().copied().rev().collect::<Vec<_>>());

                // From both ends in turn.
                let mut decoder = decode_with_replacement(&encoded);
                let mut front = vec![];
                let mut back = vec![];
                while let Some(character) = decoder.next() {
                    front.push(character);
                    let Some(character) = decoder.next_back() else {
                        break;
                    };
                    back.push(character);
                }
                assert_eq!((decoder.next(), decoder.next_back()), (None, None));
                front.extend(back.into_iter().rev());
                assert_eq!(front, expected);
            }
        }
    }
}
