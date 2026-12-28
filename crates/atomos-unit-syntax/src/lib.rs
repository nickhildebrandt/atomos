// SPDX-License-Identifier: Apache-2.0

//! The one reader of systemd's unit files' syntax, as systemd reads it
//! (CONTRIBUTING §5d rule 28: one owner a format): a file's lines ended
//! and joined ([`unit_lines`], systemd.syntax(7)), and the commands of a
//! command line -- an `Exec*=` value -- split, unescaped, prefixed and
//! specified ([`unit_commands`], systemd.service(5) "Command lines",
//! systemd.unit(5) "Specifiers"), each step faithful to systemd's own
//! code: `read_line_full`, `config_parse`, `config_parse_exec`,
//! `extract_first_word`, `cunescape_one`, `unit_full_printf` and
//! `replace_env_argv`.
//!
//! Its readers:
//!
//! - the build's engine, which draws the edges a unit's programs make
//!   (`atomos-engine`'s `units::reader`, REQ-IMAGE-7) and knows which files
//!   of a tree are units, and of which unit;
//! - the tests' harness, which reads a unit's start lines as the words its
//!   program receives (`atomos_testkit::command_line`, REQ-ARG-17).
//!
//! What only the machine decides -- a variable, a specifier the unit's
//! name or the system's directories do not determine -- is never guessed:
//! it stands as [`UNKNOWN`] in the word, and a program that holds it is
//! refused ([`Error::FilledIn`]).
//!
//! A package's unit is anybody's text: the reading is fuzzed as
//! `split_unit_commands` (§7, every parser boundary).
//!
//! ```
//! use atomos_unit_syntax::{Unit, unit_commands, unit_lines};
//!
//! let lines = unit_lines("[Service]\n# a comment\nExecStart=-/usr/bin/a \\\n  --instance=%i\n");
//! assert_eq!(lines, ["[Service]", "ExecStart=-/usr/bin/a    --instance=%i"]);
//! let unit = Unit {
//!     name: Some("a@b.service".to_owned()),
//!     system: true,
//! };
//! let value = lines[1].split_once('=').map_or("", |(_, value)| value);
//! let commands = unit_commands(value, &unit)?;
//! assert_eq!(commands[0].prefixes, "-");
//! assert_eq!(commands[0].words, ["/usr/bin/a", "--instance=b"]);
//! # Ok::<(), atomos_unit_syntax::Error>(())
//! ```

#![forbid(unsafe_code)]

/// Why the reader does not take a command line as systemd reads it: what
/// systemd refuses, warns of, or reads otherwise than written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A program only the machine determines.
    #[error("only the machine determines the program {word:?}")]
    FilledIn {
        /// The word, as the line writes it.
        word: String,
    },
    /// A quote never closed.
    #[error("{what} is never closed")]
    Unclosed {
        /// What is open.
        what: String,
    },
    /// An escape systemd does not decode.
    #[error("{escape} is no escape systemd decodes")]
    Escape {
        /// The escape.
        escape: String,
    },
    /// A `%` before a letter or a digit its table does not hold.
    #[error("{word:?} holds a specifier systemd does not know")]
    Specifier {
        /// The word.
        word: String,
    },
}

/// The blanks systemd parts words at (`WHITESPACE`).
const BLANKS: [char; 4] = [' ', '\t', '\n', '\r'];

/// What a word holds where only the machine fills it in: a variable, a
/// specifier the unit does not determine. systemd refuses a NUL byte in a
/// word, so it stands for nothing a file says.
pub const UNKNOWN: char = '\0';

/// The lines of a file as systemd's `read_line_full` ends them, for units
/// and udev's rules alike: at a run of a newline, a carriage return and a
/// NUL, each at most once and a NUL last -- `\n\r`, `\r\n`, `\n\0` and
/// `\r\n\0` are one end each, `\n\n` two.
fn read_lines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let end = rest.find(['\n', '\r', '\0']).unwrap_or(rest.len());
        lines.push(&rest[..end]);
        let mut seen = String::new();
        let ending = rest[end..]
            .chars()
            .take_while(|character| {
                let ends = matches!(character, '\n' | '\r' | '\0')
                    && !seen.contains(*character)
                    && !seen.contains('\0');
                seen.push(*character);
                ends
            })
            .count();
        rest = &rest[end + ending..];
    }
    lines
}

/// The lines of a unit file, each whole, as systemd's parser joins them
/// (`config_parse`): a line whose first character past its blanks is `#`
/// or `;` is a comment, inside a continued line too, where it neither ends
/// nor joins it; a line that ends in a backslash not itself escaped goes
/// on in the next, the backslash a blank. Each line's blanks at both ends
/// are taken off; an empty line is kept.
#[must_use]
pub fn unit_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut continued: Option<String> = None;
    for line in read_lines(text) {
        if line.trim_start_matches(BLANKS).starts_with(['#', ';']) {
            continue;
        }
        let mut joined = continued.take().unwrap_or_default();
        joined.push_str(line);
        let backslashes = joined.len() - joined.trim_end_matches('\\').len();
        if backslashes % 2 == 1 {
            joined.pop();
            joined.push(' ');
            continued = Some(joined);
            continue;
        }
        lines.push(joined.trim_matches(BLANKS).to_owned());
    }
    lines.extend(continued.map(|joined| joined.trim_matches(BLANKS).to_owned()));
    lines
}

/// The unit a command line is of, as its specifiers need it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unit {
    /// Its name, `name.service` or `name@instance.service`: none where it
    /// is not known -- a drop-in over every unit of a type (`service.d`),
    /// a line read without its file --, so that each specifier of the name
    /// is one only the machine fills in.
    pub name: Option<String>,
    /// Whether the system's service manager runs it, which fixes the
    /// directories its specifiers name (`%t`, `%S`, `%C`, `%L`, `%E`,
    /// `%h`); a person's manager's are the machine's to fill in.
    pub system: bool,
}

/// One command of a unit's command line: its prefixes and the words the
/// service manager hands the program, the program first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitCommand {
    /// Its prefixes, each once, as systemd takes them: `-`, `@`, `:`, `|`,
    /// `+` and `!`.
    pub prefixes: String,
    /// Its words: the program, then its arguments -- for `@` without the
    /// process's own name, which is no argument.
    pub words: Vec<String>,
}

/// The commands of a unit's command line `value`, an `Exec*=` value, as
/// systemd reads them (`config_parse_exec`, systemd.service(5) "Command
/// lines"): words split and decoded as `extract_first_word` decodes them,
/// a lone `;` between two commands, `\;` a word `;`; each command's
/// prefixes taken off its first word, each once, as systemd takes them;
/// specifiers resolved as `unit_full_printf` resolves them -- those the
/// unit determines --, and a word a variable fills in known for one only the
/// machine fills in ([`UNKNOWN`]), but under `:`, which hands every `$`
/// on as written.
///
/// # Errors
///
/// Why systemd does not read it as written: an escape it does not decode,
/// a quote not closed, a specifier it does not know, a program only the
/// machine determines.
pub fn unit_commands(value: &str, unit: &Unit) -> Result<Vec<UnitCommand>, Error> {
    let mut commands = Vec::new();
    let mut rest = value;
    while let Some(first) = unit_word(&mut rest)? {
        if first == ";" {
            continue;
        }
        let prefixes = unit_prefixes(&first);
        let program = specified(&first[prefixes.len()..], |specifier| {
            unit_specifier(specifier, unit)
        })?;
        if program.contains(UNKNOWN) {
            return Err(Error::FilledIn { word: first });
        }
        let mut words = vec![program];
        loop {
            let left = rest.trim_start_matches(BLANKS);
            if let Some(after) = left.strip_prefix(';')
                && (after.is_empty() || after.starts_with(BLANKS))
            {
                rest = after;
                break;
            }
            if let Some(after) = left.strip_prefix("\\;")
                && (after.is_empty() || after.starts_with(BLANKS))
            {
                words.push(";".to_owned());
                rest = after;
                continue;
            }
            let Some(word) = unit_word(&mut rest)? else {
                break;
            };
            let word = specified(&word, |specifier| unit_specifier(specifier, unit))?;
            words.push(if prefixes.contains(':') {
                word
            } else {
                substituted(&word)
            });
        }
        // `@` hands the process a name of its own, the second word, which
        // is no argument -- but for one a variable fills in, which may be
        // several words, the rest of them arguments: kept, for whatever it
        // may hand a wrapper.
        if prefixes.contains('@') && words.get(1).is_some_and(|name| !name.contains(UNKNOWN)) {
            words.remove(1);
        }
        commands.push(UnitCommand { prefixes, words });
    }
    Ok(commands)
}

/// The prefixes of a command's first word, as systemd takes them: `-`,
/// `@`, `:` and `|` once each, `+` where no `+` or `!` came before it, `!`
/// twice at most and never after `+`. What follows is the program.
fn unit_prefixes(first: &str) -> String {
    let mut taken = String::new();
    for character in first.chars() {
        let free = match character {
            '-' | '@' | ':' | '|' => !taken.contains(character),
            '+' => !taken.contains(['+', '!']),
            '!' => !taken.contains('+') && taken.matches('!').count() < 2,
            _ => false,
        };
        if !free {
            break;
        }
        taken.push(character);
    }
    taken
}

/// The next word of a unit's command line, as systemd's
/// `extract_first_word(EXTRACT_UNQUOTE | EXTRACT_CUNESCAPE)` takes it: past
/// the blanks before it, up to the next blank outside quotes, a quote
/// anywhere in it opening a part that runs to the same quote, and every
/// backslash, inside quotes too, an escape ([`unescaped`]). None where only
/// blanks are left.
///
/// # Errors
///
/// What systemd warns of and reads otherwise than written: an escape it
/// does not decode, a quote not closed.
fn unit_word(rest: &mut &str) -> Result<Option<String>, Error> {
    let text = rest.trim_start_matches(BLANKS);
    if text.is_empty() {
        *rest = text;
        return Ok(None);
    }
    let mut word = Vec::new();
    let mut quote: Option<char> = None;
    let mut characters = text.chars();
    *rest = "";
    while let Some(character) = characters.next() {
        match (quote, character) {
            (_, '\\') => word.extend(unescaped(&mut characters)?),
            (Some(open), _) if character == open => quote = None,
            (None, '\'' | '"') => quote = Some(character),
            (None, _) if BLANKS.contains(&character) => {
                *rest = characters.as_str();
                break;
            }
            _ => word.extend(character.encode_utf8(&mut [0; 4]).bytes()),
        }
    }
    if let Some(open) = quote {
        return Err(Error::Unclosed {
            what: format!("a {open} it opens"),
        });
    }
    Ok(Some(text_of(&word)))
}

/// The bytes the escape after a backslash stands for, the backslash taken,
/// as systemd's `cunescape_one` decodes it (systemd.syntax(7)): `\a`, `\b`,
/// `\f`, `\n`, `\r`, `\t`, `\v`, `\\`, `\"`, `\'`, `\s` (a blank), `\xHH`,
/// `\nnn` in octal, `\uHHHH` -- any code but 0, as UTF-8 encodes it,
/// a surrogate too -- and `\UHHHHHHHH`, a character's code alone.
///
/// # Errors
///
/// An escape that is none of these, or that decodes to a NUL byte, a byte
/// past 255, or for `\U` no character.
fn unescaped(characters: &mut std::str::Chars<'_>) -> Result<Vec<u8>, Error> {
    let digits = |characters: &mut std::str::Chars<'_>, count: usize, radix: u32| {
        (0..count).try_fold(0_u32, |value, _| {
            characters
                .next()
                .and_then(|digit| digit.to_digit(radix))
                .map(|digit| value * radix + digit)
        })
    };
    let Some(escape) = characters.next() else {
        return Err(undecoded("a backslash at the end"));
    };
    let byte = |value: u8| Ok(vec![value]);
    match escape {
        'a' => byte(0x07),
        'b' => byte(0x08),
        'f' => byte(0x0c),
        'n' => byte(b'\n'),
        'r' => byte(b'\r'),
        't' => byte(b'\t'),
        'v' => byte(0x0b),
        's' => byte(b' '),
        '\\' | '"' | '\'' => byte(escape as u8),
        'x' => match digits(characters, 2, 16).and_then(|value| u8::try_from(value).ok()) {
            Some(value) if value != 0 => byte(value),
            _ => Err(undecoded("\\x of other than two hexadecimal digits, or 00")),
        },
        '0'..='7' => {
            let first = escape.to_digit(8).unwrap_or(0);
            match digits(characters, 2, 8).map(|rest| first * 64 + rest) {
                Some(value @ 1..=255) => byte(u8::try_from(value).unwrap_or(0)),
                _ => Err(undecoded(
                    "an octal escape of other than three digits, 001 to 377",
                )),
            }
        }
        'u' => match digits(characters, 4, 16) {
            Some(code @ 1..) => Ok(encoded(code)),
            _ => Err(undecoded(
                "\\u of other than four hexadecimal digits, or 0000",
            )),
        },
        'U' => match digits(characters, 8, 16).filter(|code| *code != 0 && a_character(*code)) {
            Some(code) => Ok(encoded(code)),
            None => Err(undecoded(
                "\\U of other than eight hexadecimal digits of a character",
            )),
        },
        other => Err(undecoded(&format!("\\{other}"))),
    }
}

/// The error of the escape `what`.
fn undecoded(what: &str) -> Error {
    Error::Escape {
        escape: what.to_owned(),
    }
}

/// The UTF-8 bytes of `code`, below U+110000, as systemd's
/// `utf8_encode_unichar` writes them: a surrogate's three bytes too.
fn encoded(code: u32) -> Vec<u8> {
    let byte = |value: u32| u8::try_from(value & 0xFF).unwrap_or(0);
    match code {
        0..=0x7F => vec![byte(code)],
        0x80..=0x7FF => vec![byte(0xC0 | (code >> 6)), byte(0x80 | (code & 0x3F))],
        0x800..=0xFFFF => vec![
            byte(0xE0 | (code >> 12)),
            byte(0x80 | ((code >> 6) & 0x3F)),
            byte(0x80 | (code & 0x3F)),
        ],
        _ => vec![
            byte(0xF0 | (code >> 18)),
            byte(0x80 | ((code >> 12) & 0x3F)),
            byte(0x80 | ((code >> 6) & 0x3F)),
            byte(0x80 | (code & 0x3F)),
        ],
    }
}

/// The text of a decoded word's `bytes`: where they are no UTF-8, each
/// sequence that is none the replacement character. Such a word names no
/// file of a tree, whose paths are text, as the bytes name no file of the
/// image: a program that is not there, which runs nothing.
fn text_of(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Whether `code` is a character systemd's `unichar_is_valid` takes: no
/// surrogate, no noncharacter, below U+110000.
const fn a_character(code: u32) -> bool {
    code < 0x11_0000
        && (code & 0xFFFF_F800) != 0xD800
        && (code < 0xFDD0 || code > 0xFDEF)
        && (code & 0xFFFE) != 0xFFFE
}

/// The specifiers systemd knows of a unit (systemd.unit(5) "Specifiers").
const SPECIFIERS: &str = "aAbBCdDEfgGhHiIjJlLmMnNopPqsStTuUvVwWyY";

/// `word` with its specifiers resolved by `table`, as systemd's one walk
/// of every table resolves them (`specifier_printf`, src/shared/specifier.c
/// of systemd 257): `%%` is a `%`; `%` and a specifier the table holds is
/// what the table says it stands for, nothing where that is empty; `%` and
/// any other character but a letter or a digit stays as it is, and so
/// does a `%` that ends the word. `table` is what a specifier stands for,
/// `None` where the table does not hold it: a unit's (`unit_full_printf`,
/// [`unit_commands`]) or another of systemd's formats' own, as
/// tmpfiles.d's.
///
/// # Errors
///
/// A `%` before a letter or a digit the table does not hold (systemd's
/// `-EBADSLT`).
pub fn specified(word: &str, table: impl Fn(char) -> Option<String>) -> Result<String, Error> {
    let mut resolved = String::new();
    let mut characters = word.chars();
    while let Some(character) = characters.next() {
        if character != '%' {
            resolved.push(character);
            continue;
        }
        match characters.next() {
            None | Some('%') => resolved.push('%'),
            Some(specifier) => match table(specifier) {
                Some(value) => resolved.push_str(&value),
                None if specifier.is_ascii_alphanumeric() => {
                    return Err(Error::Specifier {
                        word: word.to_owned(),
                    });
                }
                None => {
                    resolved.push('%');
                    resolved.push(specifier);
                }
            },
        }
    }
    Ok(resolved)
}

/// A unit's table of specifiers (`unit_full_printf`): those the unit's
/// name and the system's directories determine, and each other systemd
/// knows of a unit, which only the machine resolves, standing for a word
/// it fills in ([`UNKNOWN`]).
fn unit_specifier(specifier: char, unit: &Unit) -> Option<String> {
    SPECIFIERS
        .contains(specifier)
        .then(|| specifier_value(specifier, unit).unwrap_or_else(|| UNKNOWN.to_string()))
}

/// What the specifier `%specifier` of `unit` stands for, where the unit
/// determines it.
fn specifier_value(specifier: char, unit: &Unit) -> Option<String> {
    let name = unit.name.as_deref();
    let stem = name.map(|name| name.rsplit_once('.').map_or(name, |(stem, _)| stem));
    let prefix = stem.map(|stem| stem.split_once('@').map_or(stem, |(prefix, _)| prefix));
    let directory = |path: &str| unit.system.then(|| path.to_owned());
    match specifier {
        'n' => name.map(str::to_owned),
        'N' => stem.map(str::to_owned),
        'p' => prefix.map(str::to_owned),
        'j' => prefix.map(|prefix| prefix.rsplit('-').next().unwrap_or(prefix).to_owned()),
        'i' => stem
            .and_then(|stem| stem.split_once('@'))
            .map(|(_, instance)| instance.to_owned())
            .filter(|instance| !instance.is_empty()),
        't' => directory("/run"),
        'S' => directory("/var/lib"),
        'C' => directory("/var/cache"),
        'L' => directory("/var/log"),
        'E' => directory("/etc"),
        'h' => directory("/root"),
        'T' => Some("/tmp".to_owned()),
        'V' => Some("/var/tmp".to_owned()),
        _ => None,
    }
}

/// `word` as the service manager hands it to the program, its variables
/// expanded (`replace_env_argv`): a word that is a variable whole (`$NAME`)
/// or holds one (`${NAME}`) only the machine fills in ([`UNKNOWN`]); `$$`
/// a `$`.
fn substituted(word: &str) -> String {
    let a_name = |name: &str| {
        !name.is_empty()
            && name
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '_')
    };
    if word.strip_prefix('$').is_some_and(a_name) {
        return UNKNOWN.to_string();
    }
    let mut expanded = String::new();
    let mut characters = word.chars();
    while let Some(character) = characters.next() {
        if character != '$' {
            expanded.push(character);
            continue;
        }
        match characters.next() {
            Some('{') => return UNKNOWN.to_string(),
            Some(other) if other != '$' => {
                expanded.push('$');
                expanded.push(other);
            }
            // `$$` is a `$`, and so is one that ends the word.
            _ => expanded.push('$'),
        }
    }
    expanded
}

#[cfg(test)]
mod tests {
    use super::{
        Error, UNKNOWN, Unit, read_lines, specified, unit_commands, unit_lines, unit_word,
    };

    /// The words of a unit's command line `line`, or why systemd does not
    /// read it as written.
    fn unit_words(line: &str) -> Result<Vec<String>, Error> {
        let mut rest = line;
        let mut words = Vec::new();
        while let Some(word) = unit_word(&mut rest)? {
            words.push(word);
        }
        Ok(words)
    }

    /// The commands systemd reads of the value `value` of `unit`'s, each
    /// its prefixes and its words.
    fn read(value: &str, unit: &Unit) -> Result<Vec<(String, Vec<String>)>, Error> {
        unit_commands(value, unit).map(|commands| {
            commands
                .into_iter()
                .map(|command| (command.prefixes, command.words))
                .collect()
        })
    }

    /// `words`, owned.
    fn owned(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    /// The system's unit named `name`, or one whose name is not known.
    fn system(name: Option<&str>) -> Unit {
        Unit {
            name: name.map(str::to_owned),
            system: true,
        }
    }

    /// Verifies: REQ-IMAGE-7. Technique: equivalence partitioning over
    /// systemd.syntax(7)'s escapes, each class and its boundaries. Oracle:
    /// specification (the manual's table, and `cunescape_one`'s limits: no
    /// NUL, no byte past 255, a character's code only).
    #[test]
    fn a_unit_s_word_is_decoded_as_systemd_decodes_it() {
        for (line, decoded) in [
            ("a 'b c' \"d \\\" e\"", &["a", "b c", "d \" e"][..]),
            ("x\"y z\"w", &["xy zw"]),
            ("'a\\tb'", &["a\tb"]),
            ("\\a\\b\\f\\n\\r\\t\\v", &["\x07\x08\x0c\n\r\t\x0b"]),
            ("\\\\ \\\" \\' \\s", &["\\", "\"", "'", " "]),
            ("\\x41\\x7e\\x01", &["A~\x01"]),
            ("\\101\\001\\177", &["A\x01\x7f"]),
            ("\\u00e9\\U0001F600", &["\u{e9}\u{1F600}"]),
            ("/bin/\\u0073h", &["/bin/sh"]),
            ("''", &[""]),
            ("  a\t\tb  ", &["a", "b"]),
        ] {
            assert_eq!(
                unit_words(line),
                Ok(decoded.iter().map(|word| (*word).to_owned()).collect()),
                "{line}"
            );
        }
        for line in [
            "\\q",
            "a\\ b",
            "\\x0",
            "\\x00",
            "\\xg1",
            "\\000",
            "\\400",
            "\\18",
            "\\u0000",
            "\\U00110000",
            "\\U0000D800",
            "\\U0000FFFE",
            "\\U0000FDD0",
            "\\u12",
            "\\",
            "'a",
            "\"a",
        ] {
            assert!(unit_words(line).is_err(), "{line}");
        }
        // `\u` takes any code but 0, as systemd does; bytes that are no
        // text are a word no path of a tree's is.
        assert_eq!(
            unit_words("\\uFFFE\\uFDD0"),
            Ok(vec!["\u{FFFE}\u{FDD0}".to_owned()])
        );
        assert_eq!(unit_words("\\uD800"), Ok(vec!["\u{FFFD}".repeat(3)]));
        assert_eq!(unit_words("a\\xffb"), Ok(vec!["a\u{FFFD}b".to_owned()]));
    }

    /// Verifies: REQ-IMAGE-7. Technique: partition -- commands parted by a
    /// lone `;`, `\;` a word, and each prefix with its limits. Oracle:
    /// specification (systemd.service(5) "Command lines", and
    /// `config_parse_exec`'s reading of the prefixes).
    #[test]
    fn a_unit_s_commands_are_parted_and_prefixed_as_systemd_reads_them() {
        let template = system(Some("a-b@.service"));
        assert_eq!(
            read("-+/x a ; @/y name b ; ; /z \\; c", &template),
            Ok(vec![
                ("-+".to_owned(), owned(&["/x", "a"])),
                ("@".to_owned(), owned(&["/y", "b"])),
                (String::new(), owned(&["/z", ";", "c"])),
            ])
        );
        // Each prefix once, `+` never after `!`, `!` twice at most.
        for (value, prefixes, program) in [
            ("--/x", "-", "-/x"),
            ("!+/x", "!", "+/x"),
            ("!!!/x", "!!", "!/x"),
            ("+!/x", "+", "!/x"),
            ("@-:|/x", "@-:|", "/x"),
        ] {
            assert_eq!(
                read(value, &template),
                Ok(vec![(prefixes.to_owned(), owned(&[program]))]),
                "{value}"
            );
        }
    }

    /// Verifies: REQ-IMAGE-7. Technique: partition -- each specifier the
    /// unit's name or the system's directories determine, each only the
    /// machine does, a variable whole, in braces, in a word and escaped,
    /// and `:`. Oracle: specification (systemd.unit(5) "Specifiers",
    /// systemd.service(5) "Command lines").
    #[test]
    fn a_unit_s_specifiers_and_variables_are_the_unit_s_or_the_machine_s() {
        let template = system(Some("a-b@.service"));
        let instance = system(Some("a-b@c.service"));
        let unnamed = system(None);
        let person = Unit {
            name: Some("a.service".to_owned()),
            system: false,
        };
        assert_eq!(
            read("/x %n %N %p %j %t %S %C %L %E %h %T %V %%", &instance),
            Ok(vec![(
                String::new(),
                owned(&[
                    "/x",
                    "a-b@c.service",
                    "a-b@c",
                    "a-b",
                    "b",
                    "/run",
                    "/var/lib",
                    "/var/cache",
                    "/var/log",
                    "/etc",
                    "/root",
                    "/tmp",
                    "/var/tmp",
                    "%",
                ])
            )])
        );
        let unknown = UNKNOWN.to_string();
        let plain = |words: Vec<String>| Ok(vec![(String::new(), words)]);
        assert_eq!(
            read("/x %i %H", &template),
            plain(vec!["/x".to_owned(), unknown.clone(), unknown.clone()])
        );
        assert_eq!(read("/x %i", &instance), plain(owned(&["/x", "c"])));
        assert_eq!(
            read("/x %n %i %%", &unnamed),
            plain(vec![
                "/x".to_owned(),
                unknown.clone(),
                unknown.clone(),
                "%".to_owned()
            ])
        );
        assert_eq!(
            read("/x %h %t %T", &person),
            plain(vec![
                "/x".to_owned(),
                unknown.clone(),
                unknown.clone(),
                "/tmp".to_owned()
            ])
        );
        assert_eq!(
            read("/x $A ${B} a$C $$D", &template),
            plain(vec![
                "/x".to_owned(),
                unknown.clone(),
                unknown,
                "a$C".to_owned(),
                "$D".to_owned()
            ])
        );
        assert_eq!(
            read(":/x $A $$B", &template),
            Ok(vec![(":".to_owned(), owned(&["/x", "$A", "$$B"]))])
        );
        assert_eq!(
            read("%n/x", &unnamed),
            Err(Error::FilledIn {
                word: "%n/x".to_owned()
            })
        );
        for value in ["%i/x", "/x %z", "%H"] {
            assert!(read(value, &template).is_err(), "{value}");
        }
    }

    /// Verifies: REQ-IMAGE-7. Technique: known answers of systemd 257's
    /// `specifier_printf`, each of its branches -- `%%`, a specifier the
    /// table holds, one it holds as empty, a letter and a digit it does
    /// not, another character, and a `%` that ends the word. Oracle:
    /// specification (src/shared/specifier.c of systemd v257.13).
    #[test]
    fn a_word_s_specifiers_are_resolved_by_its_table_as_systemd_s_walk_resolves_them() {
        let table = |specifier: char| match specifier {
            'a' => Some("A".to_owned()),
            'e' => Some(String::new()),
            _ => None,
        };
        assert_eq!(specified("x%a%%a", table), Ok("xA%a".to_owned()));
        assert_eq!(specified("[%e]", table), Ok("[]".to_owned()));
        assert_eq!(
            specified("%-%/%\u{e9}", table),
            Ok("%-%/%\u{e9}".to_owned())
        );
        assert_eq!(specified("x%", table), Ok("x%".to_owned()));
        assert_eq!(specified("%%%", table), Ok("%%".to_owned()));
        for word in ["%b", "x%Z", "%7"] {
            assert_eq!(
                specified(word, table),
                Err(Error::Specifier {
                    word: word.to_owned()
                }),
                "{word}"
            );
        }
        assert_eq!(
            read(
                "/x %",
                &Unit {
                    name: None,
                    system: true
                }
            ),
            Ok(vec![(String::new(), owned(&["/x", "%"]))])
        );
    }

    /// Verifies: REQ-IMAGE-7. Technique: boundary values of systemd's
    /// `read_line_full` and of its continuations. Oracle: specification
    /// (systemd's fileio.c and systemd.syntax(7)).
    #[test]
    fn a_unit_s_lines_are_joined_and_ended_as_systemd_joins_and_ends_them() {
        assert_eq!(
            unit_lines("[Service]\n  # a\n; b\nA=1 \\\n  # c \\\n; d\n  2\nB=3 \\\\\nC=4 \\"),
            ["[Service]", "A=1    2", "B=3 \\\\", "C=4"]
        );
        assert_eq!(
            read_lines("a\nb\r\nc\rd\0e\n\nf"),
            ["a", "b", "c", "d", "e", "", "f"]
        );
        assert_eq!(read_lines("a\n\rb"), ["a", "b"]);
        assert_eq!(read_lines("a\r\n\0b"), ["a", "b"]);
        assert_eq!(read_lines("a\n\nb"), ["a", "", "b"]);
        assert_eq!(read_lines("a\0\nb"), ["a", "", "b"]);
        assert_eq!(read_lines("a\n\r\nb"), ["a", "", "b"]);
    }

    /// `word` written as a unit's command line writes it so that systemd
    /// hands it on as it is: in double quotes, each backslash, quote,
    /// newline and carriage return escaped, each `%` and `$` doubled.
    fn written(word: &str) -> String {
        let mut out = String::from("\"");
        for character in word.chars() {
            match character {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '%' => out.push_str("%%"),
                '$' => out.push_str("$$"),
                other => out.push(other),
            }
        }
        out.push('"');
        out
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-IMAGE-7. Technique: property, over any words but
        /// a NUL, written quoted and escaped. Oracle: invariant -- systemd
        /// hands on, of a command line written so, the words written.
        #[test]
        fn any_words_written_as_a_command_line_are_read_back(
            program in "/[a-z/]{1,12}",
            arguments in proptest::collection::vec("[^\\x00]{0,12}", 0..6),
        ) {
            let line = std::iter::once(program.clone())
                .chain(arguments.iter().map(|word| written(word)))
                .collect::<Vec<_>>()
                .join(" ");
            let mut words = vec![program];
            words.extend(arguments);
            proptest::prop_assert_eq!(
                read(&line, &system(None)),
                Ok(vec![(String::new(), words)])
            );
        }

        /// Verifies: REQ-IMAGE-7. Technique: property, over any text.
        /// Oracle: invariant -- the readers answer or refuse, never panic,
        /// and a line they join holds no end of a line.
        #[test]
        fn any_text_is_read_or_refused(text in "\\PC{0,64}|[ -~\\t\\n\\r\\\\;\"'%$]{0,64}") {
            for line in unit_lines(&text) {
                proptest::prop_assert!(!line.contains(['\n', '\r', '\0']), "{line:?}");
            }
            let _read = unit_commands(&text, &system(Some("a@b.service")));
        }
    }
}
