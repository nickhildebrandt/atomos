// SPDX-License-Identifier: Apache-2.0

//! The reader of systemd's units: which files are units, their lines ended
//! and joined as systemd ends and joins them, and their command lines
//! split, unescaped, prefixed and specified as systemd reads them
//! (systemd.service(5), systemd.syntax(7), systemd.unit(5)). The edges a
//! unit draws are the programs it reads ([`crate::edges`], REQ-IMAGE-7).

use super::STARTS;

/// Why the reader does not take a line of a unit as systemd reads it: what
/// systemd refuses, warns of, or reads otherwise than written.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Error {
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
    /// A specifier systemd does not know.
    #[error("{word:?} holds a specifier systemd does not know")]
    Specifier {
        /// The word.
        word: String,
    },
}

/// The blanks systemd parts words at (`WHITESPACE`).
pub(crate) const BLANKS: [char; 4] = [' ', '\t', '\n', '\r'];

/// What a word holds where only the machine fills it in: a variable, a
/// specifier the image does not determine. systemd refuses a NUL byte in a
/// word, so it stands for nothing a file says.
pub(crate) const UNKNOWN: char = '\0';

/// The file name of `path`: what is after its last `/`.
pub(crate) fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// The kinds of unit that start commands: a service, and a socket before
/// and after it listens.
pub(crate) const COMMANDING: &[&str] = &[".service", ".socket"];

/// Whether `path` is a unit that starts commands, or a drop-in over one,
/// in a directory systemd reads units from.
pub(crate) fn a_unit(path: &str) -> bool {
    let commanding = |name: &str| COMMANDING.iter().any(|kind| name.ends_with(kind));
    atomos_config::schema::UNIT_DIRECTORIES
        .iter()
        .any(|directory| {
            path.strip_prefix(directory.trim_start_matches('/'))
                .and_then(|rest| rest.strip_prefix('/'))
                .is_some_and(|rest| match rest.split_once('/') {
                    None => commanding(rest),
                    Some((unit, file)) => unit.strip_suffix(".d").is_some_and(|unit| {
                        // `service.d` lays a drop-in over every service.
                        (commanding(unit) || COMMANDING.contains(&format!(".{unit}").as_str()))
                            && !file.contains('/')
                            && file.strip_suffix(".conf").is_some()
                    }),
                })
        })
}

/// The lines of a file as systemd's `read_line_full` ends them, for units
/// and udev's rules alike: at a run of a newline, a carriage return and a
/// NUL, each at most once and a NUL last -- `\n\r`, `\r\n`, `\n\0` and
/// `\r\n\0` are one end each, `\n\n` two.
pub(crate) fn read_lines(text: &str) -> Vec<&str> {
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
/// on in the next, the backslash a blank.
pub(crate) fn unit_lines(text: &str) -> Vec<String> {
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

/// Each line of a unit's `text` that starts commands ([`STARTS`]), its
/// continuations joined, with its commands as systemd reads them, or why
/// systemd does not read them as written.
pub(crate) fn unit_starts(
    text: &str,
    unit: &Unit,
) -> Vec<(String, Result<Vec<UnitCommand>, Error>)> {
    let mut out = Vec::new();
    for line in unit_lines(text) {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if STARTS.contains(&key.trim()) {
            let commands = unit_commands(value.trim(), unit);
            out.push((line, commands));
        }
    }
    out
}

/// The unit a unit file or a drop-in is of, as its specifiers need it.
pub(crate) struct Unit {
    /// Its name, `name.service` or `name@instance.service`: none for a
    /// drop-in over every unit of a type (`service.d`).
    pub(crate) name: Option<String>,
    /// Whether the system's service manager runs it, or a person's.
    pub(crate) system: bool,
}

impl Unit {
    /// The unit of the file at `path`, which is the file at `at` once its
    /// links are followed: a drop-in's by the directory it is in, a unit's
    /// by the file systemd loads it from -- an alias's, its target's, whose
    /// name systemd gives the unit -- and a linked unit's, a link to a file
    /// outside the unit directories, by the link.
    pub(crate) fn of(path: &str, at: &str) -> Self {
        let system = !path.contains("systemd/user");
        let name = match path
            .rsplit('/')
            .nth(1)
            .and_then(|parent| parent.strip_suffix(".d"))
        {
            Some(unit) if unit.contains('.') => Some(unit.to_owned()),
            Some(_) => None,
            // A link to a file outside the unit directories names a linked
            // unit, which is named as the link.
            None if a_unit(at) => Some(file_name(at).to_owned()),
            None => Some(file_name(path).to_owned()),
        };
        Self { name, system }
    }
}

/// One command of a unit's line: its prefixes and its words, its program
/// first.
pub(crate) struct UnitCommand {
    pub(crate) prefixes: String,
    pub(crate) words: Vec<String>,
}

/// The commands of a unit's `Exec*=` value `value`, as systemd reads them
/// (`config_parse_exec`, systemd.service(5) "Command lines"): words split
/// and decoded ([`unit_word`]), a lone `;` between two commands, `\;` a
/// word `;`; each command's prefixes taken off its first word, each once,
/// as systemd takes them; specifiers resolved ([`specified`]), and a word
/// a variable fills in known for one only the machine fills in.
///
/// # Errors
///
/// Why systemd does not read it as written: an escape it does not decode,
/// a quote not closed, a specifier it does not know, a program only the
/// machine determines.
pub(crate) fn unit_commands(value: &str, unit: &Unit) -> Result<Vec<UnitCommand>, Error> {
    let mut commands = Vec::new();
    let mut rest = value;
    while let Some(first) = unit_word(&mut rest)? {
        if first == ";" {
            continue;
        }
        let prefixes = unit_prefixes(&first);
        let program = specified(&first[prefixes.len()..], unit)?;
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
            let word = specified(&word, unit)?;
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
pub(crate) fn unit_prefixes(first: &str) -> String {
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
pub(crate) fn unit_word(rest: &mut &str) -> Result<Option<String>, Error> {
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
pub(crate) fn unescaped(characters: &mut std::str::Chars<'_>) -> Result<Vec<u8>, Error> {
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
pub(crate) fn encoded(code: u32) -> Vec<u8> {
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
/// file of the tree, whose paths are text, as the bytes name no file of
/// the image: a program that is not there, which runs nothing.
pub(crate) fn text_of(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Whether `code` is a character systemd's `unichar_is_valid` takes: no
/// surrogate, no noncharacter, below U+110000.
pub(crate) const fn a_character(code: u32) -> bool {
    code < 0x11_0000
        && (code & 0xFFFF_F800) != 0xD800
        && (code < 0xFDD0 || code > 0xFDEF)
        && (code & 0xFFFE) != 0xFFFE
}

/// The specifiers systemd knows (systemd.unit(5) "Specifiers").
pub(crate) const SPECIFIERS: &str = "aAbBCdDEfgGhHiIjJlLmMnNopPqsStTuUvVwWyY%";

/// `word` with its specifiers resolved as systemd resolves them in a
/// system unit (`unit_full_printf`): those the unit's name and the system's
/// directories determine, and each other, which only the machine resolves,
/// standing for a word it fills in ([`UNKNOWN`]).
///
/// # Errors
///
/// A specifier systemd does not know.
pub(crate) fn specified(word: &str, unit: &Unit) -> Result<String, Error> {
    walked(word, SPECIFIERS, |specifier| {
        specifier_value(specifier, unit)
    })
    .map_err(|_| Error::Specifier {
        word: word.to_owned(),
    })
}

/// `word` with its specifiers resolved as systemd's one walk of them,
/// `specifier_printf` (src/shared/specifier.c), resolves them against a
/// table: each letter of `table` by `value` -- what the image determines,
/// or none, which only the machine knows ([`UNKNOWN`]); `%%` a `%`; a `%`
/// before a character that is neither a letter nor a digit kept with it;
/// and a `%` that ends the word kept as it is. A unit's table and a
/// `tmpfiles.d` line's are their callers', the walk is this one.
///
/// # Errors
///
/// The letter or digit after a `%` that `table` does not hold.
pub(crate) fn walked(
    word: &str,
    table: &str,
    value: impl Fn(char) -> Option<String>,
) -> Result<String, char> {
    let mut resolved = String::new();
    let mut characters = word.chars();
    while let Some(character) = characters.next() {
        if character != '%' {
            resolved.push(character);
            continue;
        }
        match characters.next() {
            // `%%` is a `%`, and a stray `%` at the end stays one ("If
            // string ended with a stray %, also end with %").
            None | Some('%') => resolved.push('%'),
            Some(specifier) if table.contains(specifier) => match value(specifier) {
                Some(value) => resolved.push_str(&value),
                None => resolved.push(UNKNOWN),
            },
            // A letter or a digit no table holds is refused (`EBADSLT`);
            // anything else is no specifier, kept with its `%`.
            Some(specifier) if specifier.is_ascii_alphanumeric() => return Err(specifier),
            Some(other) => {
                resolved.push('%');
                resolved.push(other);
            }
        }
    }
    Ok(resolved)
}

/// What the specifier `%specifier` of `unit` stands for, where the image
/// determines it.
pub(crate) fn specifier_value(specifier: char, unit: &Unit) -> Option<String> {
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
pub(crate) fn substituted(word: &str) -> String {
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
    use super::{Error, UNKNOWN, Unit, read_lines, unit_commands, unit_lines, unit_word, walked};

    /// Verifies: systemd's one walk of specifiers (`specifier_printf`,
    /// src/shared/specifier.c), which a unit's words and a `tmpfiles.d`
    /// line's path each call with their own table. Technique: known answers
    /// of that walk: `%%` a `%`, a stray `%` at the end kept, a letter of
    /// the table resolved or left to the machine, a letter or digit outside
    /// it refused, any other character kept with its `%`.
    /// Oracle: specifier.c's `specifier_printf`.
    #[test]
    fn the_walk_of_specifiers_is_systemd_s_with_the_caller_s_table() {
        let value = |letter: char| (letter == 'a').then(|| "A".to_owned());
        assert_eq!(walked("x%a%%y%", "ab", value), Ok("xA%y%".to_owned()));
        assert_eq!(walked("%b", "ab", value), Ok(UNKNOWN.to_string()));
        assert_eq!(walked("/%c/", "ab", value), Err('c'));
        assert_eq!(walked("/%1", "ab", value), Err('1'));
        assert_eq!(walked("/%-/%.", "ab", value), Ok("/%-/%.".to_owned()));
        assert_eq!(walked("%", "", value), Ok("%".to_owned()));
        assert_eq!(walked("", "ab", value), Ok(String::new()));
    }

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

    #[test]
    fn a_unit_s_word_is_decoded_as_systemd_decodes_it() {
        // Technique: equivalence partitioning over systemd.syntax(7)'s
        // escapes, each class and its boundaries; oracle: the manual's
        // table, and `cunescape_one`'s limits (no NUL, no byte past 255, a
        // character's code only).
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
        // text are a word no path of the tree's is.
        assert_eq!(
            unit_words("\\uFFFE\\uFDD0"),
            Ok(vec!["\u{FFFE}\u{FDD0}".to_owned()])
        );
        assert_eq!(unit_words("\\uD800"), Ok(vec!["\u{FFFD}".repeat(3)]));
        assert_eq!(unit_words("a\\xffb"), Ok(vec!["a\u{FFFD}b".to_owned()]));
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

    fn owned(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    #[test]
    fn a_unit_s_commands_are_parted_and_prefixed_as_systemd_reads_them() {
        let template = Unit::of(
            "etc/systemd/system/a-b@.service",
            "etc/systemd/system/a-b@.service",
        );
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

    #[test]
    fn a_unit_s_specifiers_and_variables_are_the_unit_s_or_the_machine_s() {
        let template = Unit::of(
            "etc/systemd/system/a-b@.service",
            "etc/systemd/system/a-b@.service",
        );
        let instance = Unit::of(
            "usr/lib/systemd/system/a-b@c.service.d/x.conf",
            "usr/lib/systemd/system/a-b@c.service.d/x.conf",
        );
        let every = Unit::of(
            "etc/systemd/system/service.d/x.conf",
            "etc/systemd/system/service.d/x.conf",
        );
        let person = Unit::of(
            "usr/lib/systemd/user/a.service",
            "usr/lib/systemd/user/a.service",
        );
        // A unit whose file is outside the unit directories is named as the
        // path it is read at.
        let outside = Unit::of("etc/systemd/system/o.service", "opt/o/real");
        assert_eq!(outside.name.as_deref(), Some("o.service"));
        assert!(outside.system);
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
        // An alias's unit is named as its target, as systemd names it.
        let alias = Unit::of(
            "etc/systemd/system/b.service",
            "usr/lib/systemd/system/a.service",
        );
        assert_eq!(read("/x %n", &alias), plain(owned(&["/x", "a.service"])));
        assert_eq!(
            read("/x %n", &every),
            plain(vec!["/x".to_owned(), unknown.clone()])
        );
        assert_eq!(
            read("/x %h %t", &person),
            plain(vec!["/x".to_owned(), unknown.clone(), unknown.clone()])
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
            read(":/x $A", &template),
            Ok(vec![(":".to_owned(), owned(&["/x", "$A"]))])
        );
        for value in ["%i/x", "/x %z", "%H"] {
            assert!(read(value, &template).is_err(), "{value}");
        }
        // A `%` that ends a word stays one, as `specifier_printf` keeps it.
        assert_eq!(
            read("/x %", &template),
            plain(vec!["/x".to_owned(), "%".to_owned()])
        );
    }

    #[test]
    fn a_unit_s_lines_are_joined_and_ended_as_systemd_joins_and_ends_them() {
        // Technique: boundary values of systemd's read_line_full and of its
        // continuations; oracle: systemd's fileio.c and systemd.syntax(7).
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
}
