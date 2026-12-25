// SPDX-License-Identifier: Apache-2.0

//! The reader of udev's rules for the audit: which files are rules, their
//! lines, their keys, operators and values, and the commands they start, as
//! udev(7) reads them.

use super::{Error, UNKNOWN};
use crate::units::reader::{BLANKS, read_lines, text_of, unescaped};

/// Whether `path` is a rule file of udev's.
pub(super) fn a_udev_rule(path: &str) -> bool {
    [
        "etc/udev/rules.d/",
        "usr/local/lib/udev/rules.d/",
        "usr/lib/udev/rules.d/",
        "lib/udev/rules.d/",
        "run/udev/rules.d/",
    ]
    .iter()
    .any(|directory| {
        path.strip_prefix(directory)
            .is_some_and(|name| !name.contains('/') && name.strip_suffix(".rules").is_some())
    })
}

/// The lines of a udev rule file, each whole, as udev joins them
/// (`udev_rules_parse_file`): each line's leading blanks dropped, a line
/// that then begins with `#` a comment, inside a continued line too; a line
/// that ends in a backslash goes on in the next, the backslash dropped.
pub(super) fn udev_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut continued: Option<String> = None;
    for line in read_lines(text) {
        let line = line.trim_start_matches(BLANKS);
        if line.starts_with('#') {
            continue;
        }
        let mut joined = continued.take().unwrap_or_default();
        joined.push_str(line);
        if let Some(on) = joined.strip_suffix('\\') {
            continued = Some(on.to_owned());
            continue;
        }
        if !joined.is_empty() {
            lines.push(joined);
        }
    }
    lines.extend(continued.filter(|joined| !joined.is_empty()));
    lines
}

/// The keys udev knows (udev(7) "Rules files").
pub(super) const UDEV_KEYS: &[&str] = &[
    "ACTION",
    "DEVPATH",
    "KERNEL",
    "KERNELS",
    "NAME",
    "SYMLINK",
    "SUBSYSTEM",
    "SUBSYSTEMS",
    "DRIVER",
    "DRIVERS",
    "ATTR",
    "ATTRS",
    "SYSCTL",
    "TAG",
    "TAGS",
    "ENV",
    "CONST",
    "TEST",
    "PROGRAM",
    "RESULT",
    "IMPORT",
    "OPTIONS",
    "OWNER",
    "GROUP",
    "MODE",
    "SECLABEL",
    "RUN",
    "LABEL",
    "GOTO",
];

/// The operators of a udev rule, the longer first.
pub(super) const UDEV_OPERATORS: &[&str] = &["==", "!=", "+=", "-=", ":=", "="];

/// One key of a udev rule: its name, its attribute, its operator and its
/// value, the value's escapes decoded.
pub(super) struct UdevKey {
    pub(super) name: String,
    pub(super) attribute: Option<String>,
    pub(super) value: String,
}

/// Each line of a udev rule file that starts a program, with the program's
/// command; or, for a line udev cannot read as written, why.
pub(super) fn udev_programs(text: &str) -> Vec<(String, Result<String, Error>)> {
    let mut found = Vec::new();
    for line in udev_lines(text) {
        match udev_keys(&line) {
            Err(why) => found.push((line, Err(why))),
            Ok(keys) => {
                for key in keys {
                    let starts = match (key.name.as_str(), key.attribute.as_deref()) {
                        ("RUN", None | Some("program"))
                        | ("PROGRAM", None)
                        | ("IMPORT", Some("program")) => true,
                        ("RUN", Some("builtin"))
                        | ("IMPORT", Some("builtin" | "file" | "db" | "cmdline" | "parent")) => {
                            false
                        }
                        ("RUN" | "PROGRAM" | "IMPORT", _) => {
                            found.push((
                                line.clone(),
                                Err(Error::Token {
                                    part: key.name.clone(),
                                    why: "a key that takes no such attribute",
                                }),
                            ));
                            false
                        }
                        _ => false,
                    };
                    if starts {
                        found.push((line.clone(), Ok(key.value)));
                    }
                }
            }
        }
    }
    found
}

/// The keys of a udev rule's line, as udev reads them (`parse_line`): each
/// `KEY{attribute}`, an operator, and a value in double quotes -- `e"..."`
/// with its C escapes decoded, `"..."` and `i"..."` with `\"` a quote --
/// commas and blanks between two.
///
/// # Errors
///
/// A token udev does not understand: a key it does not know, a missing
/// operator, a value not quoted or not closed, an escape it does not
/// decode, anything but a comma or a blank after a value.
pub(super) fn udev_keys(line: &str) -> Result<Vec<UdevKey>, Error> {
    let mut keys = Vec::new();
    let mut rest = line;
    loop {
        rest = rest.trim_start_matches(|character| BLANKS.contains(&character) || character == ',');
        if rest.is_empty() {
            return Ok(keys);
        }
        let end = rest
            .char_indices()
            .find(|(at, character)| {
                BLANKS.contains(character)
                    || matches!(character, '=' | '{')
                    || (matches!(character, '+' | '-' | '!' | ':')
                        && rest[at + 1..].starts_with('='))
            })
            .map(|(at, _)| at)
            .ok_or_else(|| Error::Token {
                part: rest.to_owned(),
                why: "a key with no operator",
            })?;
        let name = &rest[..end];
        if !UDEV_KEYS.contains(&name) {
            return Err(Error::Token {
                part: name.to_owned(),
                why: "no key udev knows",
            });
        }
        rest = &rest[end..];
        let attribute = match rest.strip_prefix('{') {
            Some(inside) => {
                let (attribute, after) = inside.split_once('}').ok_or_else(|| Error::Unclosed {
                    what: format!("{name}'s attribute"),
                })?;
                rest = after;
                Some(attribute.to_owned())
            }
            None => None,
        };
        rest = rest.trim_start_matches(BLANKS);
        let operator = UDEV_OPERATORS
            .iter()
            .find(|operator| rest.starts_with(**operator))
            .ok_or_else(|| Error::Token {
                part: name.to_owned(),
                why: "a key with no operator udev knows",
            })?;
        rest = rest[operator.len()..].trim_start_matches(BLANKS);
        let (value, after) = udev_value(rest)?;
        if !(after.is_empty()
            || after.starts_with(|character| BLANKS.contains(&character) || character == ','))
        {
            return Err(Error::Token {
                part: after.to_owned(),
                why: "what follows a value but a comma or a blank",
            });
        }
        rest = after;
        keys.push(UdevKey {
            name: name.to_owned(),
            attribute,
            value,
        });
    }
}

/// The quoted value `text` begins with, decoded, and what follows it.
pub(super) fn udev_value(text: &str) -> Result<(String, &str), Error> {
    if let Some(escaped) = text.strip_prefix("e\"") {
        // Its end is the first quote no backslash escapes; then its escapes
        // are decoded, each as systemd's `cunescape` decodes it.
        let mut characters = escaped.char_indices();
        let end = loop {
            match characters.next() {
                Some((_, '\\')) => {
                    characters.next();
                }
                Some((at, '"')) => break at,
                Some(_) => {}
                None => return Err(unclosed()),
            }
        };
        let mut decoded = Vec::new();
        let mut inside = escaped[..end].chars();
        while let Some(character) = inside.next() {
            if character == '\\' {
                decoded.extend(unescaped(&mut inside)?);
            } else {
                decoded.extend(character.encode_utf8(&mut [0; 4]).bytes());
            }
        }
        return Ok((text_of(&decoded), &escaped[end + 1..]));
    }
    let plain = text
        .strip_prefix('"')
        .or_else(|| text.strip_prefix("i\""))
        .ok_or_else(|| Error::Token {
            part: text.to_owned(),
            why: "a value not in double quotes",
        })?;
    let mut value = String::new();
    let mut characters = plain.char_indices();
    while let Some((at, character)) = characters.next() {
        match character {
            '"' => return Ok((value, &plain[at + 1..])),
            '\\' if plain[at + 1..].starts_with('"') => {
                characters.next();
                value.push('"');
            }
            _ => value.push(character),
        }
    }
    Err(unclosed())
}

/// The error of a value never closed.
fn unclosed() -> Error {
    Error::Unclosed {
        what: "a value".to_owned(),
    }
}

/// The words of a udev rule's command, as udev splits it once it has
/// substituted its formats (`strv_split_full(EXTRACT_UNQUOTE |
/// EXTRACT_RELAX | EXTRACT_RETAIN_ESCAPE)`): at blanks, a quote anywhere in
/// a word opening a part that runs to the same quote or the end, and a
/// backslash a character like any other. A word a format fills in (`$name`,
/// `%k`; `$$` and `%%` stand for themselves) only the machine fills in
/// ([`UNKNOWN`]).
pub(super) fn udev_words(command: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let mut started = false;
    for character in command.chars() {
        match (quote, character) {
            (Some(open), _) if character == open => quote = None,
            (Some(_), _) => word.push(character),
            (None, '\'' | '"') => {
                quote = Some(character);
                started = true;
            }
            (None, _) if BLANKS.contains(&character) => {
                if started {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            (None, _) => {
                word.push(character);
                started = true;
            }
        }
    }
    if started {
        words.push(word);
    }
    words
        .into_iter()
        .map(|word| {
            let plain = word.replace("$$", "").replace("%%", "");
            if plain.contains(['$', '%']) {
                UNKNOWN.to_string()
            } else {
                word.replace("$$", "$").replace("%%", "%")
            }
        })
        .collect()
}
