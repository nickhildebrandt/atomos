// SPDX-License-Identifier: Apache-2.0

//! The generator of the crate's table of the Arlington PDF Model, and the
//! test that holds the table to the model, every row of it (CONTRIBUTING
//! section 5d rule 7: a table a published source defines is generated from
//! that source, never written by hand).
//!
//! The source lies in the crate's `data/arlington/`, as published,
//! unchanged: `tsv/` is the directory `tsv/latest/` of the PDF
//! Association's Arlington PDF Model (github.com/pdf-association/
//! arlington-pdf-model, commit 322cf4186d54bbfe1712c81c6bc617da8488904b of
//! 2026-12-27; Apache-2.0), with the repository's `LICENSE` and
//! `NOTICE.txt` beside it. Each of its files defines one type of object, a
//! row for each key or array element, in the twelve columns of the model's
//! grammar (its `INTERNAL_GRAMMAR.md`).
//!
//! The generator reads the columns the checker judges by -- Key, Type,
//! `SinceVersion`, `DeprecatedIn`, Required, `IndirectReference`, Inheritable,
//! `DefaultValue`, `PossibleValues` and Link -- and stops at any form of them
//! its reading does not know, so that a newer model is read whole or not
//! at all. A condition it reads only in part is unknown where it cannot be
//! read exactly, and the file it writes lists each such form; a list of
//! possible values with a predicate in it restricts nothing. `SpecialCase`
//! and Note are not read: the first holds predicates over values (ranges,
//! lengths, relations between keys) that the checker does not judge, the
//! second prose.
//!
//! The table is written into `data/arlington.rs` under `ATOMOS_BLESS=1`
//! (`cargo xtask build golden --package atomos-pdf-write --test model`);
//! otherwise the test fails
//! where the file is not what the source makes, so that no row stands that
//! the source does not give, and none the source gives is missing.

use std::collections::BTreeSet;
use std::fmt::Write as _;

/// The crate's directory.
const CRATE: &str = env!("CARGO_MANIFEST_DIR");

/// The model's files, in the crate's directory.
const SOURCE: &str = "data/arlington/tsv";

/// The model's licence, beside its files.
const LICENCE: &str = "data/arlington/LICENSE";

/// The model's notices, beside its files.
const NOTICE: &str = "data/arlington/NOTICE.txt";

/// The table the source makes, in the crate's directory.
const TABLE: &str = "data/arlington.rs";

/// The commit of the model the files are of.
const COMMIT: &str = "322cf4186d54bbfe1712c81c6bc617da8488904b";

/// The header every file of the model opens with.
const HEADER: &str = "Key\tType\tSinceVersion\tDeprecatedIn\tRequired\tIndirectReference\t\
                      Inheritable\tDefaultValue\tPossibleValues\tSpecialCase\tLink\tNote";

/// The versions of PDF the model names, in order, each with the variant of
/// `atomos_pdf_syntax::document::Version` that is it.
const VERSIONS: [(&str, &str); 9] = [
    ("1.0", "Pdf10"),
    ("1.1", "Pdf11"),
    ("1.2", "Pdf12"),
    ("1.3", "Pdf13"),
    ("1.4", "Pdf14"),
    ("1.5", "Pdf15"),
    ("1.6", "Pdf16"),
    ("1.7", "Pdf17"),
    ("2.0", "Pdf20"),
];

/// The model's predefined types, each with the variant of the table's
/// `Basic` that is it.
const BASICS: [(&str, &str); 18] = [
    ("array", "Array"),
    ("bitmask", "Bitmask"),
    ("boolean", "Boolean"),
    ("date", "Date"),
    ("dictionary", "Dictionary"),
    ("integer", "Integer"),
    ("matrix", "Matrix"),
    ("name", "Name"),
    ("name-tree", "NameTree"),
    ("null", "Null"),
    ("number", "Number"),
    ("number-tree", "NumberTree"),
    ("rectangle", "Rectangle"),
    ("stream", "Stream"),
    ("string", "String"),
    ("string-ascii", "StringAscii"),
    ("string-byte", "StringByte"),
    ("string-text", "StringText"),
];

/// The file at `path` in the crate's directory, read whole.
fn crate_file(path: &str) -> String {
    std::fs::read_to_string(format!("{CRATE}/{path}")).expect(path)
}

/// The model's files: each its type's name and its text, sorted by name.
fn model_files() -> Vec<(String, String)> {
    let mut files: Vec<(String, String)> = std::fs::read_dir(format!("{CRATE}/{SOURCE}"))
        .expect(SOURCE)
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("a name")
        })
        .filter_map(|file| file.strip_suffix(".tsv").map(str::to_owned))
        .map(|name| {
            let text = crate_file(&format!("{SOURCE}/{name}.tsv"));
            (name, text)
        })
        .collect();
    files.sort();
    files
}

/// The index of the version `text` names among [`VERSIONS`].
fn version(text: &str) -> usize {
    VERSIONS
        .iter()
        .position(|(written, _)| *written == text)
        .unwrap_or_else(|| panic!("no version of PDF: {text:?}"))
}

/// The table's spelling of the version at `index`.
fn version_variant(index: usize) -> String {
    format!("Version::{}", VERSIONS[index].1)
}

/// Whether `text` is balanced: no parenthesis or bracket closed that was
/// not opened, every one opened closed, quotes taken as one token.
fn balanced(text: &str) -> bool {
    let mut depth = 0_i32;
    let mut quoted = false;
    for byte in text.bytes() {
        match byte {
            b'\'' => quoted = !quoted,
            b'(' | b'[' if !quoted => depth += 1,
            b')' | b']' if !quoted => depth -= 1,
            _ => {}
        }
        if depth < 0 {
            return false;
        }
    }
    depth == 0 && !quoted
}

/// `text` split at each `separator` that stands outside parentheses,
/// brackets and quotes.
fn split_outside<'a>(text: &'a str, separator: &str) -> Vec<&'a str> {
    let bytes = text.as_bytes();
    let mut parts = Vec::new();
    let (mut depth, mut quoted, mut start, mut at) = (0_i32, false, 0, 0);
    while at < bytes.len() {
        match bytes[at] {
            b'\'' => quoted = !quoted,
            b'(' | b'[' if !quoted => depth += 1,
            b')' | b']' if !quoted => depth -= 1,
            _ if depth == 0 && !quoted && text[at..].starts_with(separator) => {
                parts.push(&text[start..at]);
                at += separator.len();
                start = at;
                continue;
            }
            _ => {}
        }
        at += 1;
    }
    parts.push(&text[start..]);
    parts
}

/// The predicate `text` is, `fn:Name(arguments)`, the whole of it: its
/// name and its arguments.
fn call(text: &str) -> Option<(&str, Vec<&str>)> {
    let rest = text.strip_prefix("fn:")?;
    let open = rest.find('(')?;
    let inner = rest[open + 1..].strip_suffix(')')?;
    if !balanced(inner) {
        return None;
    }
    let arguments = if inner.is_empty() {
        Vec::new()
    } else {
        split_outside(inner, ",")
    };
    Some((&rest[..open], arguments))
}

/// The contents of `text` between its brackets, where it is bracketed.
fn unbracketed(text: &str) -> Option<&str> {
    text.strip_prefix('[')?.strip_suffix(']')
}

/// Versions of PDF, as indices of [`VERSIONS`]: from the first, before
/// the second where there is one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Span {
    /// The first version.
    from: usize,
    /// The first version after the span.
    before: Option<usize>,
}

impl Span {
    /// Every version.
    const ALL: Self = Self {
        from: 0,
        before: None,
    };

    /// The versions both spans hold.
    fn and(self, other: Self) -> Self {
        Self {
            from: self.from.max(other.from),
            before: match (self.before, other.before) {
                (Some(one), Some(two)) => Some(one.min(two)),
                (one, two) => one.or(two),
            },
        }
    }

    /// The table's spelling of the span.
    fn written(self) -> String {
        if self == Self::ALL {
            return "Window::ALWAYS".to_owned();
        }
        let before = self.before.map_or_else(
            || "None".to_owned(),
            |index| format!("Some({})", version_variant(index)),
        );
        format!(
            "Window {{ from: {}, before: {before} }}",
            version_variant(self.from)
        )
    }
}

/// The statement beneath the version predicates and the extensions that
/// wrap `text`, and the versions they leave it: `fn:SinceVersion(v,x)`
/// from `v`, `fn:BeforeVersion(v,x)` and `fn:Deprecated(v,x)` before `v`,
/// `fn:IsPDFVersion(v,x)` in `v` alone, `fn:Extension(e,x)` in every
/// version, as a file may use any extension.
fn unwrapped(mut text: &str) -> (&str, Span) {
    let mut span = Span::ALL;
    while let Some((name, arguments)) = call(text) {
        let window = match (name, arguments.as_slice()) {
            ("SinceVersion", [at, _]) => Span {
                from: version(at),
                before: None,
            },
            ("BeforeVersion" | "Deprecated", [at, _]) => Span {
                from: 0,
                before: Some(version(at)),
            },
            ("IsPDFVersion", [at, _]) => Span {
                from: version(at),
                before: Some(version(at) + 1).filter(|next| *next < VERSIONS.len()),
            },
            ("Extension", [_, _]) => Span::ALL,
            _ => break,
        };
        span = span.and(window);
        text = arguments[1];
    }
    (text, span)
}

/// The table's spelling of a value the model writes as `token`: a boolean,
/// `null`, an integer, a real, a string in quotes, else a name.
fn token_value(token: &str) -> String {
    match token {
        "true" | "false" => format!("Value::Boolean({token})"),
        "null" => panic!("a null, of which the table holds no value"),
        _ => {
            if let Ok(integer) = token.parse::<i64>() {
                format!("Value::Integer({})", integer_literal(integer))
            } else if let Some(text) = token
                .strip_prefix('\'')
                .and_then(|rest| rest.strip_suffix('\''))
            {
                format!("Value::String({text:?})")
            } else if let Ok(real) = token.parse::<f64>() {
                format!("Value::Real({})", real_literal(real))
            } else {
                format!("Value::Name({token:?})")
            }
        }
    }
}

/// An integer as Rust writes it readably: its digits in groups of three
/// past four.
fn integer_literal(integer: i64) -> String {
    let digits = integer.unsigned_abs().to_string();
    if digits.len() <= 4 {
        return integer.to_string();
    }
    let mut grouped = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index) % 3 == 0 {
            grouped.push('_');
        }
        grouped.push(digit);
    }
    format!("{}{grouped}", if integer < 0 { "-" } else { "" })
}

/// A real as Rust writes it readably: its whole part grouped as
/// [`integer_literal`] groups an integer's digits.
fn real_literal(real: f64) -> String {
    let written = format!("{:?}", real.abs());
    let (whole, fraction) = written
        .split_once('.')
        .expect("a real written with its point");
    let whole = integer_literal(whole.parse().expect("digits"));
    format!("{}{whole}.{fraction}", if real < 0.0 { "-" } else { "" })
}

/// Whether `key` is a key of the object itself: no path, no wildcard.
fn plain_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

/// The comparison `text` is at its top level: the left operand, the
/// table's comparison, the right operand.
fn comparison(text: &str) -> Option<(&str, &str, &str)> {
    const OPERATORS: [(&str, &str); 6] = [
        ("==", "Equal"),
        ("!=", "Unequal"),
        ("<=", "LessOrEqual"),
        (">=", "GreaterOrEqual"),
        ("<", "Less"),
        (">", "Greater"),
    ];
    let mut depth = 0_i32;
    for (at, byte) in text.bytes().enumerate() {
        match byte {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            _ if depth == 0 => {
                if let Some((operator, variant)) = OPERATORS
                    .iter()
                    .find(|(operator, _)| text[at..].starts_with(operator))
                {
                    return Some((&text[..at], variant, &text[at + operator.len()..]));
                }
            }
            _ => {}
        }
    }
    None
}

/// What the generator learns of the model besides its rows.
#[derive(Debug, Default)]
struct Reading {
    /// The forms of a condition read as unknown.
    unknown: BTreeSet<String>,
    /// The predicates that leave a list of possible values unread.
    unrestricted: BTreeSet<String>,
}

impl Reading {
    /// The table's `Expression` for the condition `text`, as far as it
    /// can be read exactly; each form it cannot read is unknown, and kept.
    fn expression(&mut self, text: &str) -> String {
        for (operator, variant, other) in [(" && ", "All", " || "), (" || ", "Any", " && ")] {
            let parts = split_outside(text, operator);
            if parts.len() > 1 {
                // Operators mixed without brackets: the grammar gives them
                // no precedence.
                if parts
                    .iter()
                    .any(|part| split_outside(part, other).len() > 1)
                {
                    return self.unknown_form(text);
                }
                let read: Vec<String> = parts.iter().map(|part| self.expression(part)).collect();
                return format!("Expression::{variant}(&[{}])", read.join(", "));
            }
        }
        if let Some(inner) = text
            .strip_prefix('(')
            .and_then(|rest| rest.strip_suffix(')'))
            .filter(|inner| balanced(inner))
        {
            return self.expression(inner);
        }
        if let Some((name, arguments)) = call(text) {
            return match (name, arguments.as_slice()) {
                ("IsPresent", [key]) if plain_key(key) => format!("Expression::Present({key:?})"),
                ("Not", [inner]) => format!("Expression::Not(&{})", self.expression(inner)),
                ("Eval", [inner]) => self.expression(inner),
                ("SinceVersion" | "BeforeVersion" | "IsPDFVersion", [at, rest @ ..])
                    if rest.len() <= 1 =>
                {
                    let variant = match name {
                        "SinceVersion" => "Since",
                        "BeforeVersion" => "Before",
                        _ => "Only",
                    };
                    let inner = rest.first().map_or_else(
                        || "Expression::True".to_owned(),
                        |inner| self.expression(inner),
                    );
                    format!(
                        "Expression::{variant}({}, &{inner})",
                        version_variant(version(at))
                    )
                }
                ("Contains", [key, value]) if key.strip_prefix('@').is_some_and(plain_key) => {
                    format!(
                        "Expression::Contains({:?}, {})",
                        &key[1..],
                        token_value(value)
                    )
                }
                _ => self.unknown_form(text),
            };
        }
        match comparison(text) {
            Some((left, variant, right)) if left.strip_prefix('@').is_some_and(plain_key) => {
                format!(
                    "Expression::Compare({:?}, Comparison::{variant}, {})",
                    &left[1..],
                    token_value(right)
                )
            }
            _ => self.unknown_form(text),
        }
    }

    /// The unknown expression, `text` kept as a form read so.
    fn unknown_form(&mut self, text: &str) -> String {
        self.unknown.insert(text.to_owned());
        "Expression::Unknown".to_owned()
    }

    /// The table's `Indirection` of each of `kinds` kinds, from the
    /// column `IndirectReference`'s `text`.
    fn indirections(&mut self, text: &str, kinds: usize) -> Vec<String> {
        let one = |word: &str| match word {
            "TRUE" => "Indirection::Indirect".to_owned(),
            "FALSE" => "Indirection::Either".to_owned(),
            _ => panic!("no IndirectReference: {word:?}"),
        };
        if text.starts_with('[') {
            let each: Vec<String> = split_outside(text, ";")
                .into_iter()
                .map(|part| one(unbracketed(part).expect("a bracketed IndirectReference")))
                .collect();
            assert_eq!(
                each.len(),
                kinds,
                "IndirectReference {text:?}: one for each type"
            );
            return each;
        }
        let all = match call(text) {
            Some(("MustBeDirect", arguments)) if arguments.is_empty() => {
                "Indirection::Direct".to_owned()
            }
            Some(("MustBeIndirect", arguments)) if arguments.is_empty() => {
                "Indirection::Indirect".to_owned()
            }
            Some(("MustBeDirect", arguments)) if arguments.len() == 1 => {
                format!(
                    "Indirection::DirectWhere(&{})",
                    self.expression(arguments[0])
                )
            }
            Some(("MustBeIndirect", arguments)) if arguments.len() == 1 => {
                format!(
                    "Indirection::IndirectWhere(&{})",
                    self.expression(arguments[0])
                )
            }
            _ => one(text),
        };
        vec![all; kinds]
    }

    /// The table's possible values of a kind of type `basic`, from its
    /// part `text` of the column `PossibleValues`: none where the list holds
    /// a predicate that is not a version's or `fn:RequiredValue`'s.
    fn possibles(&mut self, text: &str, basic: &str) -> String {
        let mut values = Vec::new();
        for item in split_outside(text, ",") {
            let mut span = Span::ALL;
            let mut token = item;
            loop {
                let (inner, window) = unwrapped(token);
                span = span.and(window);
                match call(inner) {
                    Some(("RequiredValue", arguments)) if arguments.len() == 2 => {
                        token = arguments[1];
                    }
                    Some((name, _)) => {
                        self.unrestricted.insert(format!("fn:{name}"));
                        return "None".to_owned();
                    }
                    None => {
                        token = inner;
                        break;
                    }
                }
            }
            let Some(value) = plain_value(token, basic) else {
                self.unrestricted.insert(format!("{token}, for {basic}"));
                return "None".to_owned();
            };
            values.push(if span == Span::ALL {
                format!("Possible {{ value: {value}, window: Window::ALWAYS }}")
            } else {
                format!("Possible {{ value: {value}, window: {} }}", span.written())
            });
        }
        format!("Some(&[{}])", values.join(", "))
    }
}

/// The table's spelling of `token` as a plain value of type `basic`, where
/// it is one: the wildcard, a name, a number, a string in quotes, a
/// boolean or `null`.
fn plain_value(token: &str, basic: &str) -> Option<String> {
    if token == "*" {
        return Some("Value::Any".to_owned());
    }
    match basic {
        "name" if plain_key(token) => Some(format!("Value::Name({token:?})")),
        "integer" | "bitmask" => token
            .parse::<i64>()
            .ok()
            .map(|integer| format!("Value::Integer({})", integer_literal(integer))),
        "number" => token
            .parse::<i64>()
            .ok()
            .map(|integer| format!("Value::Integer({})", integer_literal(integer)))
            .or_else(|| {
                token
                    .parse::<f64>()
                    .ok()
                    .map(|real| format!("Value::Real({})", real_literal(real)))
            }),
        "string" | "string-ascii" | "string-byte" | "string-text" | "date" => token
            .strip_prefix('\'')
            .and_then(|rest| rest.strip_suffix('\''))
            .map(|text| format!("Value::String({text:?})")),
        "boolean" if matches!(token, "true" | "false") => Some(format!("Value::Boolean({token})")),
        _ => None,
    }
}

/// The table's `Basic` of the model's type `text`.
fn basic_variant(text: &str) -> &'static str {
    BASICS
        .iter()
        .find(|(written, _)| *written == text)
        .map_or_else(
            || panic!("no type of the model: {text:?}"),
            |(_, variant)| variant,
        )
}

/// The version the column `SinceVersion`'s `text` introduces a row in: its
/// own, or an extension's, or the earliest of either of `fn:Eval`'s.
fn since(text: &str) -> usize {
    match call(text) {
        None => version(text),
        Some(("Extension", arguments)) if arguments.len() == 1 => 0,
        Some(("Extension", arguments)) if arguments.len() == 2 => version(arguments[1]),
        Some(("Eval", arguments)) if arguments.len() == 1 => split_outside(arguments[0], " || ")
            .into_iter()
            .map(since)
            .min()
            .expect("a version"),
        Some(_) => panic!("no SinceVersion this reading knows: {text:?}"),
    }
}

/// The table's `Key` of the column Key's `text`.
fn key_variant(text: &str) -> String {
    if text == "*" {
        return "Key::Any".to_owned();
    }
    if let Ok(index) = text.parse::<usize>() {
        return format!("Key::Index({index})");
    }
    if let Some(index) = text
        .strip_suffix('*')
        .and_then(|digits| digits.parse::<usize>().ok())
    {
        return format!("Key::Repeat({index})");
    }
    assert!(
        text.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b':')),
        "no Key this reading knows: {text:?}"
    );
    format!("Key::Name({text:?})")
}

/// The table's `Row` of the model's row `line` of the type `name`, every
/// name it links to one of `types`.
fn row(line: &str, name: &str, types: &BTreeSet<&str>, reading: &mut Reading) -> String {
    let columns: Vec<&str> = line.split('\t').collect();
    let &[
        key,
        type_column,
        since_column,
        deprecated,
        required,
        indirect,
        inheritable,
        default,
        possible,
        _,
        link_column,
        _,
    ] = columns.as_slice()
    else {
        panic!("{name}: a row of twelve columns: {line:?}");
    };
    let kinds: Vec<(&str, Span)> = split_outside(type_column, ";")
        .into_iter()
        .map(|kind| {
            let (basic, span) = unwrapped(kind);
            (basic, span)
        })
        .collect();
    let links = links(link_column, kinds.len(), name, types);
    assert_eq!(
        links.len(),
        kinds.len(),
        "{name}: a Link for each type: {line:?}"
    );
    let indirections = reading.indirections(indirect, kinds.len());
    let possibles: Vec<String> = if possible.is_empty() {
        vec!["None".to_owned(); kinds.len()]
    } else {
        let parts = split_outside(possible, ";");
        assert_eq!(
            parts.len(),
            kinds.len(),
            "{name}: PossibleValues for each type: {line:?}"
        );
        parts
            .iter()
            .zip(&kinds)
            .map(|(part, (basic, _))| {
                let inner = unbracketed(part)
                    .unwrap_or_else(|| panic!("{name}: bracketed PossibleValues: {possible:?}"));
                if inner.is_empty() {
                    "None".to_owned()
                } else {
                    reading.possibles(inner, basic)
                }
            })
            .collect()
    };
    let written_kinds = written_kinds(&kinds, &links, &indirections, &possibles);
    let mut fields = Vec::new();
    if key != "*" {
        fields.push(format!("key: {}", key_variant(key)));
    }
    fields.push(format!("kinds: &[{}]", written_kinds.join(", ")));
    let introduced = since(since_column);
    if introduced != 0 {
        fields.push(format!("since: {}", version_variant(introduced)));
    }
    if !deprecated.is_empty() {
        fields.push(format!(
            "deprecated: Some({})",
            version_variant(version(deprecated))
        ));
    }
    let requirement = match (required, call(required)) {
        ("TRUE", _) => "Expression::True".to_owned(),
        ("FALSE", _) => "Expression::False".to_owned(),
        (_, Some(("IsRequired", arguments))) if arguments.len() == 1 => {
            reading.expression(arguments[0])
        }
        _ => panic!("{name}: no Required this reading knows: {required:?}"),
    };
    if requirement != "Expression::False" {
        fields.push(format!("required: {requirement}"));
    }
    match inheritable {
        "TRUE" => fields.push("inheritable: true".to_owned()),
        "FALSE" => {}
        _ => panic!("{name}: no Inheritable: {inheritable:?}"),
    }
    if let [(basic, _)] = kinds.as_slice()
        && let Some(value) =
            plain_value(default, basic).filter(|_| !default.is_empty() && default != "*")
    {
        fields.push(format!("default: Some({value})"));
    }
    if fields.len() < 7 {
        fields.push("..Row::BASE".to_owned());
    }
    format!("Row {{ {} }}", fields.join(", "))
}

/// The types the `Link` column `link` of a row of `count` types names,
/// each of them one of `types`.
fn links<'a>(link: &'a str, count: usize, name: &str, types: &BTreeSet<&str>) -> Vec<Vec<&'a str>> {
    if link.is_empty() {
        vec![Vec::new(); count]
    } else {
        split_outside(link, ";")
            .into_iter()
            .map(|part| {
                let inner = unbracketed(part)
                    .unwrap_or_else(|| panic!("{name}: a bracketed Link: {link:?}"));
                if inner.is_empty() {
                    return Vec::new();
                }
                split_outside(inner, ",")
                    .into_iter()
                    .map(|each| {
                        let (target, _) = unwrapped(each);
                        assert!(
                            types.contains(target),
                            "{name}: a link to no type: {target:?}"
                        );
                        target
                    })
                    .collect()
            })
            .collect()
    }
}

/// The table's `Kind` of each of a row's `kinds`, with the types it links
/// to, its indirection and its possible values.
fn written_kinds(
    kinds: &[(&str, Span)],
    links: &[Vec<&str>],
    indirections: &[String],
    possibles: &[String],
) -> Vec<String> {
    let mut written_kinds = Vec::new();
    for (((basic, span), links), (indirection, values)) in kinds
        .iter()
        .zip(links)
        .zip(indirections.iter().zip(possibles))
    {
        let mut fields = vec![format!("basic: Basic::{}", basic_variant(basic))];
        if *span != Span::ALL {
            fields.push(format!("window: {}", span.written()));
        }
        if indirection != "Indirection::Either" {
            fields.push(format!("indirection: {indirection}"));
        }
        if values != "None" {
            fields.push(format!("values: {values}"));
        }
        if !links.is_empty() {
            let names: Vec<String> = links.iter().map(|link| format!("{link:?}")).collect();
            fields.push(format!("links: &[{}]", names.join(", ")));
        }
        if fields.len() < 5 {
            fields.push("..Kind::BASE".to_owned());
        }
        written_kinds.push(format!("Kind {{ {} }}", fields.join(", ")));
    }
    written_kinds
}

/// The generated file: its head, naming its source and its commit, the
/// forms read as unknown, then a type a line.
fn generated_table() -> (String, usize) {
    let files = model_files();
    let types: BTreeSet<&str> = files.iter().map(|(name, _)| name.as_str()).collect();
    let mut reading = Reading::default();
    let mut lines = Vec::new();
    let mut rows = 0;
    for (name, text) in &files {
        let mut file = text.lines();
        assert_eq!(file.next(), Some(HEADER), "{name}: the model's header");
        let written: Vec<String> = file
            .map(|line| row(line, name, &types, &mut reading))
            .collect();
        assert!(!written.is_empty(), "{name}: a type of no row");
        rows += written.len();
        lines.push(format!(
            "    Type {{ name: {name:?}, rows: &[{}] }},",
            written.join(", ")
        ));
    }
    let mut out = format!(
        "// SPDX-License-Identifier: Apache-2.0\n\
         //\n\
         // The Arlington PDF Model's types, @generated by `tests/model.rs` from\n\
         // `data/arlington/tsv/`, the model's `tsv/latest/` at commit\n\
         // {COMMIT} (2026-12-27); written\n\
         // again by it under `ATOMOS_BLESS=1`, never edited by hand, and included\n\
         // by `src/model/table.rs`: {} types, {rows} rows.\n\
         //\n\
         // The forms of the columns Required and IndirectReference read as\n\
         // unknown, by which nothing is required and nothing is held direct or\n\
         // indirect:\n",
        files.len()
    );
    for form in &reading.unknown {
        let _ = writeln!(out, "//   {form}");
    }
    out.push_str(
        "//\n\
         // What leaves a list of the column PossibleValues unread, by which any\n\
         // value is possible:\n",
    );
    for form in &reading.unrestricted {
        let _ = writeln!(out, "//   {form}");
    }
    out.push_str(
        "\n/// Every type of the model, sorted by name.\npub(super) static TYPES: &[Type] = &[\n",
    );
    for line in lines {
        out.push_str(&line);
        out.push('\n');
    }
    out.push_str("];\n");
    (out, rows)
}

/// Verifies: REQ-PDF-228. Technique: exhaustive. Oracle: reference (the
/// Arlington PDF Model at commit 322cf4186d54bbfe1712c81c6bc617da8488904b,
/// as published).
///
/// The table is what the model's files make, a row of the table for every
/// row of every file: the files' lines but their headers, counted apart
/// from the reading.
#[test]
fn the_arlington_table_is_every_row_of_the_model() {
    let lines: usize = model_files()
        .iter()
        .map(|(_, text)| text.lines().count() - 1)
        .sum();
    let (table, rows) = generated_table();
    assert_eq!(rows, lines);
    atomos_testkit::golden::held(format!("{CRATE}/{TABLE}"), table);
}

/// Verifies: REQ-PDF-228. Technique: exhaustive. Oracle: reference (the
/// model's README: "Each object ... is represented by a single tabbed
/// separated values (TSV) text file", 613 of them at the pinned commit).
///
/// Every file of the model's `tsv/latest/` is there, and the table's types
/// are sorted by name, as the checker finds them by halving.
#[test]
fn every_file_of_the_model_is_kept_and_found_by_its_name() {
    let names: Vec<String> = model_files().into_iter().map(|(name, _)| name).collect();
    let mut sorted = names.clone();
    sorted.sort_unstable_by(|one, two| one.as_bytes().cmp(two.as_bytes()));
    assert_eq!((names.len(), &names), (613, &sorted));
}

/// Verifies: REQ-PDF-228. Technique: exhaustive. Oracle: specification
/// (the Apache License, Version 2.0, sections 4(a) and 4(d)).
///
/// The model's licence and its notices travel with its files.
#[test]
fn the_model_travels_with_its_licence_and_its_notices() {
    assert!(
        crate_file(LICENCE)
            .contains("Apache License\n                           Version 2.0, January 2004")
    );
    let notice = crate_file(NOTICE);
    assert!(notice.starts_with("Copyright 2020 PDF Association, Inc."));
    assert!(notice.contains("Licensed under the Apache License, Version 2.0"));
}
