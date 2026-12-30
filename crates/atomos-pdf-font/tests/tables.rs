// SPDX-License-Identifier: Apache-2.0

//! The generator of the font layer's fixed tables, and the test that holds
//! every row of them to its published source (CONTRIBUTING section 5d rule
//! 7: a table a published source defines is generated from that source,
//! never written by hand).
//!
//! The sources lie in the crate's `data/`, each as published, unchanged:
//!
//! - `data/agl/`: the Adobe Glyph List and the ITC Zapf Dingbats Glyph
//!   List, version 2.0, at commit 4036a9ca80a62f64f9de4f7321a9a045ad0ecfd6
//!   of github.com/adobe-type-tools/agl-aglfn (BSD-3-Clause, Adobe).
//! - `data/pdfjs/glyphlist.js`: pdf.js's glyph list at commit
//!   1086b4080466e160a1fe77fbc40b20575b061c3b of github.com/mozilla/pdf.js
//!   (Apache-2.0, Mozilla Foundation): the names it gives beyond the Adobe
//!   Glyph List -- TeX's -- and its names of the AMS fonts and of several
//!   characters.
//! - `data/core14/`: Adobe's Core14 AFM files, version 4.1, with the
//!   `MustRead.html` their terms ask to travel with them, as PDFBox carries
//!   them at commit 4438b8fdc67a3a9ebfb194595d0e81f88b708a37 of
//!   github.com/apache/pdfbox: the standard 14's widths and the built-in
//!   encodings of the text fonts (`StandardEncoding`), Symbol and
//!   ZapfDingbats.
//! - `data/pdfbox/`: PDFBox's `WinAnsiEncoding`, `MacRomanEncoding`,
//!   `MacOSRomanEncoding` and `MacExpertEncoding` at that commit (Apache-2.0),
//!   ISO 32000-2 Annex D's tables as hayro took them.
//!
//! The tables are written into `src/tables/glyphs/`, `encodings.rs` and
//! `metrics/` when `ATOMOS_BLESS=1` is set (`cargo xtask build golden
//! --package atomos-pdf-font --test tables`); otherwise the test fails where a file is not
//! what the sources make, so that no row stands that its source does not
//! give.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// The crate's directory.
const CRATE: &str = env!("CARGO_MANIFEST_DIR");

/// The standard 14, by the AFM file's name and the table's.
const FACES: [(&str, &str); 14] = [
    ("Courier", "COURIER"),
    ("Courier-Bold", "COURIER_BOLD"),
    ("Courier-BoldOblique", "COURIER_BOLD_OBLIQUE"),
    ("Courier-Oblique", "COURIER_OBLIQUE"),
    ("Helvetica", "HELVETICA"),
    ("Helvetica-Bold", "HELVETICA_BOLD"),
    ("Helvetica-BoldOblique", "HELVETICA_BOLD_OBLIQUE"),
    ("Helvetica-Oblique", "HELVETICA_OBLIQUE"),
    ("Symbol", "SYMBOL"),
    ("Times-Bold", "TIMES_BOLD"),
    ("Times-BoldItalic", "TIMES_BOLD_ITALIC"),
    ("Times-Italic", "TIMES_ITALIC"),
    ("Times-Roman", "TIMES_ROMAN"),
    ("ZapfDingbats", "ZAPF_DINGBATS"),
];

/// A source file of `data/`, read whole.
fn source(path: &str) -> String {
    let at = format!("{CRATE}/data/{path}");
    std::fs::read_to_string(&at)
        .unwrap_or_else(|error| panic!("{at}: {}", atomos_error::said(&error)))
}

/// Code points written as hexadecimal digits, separated by spaces.
fn code_points(text: &str) -> String {
    text.split_whitespace()
        .map(|digits| {
            let value = u32::from_str_radix(digits, 16)
                .unwrap_or_else(|error| panic!("{digits}: {}", atomos_error::said(&error)));
            char::from_u32(value).unwrap_or_else(|| panic!("{digits} is no scalar value"))
        })
        .collect()
}

/// A glyph list of the Adobe Glyph List's form: `name;XXXX[ XXXX...]` a
/// line, `#` a comment, in the file's order.
fn glyph_list(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .map(|line| {
            let (name, value) = line
                .split_once(';')
                .unwrap_or_else(|| panic!("a glyph list's line without `;`: {line}"));
            (name.to_owned(), code_points(value))
        })
        .collect()
}

/// The assignments `t.name = 0xXXXX;` and `t.name = "text";` of the
/// section of pdf.js's glyph list from the line `start` to the first
/// `end` after it, in their order; every other line of the section is a
/// comment.
fn pdfjs_section(text: &str, start: &str, end: &str) -> Vec<(String, String)> {
    let from = text
        .find(start)
        .unwrap_or_else(|| panic!("pdf.js's glyph list has no `{start}`"))
        + start.len();
    let section = &text[from..];
    let section = &section[..section
        .find(end)
        .unwrap_or_else(|| panic!("`{start}` has no end"))];
    section
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("//"))
        .map(|line| {
            let assignment = line
                .split_once(';')
                .map_or_else(|| panic!("no `;`: {line}"), |(statement, _)| statement);
            let (target, value) = assignment
                .split_once(" = ")
                .unwrap_or_else(|| panic!("no assignment: {line}"));
            let name = target
                .strip_prefix("t.")
                .or_else(|| {
                    target
                        .strip_prefix("t[\"")
                        .and_then(|rest| rest.strip_suffix("\"]"))
                })
                .unwrap_or_else(|| panic!("no name: {line}"));
            let text = if let Some(digits) = value.strip_prefix("0x") {
                code_points(digits)
            } else {
                javascript_string(value)
            };
            (name.to_owned(), text)
        })
        .collect()
}

/// A JavaScript string literal in double quotes whose escapes are
/// `\uXXXX` alone.
fn javascript_string(literal: &str) -> String {
    let inner = literal
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or_else(|| panic!("no string: {literal}"));
    let mut text = String::new();
    let mut rest = inner;
    while let Some(at) = rest.find("\\u") {
        text.push_str(&rest[..at]);
        let digits = rest
            .get(at + 2..at + 6)
            .unwrap_or_else(|| panic!("a short escape: {literal}"));
        text.push_str(&code_points(digits));
        rest = &rest[at + 6..];
    }
    assert!(!rest.contains('\\'), "an escape other than \\u: {literal}");
    text.push_str(rest);
    text
}

/// The `{ 0ooo, "name" }` entries of a PDFBox encoding's table, in their
/// order, the codes octal as Java writes them.
fn pdfbox_encoding(text: &str) -> Vec<(u8, String)> {
    let start = text
        .find("_ENCODING_TABLE = {")
        .unwrap_or_else(|| panic!("no encoding table"));
    let table = &text[start..];
    let table = &table[..table.find("};").unwrap_or_else(|| panic!("no table end"))];
    table
        .split('{')
        .skip(2)
        .map(|entry| {
            let entry = entry.split('}').next().unwrap_or_default();
            let (code, name) = entry
                .split_once(',')
                .unwrap_or_else(|| panic!("an entry without `,`: {entry}"));
            let code = code.trim();
            let digits = code
                .strip_prefix('0')
                .unwrap_or_else(|| panic!("a code not octal: {code}"));
            let code = u8::from_str_radix(digits, 8)
                .unwrap_or_else(|error| panic!("{code}: {}", atomos_error::said(&error)));
            let name = name.trim().trim_matches('"');
            (code, name.to_owned())
        })
        .collect()
}

/// An AFM file's character metrics: each encoded code's glyph name, and
/// each glyph's width.
type Metrics = (Vec<(u8, String)>, Vec<(String, f32)>);

/// What an AFM file's character metrics say: each encoded code's glyph
/// name, and each glyph's width (`C code ; WX width ; N name ; ...`).
fn afm(text: &str) -> Metrics {
    let mut codes = Vec::new();
    let mut widths = Vec::new();
    for line in text.lines().filter(|line| line.starts_with("C ")) {
        let fields: BTreeMap<&str, &str> = line
            .split(';')
            .filter_map(|field| field.trim().split_once(' '))
            .collect();
        let field = |key: &str| {
            fields
                .get(key)
                .unwrap_or_else(|| panic!("no {key}: {line}"))
                .trim()
        };
        let code: i32 = field("C")
            .parse()
            .unwrap_or_else(|error| panic!("{line}: {}", atomos_error::said(&error)));
        let width: f32 = field("WX")
            .parse()
            .unwrap_or_else(|error| panic!("{line}: {}", atomos_error::said(&error)));
        let name = field("N").to_owned();
        if let Ok(code) = u8::try_from(code) {
            codes.push((code, name.clone()));
        }
        widths.push((name, width));
    }
    (codes, widths)
}

/// A string as a Rust literal, every character escaped by its code point.
fn string_literal(text: &str) -> String {
    let mut literal = String::from("\"");
    for c in text.chars() {
        let _ = write!(literal, "\\u{{{:04X}}}", u32::from(c));
    }
    literal.push('"');
    literal
}

/// A character as a Rust literal, escaped by its code point.
fn char_literal(c: char) -> String {
    format!("'\\u{{{:04X}}}'", u32::from(c))
}

/// The most rows a part of a long table holds, so that the file of each
/// part stays within CONTRIBUTING section 5d rule 10's 3,000 lines.
const PART_ROWS: usize = 2_500;

/// The files a generator writes: each path under `src/tables/`, and its
/// text.
type Files = Vec<(String, String)>;

/// A static table of `rows`, which are sorted by key, each key once, in
/// one part.
fn table(out: &mut String, doc: &str, name: &str, types: &str, rows: &[(String, String)]) {
    assert!(!rows.is_empty(), "{name} is empty");
    let _ = write!(
        out,
        "\n/// {doc}\npub(crate) static {name}: Table<{types}> = Table::new(&[&[\n"
    );
    for (key, value) in rows {
        let _ = writeln!(out, "    ({key}, {value}),");
    }
    out.push_str("]]);\n");
}

/// A static table of `rows`, as [`table`], in parts of at most
/// [`PART_ROWS`] rows, each the constant `ROWS` of a module of its own
/// beside the file: those modules, named for the table and their place,
/// and their files in `directory`, are added to `modules` and `files`.
#[expect(
    clippy::too_many_arguments,
    reason = "the table's own four, and the three places its parts go"
)]
fn parted_table(
    out: &mut String,
    modules: &mut Vec<String>,
    files: &mut Files,
    directory: &str,
    about: &[&str],
    doc: &str,
    name: &str,
    types: &str,
    rows: &[(String, String)],
) {
    assert!(!rows.is_empty(), "{name} is empty");
    // As few parts as hold the rows, each as long as the others.
    let count = rows.len().div_ceil(PART_ROWS);
    let mut parts = Vec::new();
    for (index, chunk) in rows.chunks(rows.len().div_ceil(count)).enumerate() {
        let module = format!("{}_{}", name.to_ascii_lowercase(), index + 1);
        let mut text = String::from(LICENCE);
        documented(&mut text, OWN);
        documented(&mut text, &[""]);
        documented(&mut text, about);
        let _ = write!(
            text,
            "\n/// Part {} of `{name}`.\npub(super) const ROWS: &[({})] = &[\n",
            index + 1,
            types.replace("&'static ", "&")
        );
        for (key, value) in chunk {
            let _ = writeln!(text, "    ({key}, {value}),");
        }
        text.push_str("];\n");
        files.push((format!("{directory}/{module}.rs"), text));
        parts.push(format!("{module}::ROWS"));
        modules.push(module);
    }
    let _ = write!(
        out,
        "\n/// {doc}\npub(crate) static {name}: Table<{types}> =\n    Table::new(&[{}]);\n",
        parts.join(", ")
    );
}

/// What every file written opens with: its licence.
const LICENCE: &str = "// SPDX-License-Identifier: Apache-2.0\n\n";

/// The origin a table generated anew from its published source states
/// first, as CONTRIBUTING section 5d rule 47 asks of each file of an
/// adopted crate: it is atomos's own.
const OWN: &[&str] = &["atomos's own."];

/// The origin of the widths' module, which takes the place of hayro-font's
/// `src/generated/metrics.rs` as the crate's `ATTRIBUTION.md` lists it: one
/// line, so that the mark stands in the file's first five (C-GENERATED-1).
const METRICS_ORIGIN: &[&str] =
    &["Follows `hayro-font`: `hayro-font/src/generated/metrics.rs`; its tables generated anew."];

/// `lines` as inner documentation, an empty line as `//!` alone.
fn documented(out: &mut String, lines: &[&str]) {
    for line in lines {
        if line.is_empty() {
            out.push_str("//!\n");
        } else {
            let _ = writeln!(out, "//! {line}");
        }
    }
}

/// A file's head: its licence, then its documentation -- its `origin`,
/// then one line a line of `about`: what it is, from which sources, with
/// the mark -- then the modules of its parts, then the table type when it
/// writes a table itself.
fn head(origin: &[&str], about: &[&str], modules: &[String], tables: bool) -> String {
    let mut out = String::from(LICENCE);
    documented(&mut out, origin);
    documented(&mut out, &[""]);
    documented(&mut out, about);
    if !modules.is_empty() {
        out.push('\n');
        for module in modules {
            let _ = writeln!(out, "mod {module};");
        }
    }
    if tables {
        out.push_str("\nuse crate::tables::Table;\n");
    }
    out
}

/// Rows of names to texts, sorted by name.
fn text_rows(map: &BTreeMap<String, String>) -> Vec<(String, String)> {
    map.iter()
        .map(|(name, text)| {
            (
                format!("{:?}", name_literal_check(name)),
                string_literal(text),
            )
        })
        .collect()
}

/// A name, held to the ASCII a Rust literal writes as it is.
fn name_literal_check(name: &str) -> &str {
    assert!(
        name.bytes().all(|byte| byte.is_ascii_graphic()),
        "a name not of printable ASCII: {name:?}"
    );
    name
}

/// The rows of the ITC Zapf Dingbats Glyph List: each name to its one
/// character, sorted by name.
fn zapf_dingbats_rows() -> Vec<(String, String)> {
    let mut zapf = BTreeMap::new();
    for (name, text) in &glyph_list(&source("agl/zapfdingbats.txt")) {
        let mut chars = text.chars();
        let (Some(c), None) = (chars.next(), chars.next()) else {
            panic!("a Zapf Dingbats name of more than one character: {name}");
        };
        zapf.insert(name.clone(), c);
    }
    zapf.iter()
        .map(|(name, c)| (format!("{:?}", name_literal_check(name)), char_literal(*c)))
        .collect()
}

/// The glyph lists' files: `glyphs/mod.rs` and the parts of its two long
/// tables.
fn glyphs() -> Files {
    let agl = glyph_list(&source("agl/glyphlist.txt"));
    let pdfjs = source("pdfjs/glyphlist.js");
    let main = pdfjs_section(
        &pdfjs,
        "const getGlyphsUnicode = getLookupTableFactory(function (t) {",
        "\n});",
    );
    let ams = pdfjs_section(&pdfjs, "function addAMSGlyphsUnicode(t) {", "\n}\n");
    let sequences = pdfjs_section(&pdfjs, "function addGlyphsUnicodeSequences(t) {", "\n}\n");

    // The Adobe Glyph List's names, then pdf.js's beyond them.
    let mut names = BTreeMap::new();
    for (name, text) in &agl {
        names.insert(name.clone(), text.clone());
    }
    let beyond: Vec<&(String, String)> = main
        .iter()
        .filter(|(name, _)| !names.contains_key(name))
        .collect();
    for (name, text) in &beyond {
        names.insert(name.clone(), text.clone());
    }
    // A code point's first name in the Adobe Glyph List's order, then in
    // pdf.js's.
    let mut reverse = BTreeMap::new();
    for (name, text) in agl.iter().chain(beyond.iter().copied()) {
        let mut chars = text.chars();
        if let (Some(c), None) = (chars.next(), chars.next()) {
            reverse.entry(c).or_insert_with(|| name.clone());
        }
    }
    // pdf.js's names for the text alone, the later assignment standing.
    let mut tex = BTreeMap::new();
    for (name, text) in ams.iter().chain(&sequences) {
        tex.insert(name.clone(), text.clone());
    }

    let about = [
        "The glyph lists' tables, @generated by `tests/tables.rs` from `data/agl/`",
        "-- the Adobe Glyph List and the ITC Zapf Dingbats Glyph List, version",
        "2.0 -- and `data/pdfjs/glyphlist.js`, pdf.js's glyph list; written again",
        "by it under `ATOMOS_BLESS=1`, never edited by hand.",
    ];
    let mut out = String::new();
    let mut modules = Vec::new();
    let mut files = Files::new();
    parted_table(
        &mut out,
        &mut modules,
        &mut files,
        "glyphs",
        &about,
        "The Adobe Glyph List's names, and pdf.js's beyond them: a name to its text.",
        "GLYPH_NAMES",
        "&'static str, &'static str",
        &text_rows(&names),
    );
    let rows: Vec<(String, String)> = reverse
        .iter()
        .map(|(c, name)| (char_literal(*c), format!("{name:?}")))
        .collect();
    parted_table(
        &mut out,
        &mut modules,
        &mut files,
        "glyphs",
        &about,
        "A code point to its first name in the Adobe Glyph List, else in pdf.js's.",
        "REVERSE_GLYPH_NAMES",
        "char, &'static str",
        &rows,
    );
    table(
        &mut out,
        "pdf.js's names of the AMS fonts and of several characters: a name to its text.",
        "TEX_GLYPH_NAMES",
        "&'static str, &'static str",
        &text_rows(&tex),
    );
    let rows = zapf_dingbats_rows();
    table(
        &mut out,
        "The ITC Zapf Dingbats Glyph List: a name to its character.",
        "ZAPF_DINGBATS_NAMES",
        "&'static str, char",
        &rows,
    );
    files.insert(
        0,
        (
            "glyphs/mod.rs".to_owned(),
            head(OWN, &about, &modules, true) + &out,
        ),
    );
    files
}

/// Rows of codes to names, each code's last entry standing, as PDFBox's
/// `Encoding.add` keeps it.
fn code_rows(entries: &[(u8, String)]) -> Vec<(String, String)> {
    let mut codes = BTreeMap::new();
    for (code, name) in entries {
        codes.insert(*code, name.clone());
    }
    codes
        .iter()
        .map(|(code, name)| (code.to_string(), format!("{:?}", name_literal_check(name))))
        .collect()
}

/// Rows of names to codes, each name's first code standing, as PDFBox's
/// `Encoding.add` keeps it.
fn name_rows(entries: &[(u8, String)]) -> Vec<(String, String)> {
    let mut names = BTreeMap::new();
    for (code, name) in entries {
        names.entry(name.clone()).or_insert(*code);
    }
    names
        .iter()
        .map(|(name, code)| (format!("{:?}", name_literal_check(name)), code.to_string()))
        .collect()
}

/// The encodings' file.
fn encodings() -> String {
    let (standard, _) = afm(&source("core14/Helvetica.afm"));
    let (symbol, _) = afm(&source("core14/Symbol.afm"));
    let (dingbats, _) = afm(&source("core14/ZapfDingbats.afm"));
    let win_ansi = pdfbox_encoding(&source("pdfbox/WinAnsiEncoding.java"));
    let mac_roman = pdfbox_encoding(&source("pdfbox/MacRomanEncoding.java"));
    let mac_os_roman = pdfbox_encoding(&source("pdfbox/MacOSRomanEncoding.java"));
    let mac_expert = pdfbox_encoding(&source("pdfbox/MacExpertEncoding.java"));

    let mut out = head(
        OWN,
        &[
            "The simple fonts' encodings (ISO 32000-2 Annex D), @generated by",
            "`tests/tables.rs` from `data/core14/` -- `StandardEncoding` as the text",
            "fonts' AFM files encode, Symbol's and ZapfDingbats' own -- and",
            "`data/pdfbox/`, PDFBox's encodings; written again by it under",
            "`ATOMOS_BLESS=1`, never edited by hand.",
        ],
        &[],
        true,
    );
    let code = "u8, &'static str";
    let name = "&'static str, u8";
    table(
        &mut out,
        "`StandardEncoding`: a code to its glyph name.",
        "STANDARD",
        code,
        &code_rows(&standard),
    );
    table(
        &mut out,
        "`WinAnsiEncoding`: a code to its glyph name.",
        "WIN_ANSI",
        code,
        &code_rows(&win_ansi),
    );
    table(
        &mut out,
        "`MacRomanEncoding`: a code to its glyph name.",
        "MAC_ROMAN",
        code,
        &code_rows(&mac_roman),
    );
    table(
        &mut out,
        "`MacRomanEncoding`: a glyph name to its first code.",
        "MAC_ROMAN_INVERSE",
        name,
        &name_rows(&mac_roman),
    );
    table(
        &mut out,
        "The Mac OS Roman character set's additions: a code to its glyph name.",
        "MAC_OS_ROMAN",
        code,
        &code_rows(&mac_os_roman),
    );
    table(
        &mut out,
        "The Mac OS Roman character set's additions: a glyph name to its code.",
        "MAC_OS_ROMAN_INVERSE",
        name,
        &name_rows(&mac_os_roman),
    );
    table(
        &mut out,
        "`MacExpertEncoding`: a code to its glyph name.",
        "MAC_EXPERT",
        code,
        &code_rows(&mac_expert),
    );
    table(
        &mut out,
        "Symbol's built-in encoding: a code to its glyph name.",
        "SYMBOL",
        code,
        &code_rows(&symbol),
    );
    table(
        &mut out,
        "ZapfDingbats' built-in encoding: a code to its glyph name.",
        "ZAPF_DINGBATS",
        code,
        &code_rows(&dingbats),
    );
    out
}

/// The widths' files: `metrics.rs`, and a module of each family's faces
/// beside it.
fn metrics() -> Files {
    let about = [
        "The standard 14's widths, in thousandths of the em, @generated by",
        "`tests/tables.rs` from `data/core14/`, Adobe's Core14 AFM files, version",
        "4.1; written again by it under `ATOMOS_BLESS=1`, never edited by hand.",
    ];
    let mut families: BTreeMap<String, (String, Vec<&str>)> = BTreeMap::new();
    for (file, name) in FACES {
        let family =
            file.split('-')
                .next()
                .unwrap_or(file)
                .chars()
                .fold(String::new(), |mut module, c| {
                    if c.is_ascii_uppercase() && !module.is_empty() {
                        module.push('_');
                    }
                    module.push(c.to_ascii_lowercase());
                    module
                });
        let (out, names) = families.entry(family).or_default();
        names.push(name);
        let (_, widths) = afm(&source(&format!("core14/{file}.afm")));
        let mut sorted = BTreeMap::new();
        for (glyph, width) in widths {
            assert!(
                sorted.insert(glyph.clone(), width).is_none(),
                "{file}: {glyph} twice"
            );
        }
        let rows: Vec<(String, String)> = sorted
            .iter()
            .map(|(glyph, width)| {
                (
                    format!("{:?}", name_literal_check(glyph)),
                    format!("{width:?}"),
                )
            })
            .collect();
        table(
            out,
            &format!("{file}: a glyph name to its width."),
            name,
            "&'static str, f32",
            &rows,
        );
    }
    let modules: Vec<String> = families.keys().cloned().collect();
    let mut index = head(METRICS_ORIGIN, &about, &modules, false);
    index.push('\n');
    let mut files = Files::new();
    for (module, (out, names)) in &families {
        let imported = match names.as_slice() {
            [one] => (*one).to_owned(),
            _ => format!("{{{}}}", names.join(", ")),
        };
        let _ = writeln!(index, "pub(crate) use {module}::{imported};");
        files.push((
            format!("metrics/{module}.rs"),
            head(OWN, &about, &[], true) + out,
        ));
    }
    files.insert(0, ("metrics/mod.rs".to_owned(), index));
    files
}

/// Holds each of `files` to its text, or writes it under `ATOMOS_BLESS=1`.
fn hold_all(files: &Files) {
    for (file, text) in files {
        hold(file, text);
    }
}

/// Holds `file` to `text`, or writes it under `ATOMOS_BLESS=1`.
fn hold(file: &str, text: &str) {
    atomos_testkit::golden::held(format!("{CRATE}/src/tables/{file}"), text);
}

/// Verifies: REQ-PDF-38. Technique: exhaustive. Oracle: reference (the
/// Adobe Glyph List and pdf.js's glyph list, as published).
///
/// Every row of the glyph lists' tables is what their sources give, and
/// every name of the sources has its row.
#[test]
fn the_glyph_lists_tables_are_every_row_of_their_sources() {
    hold_all(&glyphs());
}

/// Verifies: REQ-PDF-39. Technique: exhaustive. Oracle: reference (Adobe's
/// Core14 AFM files and PDFBox's encodings, as published).
///
/// Every row of the encodings' tables is what their sources give.
#[test]
fn the_encodings_tables_are_every_row_of_their_sources() {
    hold("encodings.rs", &encodings());
}

/// Verifies: REQ-PDF-40. Technique: exhaustive. Oracle: reference (Adobe's
/// Core14 AFM files, as published).
///
/// Every width of the standard 14's tables is its AFM file's.
#[test]
fn the_standard_widths_are_every_row_of_the_afm_files() {
    hold_all(&metrics());
}

/// Verifies: REQ-PDF-39. Technique: exhaustive. Oracle: reference
/// (ISO 32000-2 Annex D: the twelve text fonts share `StandardEncoding`).
///
/// The text fonts' AFM files encode alike, so `StandardEncoding` is one
/// table whichever of them it is read from; Symbol's and ZapfDingbats'
/// are their own.
#[test]
fn the_twelve_text_fonts_encode_as_one_standard_encoding() {
    let encodings: BTreeSet<Vec<(u8, String)>> = FACES
        .iter()
        .filter(|(file, _)| !matches!(*file, "Symbol" | "ZapfDingbats"))
        .map(|(file, _)| afm(&source(&format!("core14/{file}.afm"))).0)
        .collect();
    assert_eq!(encodings.len(), 1);
    let (symbol, _) = afm(&source("core14/Symbol.afm"));
    assert!(encodings.iter().all(|standard| *standard != symbol));
}

/// Verifies: REQ-PDF-40. Technique: exhaustive. Oracle: specification (the
/// Core14 AFM files' terms, `MustRead.html`).
///
/// The AFM files travel with the file their terms name, and each keeps
/// its copyright notice.
#[test]
fn the_afm_files_travel_with_their_terms_and_notices() {
    let terms = source("core14/MustRead.html");
    assert!(terms.contains(
        "This file and the 14 PostScript(R) AFM files it accompanies may be used, copied, and \
         distributed for any purpose and without charge"
    ));
    for (file, _) in FACES {
        assert!(
            source(&format!("core14/{file}.afm")).contains("Comment Copyright"),
            "{file}.afm without its notice"
        );
    }
}
