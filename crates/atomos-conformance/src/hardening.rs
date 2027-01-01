// SPDX-License-Identifier: Apache-2.0

//! §12, the hardening maxim, as the code holds it: every service atomos
//! writes carries the baseline, one module writes units, and nothing
//! switches hardening off.
//!
//! Units are rendered in Rust by one module (§5a), atomos-modules'
//! `systemd`, which writes into every unit the baseline the program
//! manifest's leaf holds in `baseline.rs`'s `const BASELINE` (decision
//! 0323). So three rules hold it:
//!
//! - [`BASELINE`]: the baseline the unit module writes is the table its page,
//!   `docs/modules/systemd-unit.md`, gives under "Every unit gets these" --
//!   each pair the one has, the other has -- so that a directive leaves the
//!   baseline only in a diff that says so on the page as well. A row may
//!   name several directives: with one value it is each one's, with as many
//!   values as directives they pair in order. Whether systemd then reads
//!   each of them is the systemd oracle's question.
//! - [`UNIT_WRITERS`]: no source of the product writes a unit file's
//!   section as a string -- a string's line that is a section's header
//!   alone, `[Unit]`, `[Service]`, `[Socket]`, `[Timer]` and the rest, read
//!   as systemd reads a unit (`atomos-unit-file`) --, the unit module
//!   neither, which writes every unit through that crate's typed form; and
//!   no source outside the unit module renders a unit through the typed
//!   form (`atomos_unit_file::written::Unit`, or the module `written`
//!   itself), while a line or a part of it may be named anywhere -- but the
//!   excepted: the test daemon's unit, in a test image's own layer, which
//!   the baseline would stop from answering what it is asked; and the
//!   claims' breakers, which lay a drop-in over a unit on a machine under
//!   test for a moment and take it away again (Q-230); and the CI's
//!   scheduled jobs' units, user units of the CI's own machines that no
//!   image carries, which the driver's module of the jobs' units renders
//!   through the typed form from the jobs' one definition. Each exception
//!   still writes a section or renders a unit, or it leaves the list.
//! - [`SWITCHES`]: no name or string of the product's code is a switch to
//!   relax hardening -- `disable_hardening`, `skip_hardening` and
//!   `no_hardening`, as a field, a variable or an environment variable's
//!   name in any case, and a name ending in `hardening` set to `false` or
//!   `off` (§12: "Hardening is not switchable").
//!
//! The code is read as the build compiles it: its comments and its tests
//! are no part of it, and a file the rules cannot read is a finding (fail
//! closed). These fix the defect D5 of the shell's check, whose expression
//! once saw neither a section's header alone on a line nor `[Socket]` and
//! `[Timer]`, whose comment filter after `grep -rn` filtered nothing, and
//! which read a moved atomos-modules as "no modules yet".

use std::collections::BTreeMap;

use crate::helpers::{Kind, Lexeme, production_lexemes};
use crate::syntax::{self, is_production};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The id of [`BASELINE`] (decision 0279).
const BASELINE_ID: &str = "C-HARDENING-1";

/// The id of [`UNIT_WRITERS`] (decision 0279).
const UNIT_WRITERS_ID: &str = "C-HARDENING-2";

/// The id of [`SWITCHES`] (decision 0279).
const SWITCHES_ID: &str = "C-HARDENING-3";

/// The file that holds the baseline the unit module writes into every unit
/// (decision 0323).
const WRITER: &str = "crates/atomos-program-manifest/src/baseline.rs";

/// The page that says what the baseline is.
const PAGE: &str = "docs/modules/systemd-unit.md";

/// The places the baseline's rule reads.
const BASELINE_PLACES: &[&str] = &[WRITER, PAGE];

/// The unit module: each of its files writes units.
const UNIT_MODULE: &str = "crates/atomos-modules/src/systemd/";

/// The crates, whose code the other two rules read.
const CRATES: &[&str] = &["crates/"];

/// This file, whose cases write what its rules find.
const OWN_SOURCE: &str = "crates/atomos-conformance/src/hardening.rs";

/// The sources but the unit module that write units: the claims' breakers;
/// the delivery's drop-in that tells every atomos unit its record on a
/// measured image's share (roadmap M0.101); the test daemon's, in a test
/// image's own layer, which the test fitting writes (roadmap M3.259); and
/// the CI's scheduled jobs', user units of the CI's own machines that no
/// image carries, rendered through the typed form by the driver's module
/// of the jobs' units (roadmap M0.707).
const EXCEPTED: &[&str] = &[
    "crates/atomos-config/src/expectations/unit_files.rs",
    "crates/atomos-engine/src/deliver.rs",
    "crates/atomos-test-image/src/layer.rs",
    "crates/atomos-ci/src/job_units.rs",
];

/// The sections of a unit file, by their headers' names.
const SECTIONS: &[&str] = &[
    "Unit",
    "Service",
    "Socket",
    "Timer",
    "Path",
    "Mount",
    "Automount",
    "Swap",
    "Slice",
    "Scope",
    "Install",
];

/// The names of a switch to relax hardening, in lower case.
const SWITCH_NAMES: &[&str] = &["disable_hardening", "skip_hardening", "no_hardening"];

/// A directive and its value, and the line that says it.
type Pair = ((String, String), usize);

/// What a finding says where the baseline could not be read from `path`.
fn unreadable(path: &str, line: usize, what: &str) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: BASELINE_ID,
        message: format!(
            "{what}: the page keeps the baseline in the table under \"Every unit gets these\", \
             the code in const BASELINE, a slice of (\"Directive\", \"value\") pairs"
        ),
    }
}

/// The string literal `expression` is, where it is one.
fn string(expression: &syn::Expr) -> Option<&syn::LitStr> {
    match expression {
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(string),
            ..
        }) => Some(string),
        _ => None,
    }
}

/// The array `expression` is, or refers to.
fn array(expression: &syn::Expr) -> Option<&syn::ExprArray> {
    match expression {
        syn::Expr::Reference(reference) => array(&reference.expr),
        syn::Expr::Array(array) => Some(array),
        _ => None,
    }
}

/// The directive and its value `entry` writes, where it is a pair of
/// string literals.
fn pair(entry: &syn::Expr) -> Option<Pair> {
    let syn::Expr::Tuple(tuple) = entry else {
        return None;
    };
    let mut strings = tuple.elems.iter().map(string);
    match (strings.next(), strings.next(), strings.next()) {
        (Some(Some(directive)), Some(Some(value)), None) => Some((
            (directive.value(), value.value()),
            syntax::place(directive.span()).0,
        )),
        _ => None,
    }
}

/// The baseline the writer's `const BASELINE` writes; or the finding that
/// it could not be read.
fn written(code: &[u8]) -> Result<Vec<Pair>, Finding> {
    let file = syntax::read(WRITER, code, BASELINE_ID)?;
    let Some(constant) = file.items.iter().find_map(|item| match item {
        syn::Item::Const(constant) if constant.ident == "BASELINE" => Some(constant),
        _ => None,
    }) else {
        return Err(unreadable(WRITER, 0, "holds no const BASELINE"));
    };
    let line = syntax::place(constant.ident.span()).0;
    let entries = array(&constant.expr)
        .ok_or_else(|| unreadable(WRITER, line, "BASELINE is no slice the rule can read"))?;
    entries
        .elems
        .iter()
        .map(|entry| {
            pair(entry).ok_or_else(|| {
                unreadable(
                    WRITER,
                    line,
                    "BASELINE holds an entry that is no pair of string literals",
                )
            })
        })
        .collect()
}

/// The code spans of a table's cell: what each pair of backticks
/// encloses.
fn code_spans(cell: &str) -> Vec<&str> {
    let pieces: Vec<&str> = cell.split('`').collect();
    pieces
        .iter()
        .enumerate()
        .filter(|(index, piece)| index % 2 == 1 && index + 1 < pieces.len() && !piece.is_empty())
        .map(|(_, piece)| *piece)
        .collect()
}

/// The baseline the page's table gives, a row's line each; or the finding
/// that it could not be read.
fn documented(page: &[u8]) -> Result<Vec<Pair>, Finding> {
    let text = std::str::from_utf8(page)
        .map_err(|_| unreadable(PAGE, 0, "is no UTF-8 text the rule can read"))?;
    let mut pairs = Vec::new();
    let mut within = false;
    for (index, line) in text.lines().enumerate() {
        if line.starts_with("Every unit gets these") {
            within = true;
        } else if within && line.starts_with("And these") {
            break;
        }
        if !within || !line.starts_with("| `") {
            continue;
        }
        let mut cells = line.split('|').skip(1);
        let names = code_spans(cells.next().unwrap_or_default());
        let values = code_spans(cells.next().unwrap_or_default());
        if values.len() != 1 && values.len() != names.len() {
            return Err(Finding {
                path: PAGE.to_owned(),
                line: index + 1,
                column: 0,
                rule: BASELINE_ID,
                message: format!(
                    "the baseline's row names {} directive(s) and {} value(s): one value is \
                     each directive's, or as many values as directives pair in order",
                    names.len(),
                    values.len()
                ),
            });
        }
        for (at, name) in names.iter().enumerate() {
            let value = values.get(at).unwrap_or(&values[0]);
            pairs.push((((*name).to_owned(), (*value).to_owned()), index + 1));
        }
    }
    if pairs.is_empty() {
        return Err(unreadable(
            PAGE,
            0,
            "holds no row of the baseline under \"Every unit gets these\"",
        ));
    }
    Ok(pairs)
}

/// §12: the baseline the writer writes is the page's table, pair for pair;
/// the writer and the page there.
fn baseline(tree: &Tree) -> Vec<Finding> {
    let absent = |path: &str, what: &str| Finding {
        path: path.to_owned(),
        line: 0,
        column: 0,
        rule: BASELINE_ID,
        message: format!("is not there, and with it {what}: point the rule at where it went"),
    };
    let (code, page) = match (tree.file(WRITER), tree.file(PAGE)) {
        (Some(code), Some(page)) => (code, page),
        (code, page) => {
            let mut findings = Vec::new();
            if code.is_none() {
                findings.push(absent(
                    WRITER,
                    "the one place the \u{a7}12 baseline is written",
                ));
            }
            if page.is_none() {
                findings.push(absent(
                    PAGE,
                    "the statement of what the \u{a7}12 baseline is",
                ));
            }
            return findings;
        }
    };
    let (written, documented) = match (written(code), documented(page)) {
        (Ok(written), Ok(documented)) => (written, documented),
        (written, documented) => {
            return written.err().into_iter().chain(documented.err()).collect();
        }
    };
    let written: BTreeMap<(String, String), usize> = written.into_iter().collect();
    let documented: BTreeMap<(String, String), usize> = documented.into_iter().collect();
    let mut findings = Vec::new();
    for ((directive, value), line) in &documented {
        if !written.contains_key(&(directive.clone(), value.clone())) {
            findings.push(Finding {
                path: PAGE.to_owned(),
                line: *line,
                column: 0,
                rule: BASELINE_ID,
                message: format!(
                    "says every unit gets {directive}={value}, and {WRITER}'s BASELINE does not \
                     write it: hardening is the default; a service that genuinely needs it \
                     relaxed is a named exception, not a missing line"
                ),
            });
        }
    }
    for ((directive, value), line) in &written {
        if !documented.contains_key(&(directive.clone(), value.clone())) {
            findings.push(Finding {
                path: WRITER.to_owned(),
                line: *line,
                column: 0,
                rule: BASELINE_ID,
                message: format!(
                    "writes {directive}={value} into every unit, and {PAGE} does not say so: \
                     add it to the table under \"Every unit gets these\", with why (\u{a7}8)"
                ),
            });
        }
    }
    findings
}

/// The first section of a unit whose header `text` holds as a line of its
/// own, read as systemd reads a unit file (`atomos_unit_file::statements`),
/// where one is -- past a line systemd refuses too, which a string that is
/// a piece of a unit may hold before a header.
fn section(text: &str) -> Option<&'static str> {
    let mut rest = text;
    loop {
        let mut refused = None;
        for statement in atomos_unit_file::statements(rest) {
            match statement {
                atomos_unit_file::Statement::Header { name, .. } => {
                    if let Some(known) = SECTIONS.iter().copied().find(|known| *known == name) {
                        return Some(known);
                    }
                }
                atomos_unit_file::Statement::Refused(at) => refused = Some(at.at.offset()),
                _ => {}
            }
        }
        rest = rest.get(refused?..)?.split_once(['\n', '\r', '\0'])?.1;
    }
}

/// What `rule` finds in the code outside its tests of every source of the
/// crates but this file and those `skipped` leaves out: what `found` finds
/// in its lexemes, and the finding that a file could not be read.
fn every_production_source(
    tree: &Tree,
    rule: &'static str,
    skipped: impl Fn(&str) -> bool,
    found: impl Fn(&str, &[Lexeme]) -> Vec<Finding>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, bytes) in tree
        .under(CRATES)
        .filter(|(path, _)| is_production(path) && *path != OWN_SOURCE && !skipped(path))
    {
        match production_lexemes(path, bytes, rule) {
            Ok(lexemes) => findings.extend(found(path, &lexemes)),
            Err(unread) => findings.push(unread),
        }
    }
    findings
}

/// §12 and §5a: every string of the product's code that writes a unit's
/// section -- the unit module's too, which writes every unit through
/// atomos-unit-file's typed form --, every use outside the unit module of
/// the typed form's rendering ([`names_the_rendering`]), and every exception
/// that is gone or writes none.
fn unit_writers(tree: &Tree) -> Vec<Finding> {
    let finding = |path: &str, line, column, message: String| Finding {
        path: path.to_owned(),
        line,
        column,
        rule: UNIT_WRITERS_ID,
        message,
    };
    let mut findings = every_production_source(
        tree,
        UNIT_WRITERS_ID,
        |_| false,
        |path, lexemes| {
            let in_the_module = path.starts_with(UNIT_MODULE);
            let sections: Vec<(&Lexeme, &str)> = lexemes
                .iter()
                .filter_map(|lexeme| match &lexeme.kind {
                    Kind::Text(text) => section(text).map(|name| (lexeme, name)),
                    _ => None,
                })
                .collect();
            let typed: Vec<&Lexeme> = lexemes
                .iter()
                .enumerate()
                .filter(|(index, _)| !in_the_module && names_the_rendering(lexemes, *index))
                .map(|(_, lexeme)| lexeme)
                .collect();
            if EXCEPTED.contains(&path) {
                return if sections.is_empty() && typed.is_empty() {
                    vec![finding(
                        path,
                        0,
                        0,
                        "is excepted as a unit writer, and writes no unit's section: take it \
                         off the rule's list of exceptions"
                            .to_owned(),
                    )]
                } else {
                    Vec::new()
                };
            }
            sections
                .into_iter()
                .map(|(lexeme, name)| {
                    finding(
                        path,
                        lexeme.line,
                        lexeme.column,
                        if in_the_module {
                            format!(
                                "writes a unit's [{name}] section by hand (\u{a7}5a): the unit \
                                 module writes every unit through atomos-unit-file's typed form, \
                                 its text by text_or_refusal"
                            )
                        } else {
                            format!(
                                "writes a unit's [{name}] section itself (\u{a7}5a): a unit goes \
                                 through systemd::install, a packaged unit's conditions through \
                                 systemd::condition"
                            )
                        },
                    )
                })
                .chain(typed.into_iter().map(|lexeme| {
                    finding(
                        path,
                        lexeme.line,
                        lexeme.column,
                        "renders a unit through atomos-unit-file's typed form itself \
                         (\u{a7}5a): a unit goes through systemd::install"
                            .to_owned(),
                    )
                }))
                .collect()
        },
    );
    findings.extend(
        EXCEPTED
            .iter()
            .filter(|path| tree.file(path).is_none())
            .map(|path| {
                finding(
                    path,
                    0,
                    0,
                    "is excepted as a unit writer, and is not there: point the rule's list at \
                     where it went, or take it off"
                        .to_owned(),
                )
            }),
    );
    findings
}

/// Whether the lexeme at `index` of `lexemes` reaches the rendering of
/// atomos-unit-file's typed form, `written::Unit`, whose text is a unit's:
/// the path `atomos_unit_file::written::Unit`, alone or in a group at any
/// depth; the module `written` itself, named or renamed, from which the
/// rendering is a step away; a glob over the crate or the module; or the
/// crate under another name, `atomos_unit_file as u` or
/// `atomos_unit_file::{self as u}`. A line of the form
/// (`written::Line`), a part (`written::Part`) and the quoting may be named
/// anywhere: only the unit module renders.
fn names_the_rendering(lexemes: &[Lexeme], index: usize) -> bool {
    if !matches!(lexemes.get(index).map(|lexeme| &lexeme.kind), Some(Kind::Name(name)) if name == "atomos_unit_file")
    {
        return false;
    }
    // Whether the path at hand, from the crate, reaches the rendering.
    let renders = |path: &[String]| match path {
        [module] => module == "written",
        [module, item, ..] => module == "written" && item == "Unit",
        [] => false,
    };
    // Whether the lexeme before begins a segment of the path: `::`, a
    // group's opening, or a `,` inside one.
    let mut begun = false;
    // Whether the lexeme before is a `:` joined to the next.
    let mut colon = false;
    // Whether the item at hand is given another name (`as`).
    let mut renamed = false;
    // The path, from the crate, of each group the item at hand is inside,
    // and the item's own path; none once the item was a group.
    let mut groups: Vec<Vec<String>> = Vec::new();
    let mut item: Option<Vec<String>> = Some(Vec::new());
    // Whether the item just ended reaches the rendering: the module itself,
    // or the crate under another name.
    let ended = |item: &Option<Vec<String>>, renamed: bool| {
        item.as_deref()
            .is_some_and(|path| renders(path) || (renamed && path.is_empty()))
    };
    for (step, lexeme) in lexemes.iter().skip(index + 1).enumerate() {
        match &lexeme.kind {
            Kind::Name(name) if step == 0 && name == "as" => return true,
            // `::`, whose second `:` is joined to a `*` or a `{` after it.
            Kind::Punct(':', _) if colon => {
                colon = false;
                begun = true;
            }
            Kind::Punct(':', true) => colon = true,
            Kind::Name(name) if begun => {
                if name != "self"
                    && let Some(path) = item.as_mut()
                {
                    path.push(name.clone());
                    if path.len() > 1 && renders(path) {
                        return true;
                    }
                }
                begun = false;
            }
            Kind::Punct('*', _) if begun => {
                return item
                    .as_deref()
                    .is_some_and(|path| path.is_empty() || renders(path));
            }
            // A group opens only right after `::`; any other edge closes
            // one, or ends the path outside every group.
            Kind::Edge if begun => groups.push(item.clone().unwrap_or_default()),
            Kind::Edge if !groups.is_empty() => {
                if ended(&item, renamed) {
                    return true;
                }
                groups.pop();
                if groups.is_empty() {
                    return false;
                }
                item = None;
                renamed = false;
            }
            Kind::Punct(',', _) if !groups.is_empty() => {
                if ended(&item, renamed) {
                    return true;
                }
                item = groups.last().cloned();
                renamed = false;
                begun = true;
            }
            Kind::Name(name) if !groups.is_empty() && name == "as" => renamed = true,
            // The name `as` gives, inside a group.
            _ if !groups.is_empty() => {}
            _ => return ended(&item, renamed),
        }
    }
    ended(&item, renamed)
}

/// Whether `text` holds a switch's name, in any case.
fn names_a_switch(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    SWITCH_NAMES.iter().any(|name| lower.contains(name))
}

/// Whether `text` sets hardening off, in any case: `hardening`, then `:` or
/// `=`, then `false` or `off`, spaces between.
fn sets_hardening_off(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.match_indices("hardening").any(|(start, word)| {
        lower[start + word.len()..]
            .trim_start()
            .strip_prefix([':', '='])
            .map(str::trim_start)
            .is_some_and(|value| value.starts_with("false") || value.starts_with("off"))
    })
}

/// The value `name`, the lexeme at `index` of `lexemes`, is given, where it
/// ends in `hardening` and is set to `false` or `off`: `name: false`,
/// `name = off`.
fn switched_off<'a>(name: &str, lexemes: &'a [Lexeme], index: usize) -> Option<&'a str> {
    let set = matches!(
        lexemes.get(index + 1).map(|next| &next.kind),
        Some(Kind::Punct(':' | '=', false))
    );
    match lexemes.get(index + 2).map(|value| &value.kind) {
        Some(Kind::Name(value))
            if set
                && name.to_ascii_lowercase().ends_with("hardening")
                && (value.eq_ignore_ascii_case("false") || value.eq_ignore_ascii_case("off")) =>
        {
            Some(value)
        }
        _ => None,
    }
}

/// §12: every name and string of the product's code that is a switch to
/// relax hardening.
fn switches(tree: &Tree) -> Vec<Finding> {
    every_production_source(
        tree,
        SWITCHES_ID,
        |_| false,
        |path, lexemes| {
            let mut findings = Vec::new();
            for (index, lexeme) in lexemes.iter().enumerate() {
                let switch = match &lexeme.kind {
                    Kind::Name(name) if names_a_switch(name) => format!("{name} is"),
                    Kind::Text(text) if names_a_switch(text) || sets_hardening_off(text) => {
                        "a string names".to_owned()
                    }
                    Kind::Name(name) => match switched_off(name, lexemes, index) {
                        Some(value) => format!("{name}, set to {value}, is"),
                        None => continue,
                    },
                    _ => continue,
                };
                findings.push(Finding {
                    path: path.to_owned(),
                    line: lexeme.line,
                    column: lexeme.column,
                    rule: SWITCHES_ID,
                    message: format!(
                        "{switch} a switch to relax hardening, which \u{a7}12 allows as no flag, \
                         field or variable: remove it -- the escape hatch is a low-level module, \
                         not an option"
                    ),
                });
            }
            findings
        },
    )
}

/// The unit module's baseline of two directives, and its page's table.
pub(crate) const WRITTEN_AND_SAID: [(&str, &str); 2] = [
    (
        WRITER,
        "const BASELINE: &[(&str, &str)] = &[\n    (\"NoNewPrivileges\", \"yes\"),\n    \
         (\"ProtectSystem\", \"strict\"),\n    (\"ProtectHome\", \"yes\"),\n];\n",
    ),
    (
        PAGE,
        "# The unit\n\n| `NoNewPrivileges` | `yes` | elsewhere |\n\n\
         Every unit gets these, whatever the caller asked for:\n\n\
         | Directive | Value | Why |\n| --- | --- | --- |\n\
         | `NoNewPrivileges`, `ProtectHome` | `yes` | |\n\
         | `ProtectSystem` | `strict` | The filesystem |\n\n\
         And these, decided from what the caller described:\n\n\
         | `PrivateNetwork` | `yes` | |\n",
    ),
];

/// §12, the baseline.
pub(crate) const BASELINE: Rule = Rule {
    id: BASELINE_ID,
    statement: "the baseline the unit module writes into every unit is the table its page states",
    verifies: &["REQ-CI-56", "C-HARDENING-5"],
    // Positive (decision 0279): the code's table matched to the page's,
    // both ways.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: BASELINE_PLACES,
    reads: Reads::Rust,
    check: baseline,
    breakers: Cases::of(&[
        Breaker {
            name: "the unit module and its page moved",
            files: &[],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-program-manifest/src/baseline.rs",
                    line: 0,
                    says: "is not there, and with it the one place",
                },
                Expected {
                    path: "docs/modules/systemd-unit.md",
                    line: 0,
                    says: "is not there, and with it the statement",
                },
            ]),
        },
        Breaker {
            name: "a directive the page states and the code does not write",
            files: &[
                (
                    WRITER,
                    "const BASELINE: &[(&str, &str)] = &[\n    (\"NoNewPrivileges\", \"yes\"),\n    \
                     (\"ProtectSystem\", \"strict\"),\n];\n",
                ),
                WRITTEN_AND_SAID[1],
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/modules/systemd-unit.md",
                line: 9,
                says: "says every unit gets ProtectHome=yes",
            }]),
        },
        Breaker {
            name: "a directive the code writes and the page does not state",
            files: &[
                (
                    WRITER,
                    "pub(crate) const BASELINE: [(&str, &str); 4] = [\n    \
                     (\"NoNewPrivileges\", \"yes\"),\n    (\"ProtectSystem\", \"strict\"),\n    \
                     (\"ProtectHome\", \"yes\"),\n    (\"UMask\", \"0077\"),\n];\n",
                ),
                WRITTEN_AND_SAID[1],
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-program-manifest/src/baseline.rs",
                line: 5,
                says: "writes UMask=0077 into every unit",
            }]),
        },
        Breaker {
            name: "a directive given another value",
            files: &[
                (
                    WRITER,
                    "const BASELINE: &[(&str, &str)] = &[\n    (\"NoNewPrivileges\", \"yes\"),\n    \
                     (\"ProtectSystem\", \"full\"),\n    (\"ProtectHome\", \"yes\"),\n];\n",
                ),
                WRITTEN_AND_SAID[1],
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "docs/modules/systemd-unit.md",
                    line: 10,
                    says: "says every unit gets ProtectSystem=strict",
                },
                Expected {
                    path: "crates/atomos-program-manifest/src/baseline.rs",
                    line: 3,
                    says: "writes ProtectSystem=full into every unit",
                },
            ]),
        },
        Breaker {
            name: "a row of the page with fewer values than directives",
            files: &[
                WRITTEN_AND_SAID[0],
                (
                    PAGE,
                    "Every unit gets these:\n\n\
                     | `NoNewPrivileges`, `ProtectHome`, `ProtectSystem` | `yes`, `yes` | |\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/modules/systemd-unit.md",
                line: 3,
                says: "the baseline's row names 3 directive(s) and 2 value(s)",
            }]),
        },
        Breaker {
            name: "a baseline the rule cannot read, and a page with no table",
            files: &[
                (
                    WRITER,
                    "const BASELINE: &[(&str, &str)] = &[(\"A\", \"b\"), PRIVATE];\n",
                ),
                (PAGE, "Every unit gets these:\n\nnothing.\n"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-program-manifest/src/baseline.rs",
                    line: 1,
                    says: "BASELINE holds an entry that is no pair of string literals",
                },
                Expected {
                    path: "docs/modules/systemd-unit.md",
                    line: 0,
                    says: "holds no row of the baseline",
                },
            ]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "the code's baseline and the page's table alike, rows of one value and of several",
        files: &WRITTEN_AND_SAID,
        links: &[],
    }]),
};

/// A source of the unit module, and the four exceptions, each writing a
/// section or rendering a unit: what [`UNIT_WRITERS`]' cases are laid
/// beside.
pub(crate) const EXCEPTIONS: [(&str, &str); 5] = [
    (
        "crates/atomos-modules/src/systemd/timer.rs",
        "use atomos_unit_file::written::{Part, Unit};\n\
         pub fn timer() -> Unit {\n    let mut unit = Unit::new();\n    \
         unit.push(Part::new(\"Timer\"));\n    unit\n}\n",
    ),
    (
        "crates/atomos-config/src/expectations/unit_files.rs",
        "pub const BREAKER: &str = \"[Service]\\nExecStart=\\n\";\n",
    ),
    (
        "crates/atomos-engine/src/deliver.rs",
        "pub const TOLD: &str = \"[Service]\\nEnvironment=LLVM_PROFILE_FILE=x\\n\";\n",
    ),
    (
        "crates/atomos-test-image/src/layer.rs",
        "pub const UNIT: &str = \"[Unit]\\n\\\n    Description=testd\\n\";\n",
    ),
    (
        "crates/atomos-ci/src/job_units.rs",
        "use atomos_unit_file::written::{Part, Unit, Unsayable};\n\
         pub fn service() -> Result<String, Unsayable> {\n    let mut unit = Unit::new();\n    \
         unit.push(Part::new(\"Service\"));\n    unit.text()\n}\n",
    ),
];

/// §12 and §5a, the one unit writer.
pub(crate) const UNIT_WRITERS: Rule = Rule {
    id: UNIT_WRITERS_ID,
    statement: "no source writes a unit's section as a string, and none but the unit module renders \
            a unit through atomos-unit-file's typed form, but the four named exceptions",
    verifies: &["REQ-CI-56", "C-MODULES-4"],
    // A construction (decision 0279): the unit module is the one writer,
    // and this holds every other source to it -- the rule part of a mixed
    // check (measurement 0182). The typed form of a unit is
    // atomos-unit-file's (roadmap M3.340), which any crate may link: its
    // lines and parts may be named anywhere -- a program's manifest hands
    // the unit module its lines --, its rendering only in the unit module,
    // which writes every unit through it and no section as a string.
    class: Class::Construction,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: EXCEPTED,
    },
    places: CRATES,
    reads: Reads::Tokens,
    check: unit_writers,
    breakers: Cases::of(&[
        Breaker {
            name: "a section alone on a line of a raw string",
            files: &[
                EXCEPTIONS[0],
                EXCEPTIONS[1],
                EXCEPTIONS[2],
                EXCEPTIONS[3],
                EXCEPTIONS[4],
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "pub const UNIT: &str = r\"\n[Unit]\nDescription=x\n\";\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 1,
                says: "writes a unit's [Unit] section itself",
            }]),
        },
        Breaker {
            name: "a socket unit",
            files: &[
                EXCEPTIONS[0],
                EXCEPTIONS[1],
                EXCEPTIONS[2],
                EXCEPTIONS[3],
                EXCEPTIONS[4],
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "pub const UNIT: &str = \"[Socket]\\nListenStream=80\\n\";\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 1,
                says: "writes a unit's [Socket] section itself",
            }]),
        },
        Breaker {
            name: "a timer's section in a macro's string",
            files: &[
                EXCEPTIONS[0],
                EXCEPTIONS[1],
                EXCEPTIONS[2],
                EXCEPTIONS[3],
                EXCEPTIONS[4],
                (
                    "crates/atomos-alpha/src/unit.rs",
                    "fn f(when: &str) -> String { format!(\"[Install]\\n\\n  [Timer]  \\n{when}\") }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/unit.rs",
                line: 1,
                says: "writes a unit's [Install] section itself",
            }]),
        },
        Breaker {
            name: "a source the build could not compile, held a unit writer",
            files: &[
                EXCEPTIONS[0],
                EXCEPTIONS[1],
                EXCEPTIONS[2],
                EXCEPTIONS[3],
                EXCEPTIONS[4],
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "pub const UNIT: &str = \"[Service]",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "an exception that writes no section any more",
            files: &[
                EXCEPTIONS[0],
                EXCEPTIONS[1],
                (
                    "crates/atomos-engine/src/deliver.rs",
                    "pub fn deliver() {}\n#[cfg(test)]\nmod tests { const U: &str = \"[Unit]\"; }\n",
                ),
                EXCEPTIONS[3],
                EXCEPTIONS[4],
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-engine/src/deliver.rs",
                line: 0,
                says: "is excepted as a unit writer, and writes no unit's section",
            }]),
        },
        Breaker {
            name: "an exception gone",
            files: &[EXCEPTIONS[0], EXCEPTIONS[2], EXCEPTIONS[3], EXCEPTIONS[4]],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-config/src/expectations/unit_files.rs",
                line: 0,
                says: "is excepted as a unit writer, and is not there",
            }]),
        },
        Breaker {
            name: "the typed form's rendering, named alone, in a group, by a glob, as its module or under another name",
            files: &[
                EXCEPTIONS[0],
                EXCEPTIONS[1],
                EXCEPTIONS[2],
                EXCEPTIONS[3],
                EXCEPTIONS[4],
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "use atomos_unit_file::written::Unit;\nuse atomos_unit_file::{written, UnitFile};\n\
                     use atomos_unit_file::{command::{prefixes, Unread}, written as w};\n\
                     use atomos_unit_file::*;\nuse atomos_unit_file as unit_file;\n\
                     use atomos_unit_file::{self as u};\nuse atomos_unit_file::written::*;\n\
                     use atomos_unit_file::written;\n\
                     fn f() { atomos_unit_file::written::Unit::new(); }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/src/lib.rs",
                    line: 1,
                    says: "renders a unit through atomos-unit-file's typed form itself (\u{a7}5a): a unit goes through systemd::install",
                },
                Expected {
                    path: "crates/atomos-alpha/src/lib.rs",
                    line: 2,
                    says: "renders a unit through atomos-unit-file's typed form itself (\u{a7}5a): a unit goes through systemd::install",
                },
                Expected {
                    path: "crates/atomos-alpha/src/lib.rs",
                    line: 3,
                    says: "renders a unit through atomos-unit-file's typed form itself (\u{a7}5a): a unit goes through systemd::install",
                },
                Expected {
                    path: "crates/atomos-alpha/src/lib.rs",
                    line: 4,
                    says: "renders a unit through atomos-unit-file's typed form itself (\u{a7}5a): a unit goes through systemd::install",
                },
                Expected {
                    path: "crates/atomos-alpha/src/lib.rs",
                    line: 5,
                    says: "renders a unit through atomos-unit-file's typed form itself (\u{a7}5a): a unit goes through systemd::install",
                },
                Expected {
                    path: "crates/atomos-alpha/src/lib.rs",
                    line: 6,
                    says: "renders a unit through atomos-unit-file's typed form itself (\u{a7}5a): a unit goes through systemd::install",
                },
                Expected {
                    path: "crates/atomos-alpha/src/lib.rs",
                    line: 7,
                    says: "renders a unit through atomos-unit-file's typed form itself (\u{a7}5a): a unit goes through systemd::install",
                },
                Expected {
                    path: "crates/atomos-alpha/src/lib.rs",
                    line: 8,
                    says: "renders a unit through atomos-unit-file's typed form itself (\u{a7}5a): a unit goes through systemd::install",
                },
                Expected {
                    path: "crates/atomos-alpha/src/lib.rs",
                    line: 9,
                    says: "renders a unit through atomos-unit-file's typed form itself (\u{a7}5a): a unit goes through systemd::install",
                },
            ]),
        },
        Breaker {
            name: "the unit module writing a section by hand",
            files: &[
                EXCEPTIONS[0],
                EXCEPTIONS[1],
                EXCEPTIONS[2],
                EXCEPTIONS[3],
                EXCEPTIONS[4],
                (
                    "crates/atomos-modules/src/systemd/user.rs",
                    "pub fn f(user: &str) -> String {\n    format!(\"[Service]\\nUser={user}\\n\")\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-modules/src/systemd/user.rs",
                line: 2,
                says: "writes a unit's [Service] section by hand (\u{a7}5a): the unit module writes every unit through atomos-unit-file's typed form, its text by text_or_refusal",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "the unit module, its exceptions, and sections in tests, comments and prose",
        files: &[
            EXCEPTIONS[0],
            EXCEPTIONS[1],
            EXCEPTIONS[2],
            EXCEPTIONS[3],
            EXCEPTIONS[4],
            (
                "crates/atomos-alpha/src/lib.rs",
                "//! A unit's \"[Service]\\n\" is the unit module's.\n\
                 /// \"[Unit]\\n\"\npub fn f(units: &[Service]) -> &str { \"no [Service] section\" }\n\
                 const A: &str = \"[Network]\\n\";\nconst B: &str = \"[Service\";\n\
                 const C: &str = \"[unit]\";\n\
                 use atomos_unit_file::{UnitFile, command::{prefixes, written}};\n\
                 use atomos_unit_file::statements;\n\
                 use atomos_unit_file::written::{Line, Part, command_line};\n\
                 use atomos_unit_file::{statements as s, written::{Line as L, Part}};\n\
                 #[cfg(test)]\nmod tests { const U: &str = \"[Unit]\\n\"; }\n",
            ),
            (
                "crates/atomos-alpha/tests/unit.rs",
                "const U: &str = \"[Unit]\\nDescription=x\\n\";\n",
            ),
            (
                "crates/atomos-alpha/data/a.service",
                "[Unit]\nDescription=x\n",
            ),
        ],
        links: &[],
    }]),
};

/// §12, hardening that has no switch.
pub(crate) const SWITCHES: Rule = Rule {
    id: SWITCHES_ID,
    statement: "no flag, field or variable of the product's code switches hardening off",
    verifies: &["REQ-CI-56", "C-MODULES-6"],
    // Security (decision 0279): that no switch loosens hardening is the
    // property itself (\u{a7}12). It is approximated by the names a switch
    // is spelled with; its positive form, every schema field classified,
    // is the queued lane 01-standardsweakenings', which replaces this rule.
    class: Class::Security,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[],
    },
    places: CRATES,
    reads: Reads::Tokens,
    check: switches,
    breakers: Cases::of(&[
        Breaker {
            name: "a field to switch hardening off, after a comment's line",
            files: &[(
                "crates/atomos-config/src/lib.rs",
                "// a line before it\npub struct Service {\n    pub disable_hardening: bool,\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-config/src/lib.rs",
                line: 3,
                says: "disable_hardening is a switch to relax hardening",
            }]),
        },
        Breaker {
            name: "an environment variable's name in capitals",
            files: &[(
                "crates/atomos-engine/src/lib.rs",
                "const VARIABLE: &str = \"ATOMOS_NO_HARDENING\";\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-engine/src/lib.rs",
                line: 1,
                says: "a string names a switch to relax hardening",
            }]),
        },
        Breaker {
            name: "a field set off in a struct's literal and in a macro",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn f() -> Unit { g!(hardening = off); Unit { hardening: false } }\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/src/lib.rs",
                    line: 1,
                    says: "hardening, set to off, is a switch",
                },
                Expected {
                    path: "crates/atomos-alpha/src/lib.rs",
                    line: 1,
                    says: "hardening, set to false, is a switch",
                },
            ]),
        },
        Breaker {
            name: "a configuration's text that sets it off",
            files: &[(
                "crates/atomos-alpha/build.rs",
                "const YAML: &str = \"service:\\n  Hardening :  Off\\n\";\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/build.rs",
                line: 1,
                says: "a string names a switch to relax hardening",
            }]),
        },
        Breaker {
            name: "a source that does not parse",
            files: &[("crates/atomos-alpha/src/lib.rs", "fn f( {")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "hardening on, compared and named in comments and tests",
        files: &[(
            "crates/atomos-alpha/src/lib.rs",
            "// pub disable_hardening: bool\n/// `hardening: false` is no field.\n\
             fn f(hardening: bool) -> bool { let hardening = true; hardening == false }\n\
             fn g() -> Unit { Unit { hardening: true, offset: 1 } }\n\
             const A: &str = \"hardening: on\";\nconst B: &str = \"hardening\";\n\
             fn h() { x(hardening, false); let y = hardening::off; }\n\
             #[cfg(test)]\nmod tests { const NO_HARDENING: bool = true; }\n",
        )],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::{BASELINE, SWITCHES, UNIT_WRITERS, WRITTEN_AND_SAID, code_spans, written};
    use crate::{Finding, Rule, Tree};

    /// What `rule` says of `tree`, each finding as the driver shows it.
    fn said(rule: &Rule, tree: &Tree) -> Vec<String> {
        (rule.check)(tree).iter().map(Finding::to_string).collect()
    }

    /// Verifies: REQ-CI-56. Technique: partition. Oracle: specification.
    /// A directive missing from either side is found where the other says
    /// it; a changed value is both.
    #[test]
    fn a_pair_on_one_side_alone_is_found_where_that_side_says_it() {
        assert_eq!(
            said(&BASELINE, &BASELINE.breakers.all()[1].tree()),
            [
                "docs/modules/systemd-unit.md:9:0: says every unit gets ProtectHome=yes, and \
                 crates/atomos-program-manifest/src/baseline.rs's BASELINE does not write it: \
                 hardening is the default; a service that genuinely needs it relaxed is a named \
                 exception, not a missing line (C-HARDENING-1)"
            ]
        );
        assert_eq!(
            said(&BASELINE, &BASELINE.breakers.all()[2].tree()),
            [
                "crates/atomos-program-manifest/src/baseline.rs:5:0: writes UMask=0077 into every \
                 unit, and docs/modules/systemd-unit.md does not say so: add it to the table \
                 under \"Every unit gets these\", with why (\u{a7}8) (C-HARDENING-1)"
            ]
        );
        let mut changed: Vec<(String, usize)> =
            (BASELINE.check)(&BASELINE.breakers.all()[3].tree())
                .into_iter()
                .map(|finding| (finding.path, finding.line))
                .collect();
        changed.sort();
        assert_eq!(
            changed,
            [
                (
                    "crates/atomos-program-manifest/src/baseline.rs".to_owned(),
                    3
                ),
                ("docs/modules/systemd-unit.md".to_owned(), 10)
            ]
        );
    }

    /// Verifies: REQ-CI-56. Technique: partition. Oracle: specification.
    /// The writer and the page absent, a row whose counts do not pair, and
    /// a baseline or a table the rule cannot read are each a finding.
    #[test]
    fn what_the_baseline_rule_cannot_read_is_a_finding() {
        assert_eq!(
            said(&BASELINE, &BASELINE.breakers.all()[0].tree()),
            [
                "crates/atomos-program-manifest/src/baseline.rs:0:0: is not there, and with \
                 it the one place the \u{a7}12 baseline is written: point the rule at where it \
                 went (C-HARDENING-1)",
                "docs/modules/systemd-unit.md:0:0: is not there, and with it the statement of \
                 what the \u{a7}12 baseline is: point the rule at where it went (C-HARDENING-1)"
            ]
        );
        let mut page_alone = Tree::new();
        page_alone.insert(WRITTEN_AND_SAID[1].0, WRITTEN_AND_SAID[1].1);
        assert_eq!((BASELINE.check)(&page_alone).len(), 1);
        let mut writer_alone = Tree::new();
        writer_alone.insert(WRITTEN_AND_SAID[0].0, WRITTEN_AND_SAID[0].1);
        let found = (BASELINE.check)(&writer_alone);
        assert_eq!(
            found
                .iter()
                .map(|finding| finding.path.as_str())
                .collect::<Vec<_>>(),
            ["docs/modules/systemd-unit.md"]
        );
        assert_eq!(
            said(&BASELINE, &BASELINE.breakers.all()[4].tree()),
            [
                "docs/modules/systemd-unit.md:3:0: the baseline's row names 3 directive(s) and \
                 2 value(s): one value is each directive's, or as many values as directives pair \
                 in order (C-HARDENING-1)"
            ]
        );
        let found: Vec<String> = (BASELINE.check)(&BASELINE.breakers.all()[5].tree())
            .into_iter()
            .map(|finding| format!("{}:{}", finding.path, finding.line))
            .collect();
        assert_eq!(
            found,
            [
                "crates/atomos-program-manifest/src/baseline.rs:1",
                "docs/modules/systemd-unit.md:0"
            ]
        );
        let mut unreadable = Tree::new();
        unreadable.insert(WRITTEN_AND_SAID[0].0, "fn f( {");
        unreadable.insert(WRITTEN_AND_SAID[1].0, vec![0xff]);
        let found = (BASELINE.check)(&unreadable);
        assert!(
            found[0].message.starts_with("is no Rust the rule can read")
                && found[1]
                    .message
                    .starts_with("is no UTF-8 text the rule can read"),
            "{found:?}"
        );
    }

    /// Verifies: REQ-CI-56. Technique: partition. Oracle: specification.
    /// The code's baseline is read from a slice or an array of pairs of
    /// string literals, and from nothing else.
    #[test]
    fn the_baseline_is_read_from_pairs_of_string_literals_alone() {
        let read = written(b"pub const BASELINE: [(&str, &str); 1] = [(\"A\", \"b\")];")
            .expect("a baseline");
        assert_eq!(read, [(("A".to_owned(), "b".to_owned()), 1)]);
        for unread in [
            "const OTHER: &[(&str, &str)] = &[];\nfn BASELINE() {}",
            "const BASELINE: &[(&str, &str)] = PAIRS;",
            "const BASELINE: &[(&str, &str)] = &[(\"A\", \"b\", \"c\")];",
            "const BASELINE: &[(&str, &str)] = &[(\"A\", 1)];",
            "const BASELINE: &[(&str, &str)] = &[(\"A\",)];",
        ] {
            let finding = written(unread.as_bytes()).expect_err(unread);
            assert!(
                finding.message.contains("BASELINE"),
                "{unread}: {}",
                finding.message
            );
        }
    }

    /// Verifies: REQ-CI-56. Technique: boundary. Oracle: specification.
    /// A cell's code spans are what each closed pair of backticks holds.
    #[test]
    fn a_cell_s_code_spans_are_its_closed_backticks() {
        assert_eq!(code_spans(" `A`, `B` "), ["A", "B"]);
        assert_eq!(code_spans(" `A`, `B"), ["A"]);
        assert_eq!(code_spans(" `` "), Vec::<&str>::new());
        assert_eq!(code_spans(""), Vec::<&str>::new());
    }

    /// Verifies: REQ-CI-56. Technique: partition. Oracle: specification.
    /// A section written outside the unit module is found at its string;
    /// an exception that writes none, or is gone, by its path.
    #[test]
    fn each_unit_writer_is_found_where_it_writes() {
        assert_eq!(
            said(&UNIT_WRITERS, &UNIT_WRITERS.breakers.all()[0].tree()),
            [
                "crates/atomos-alpha/src/lib.rs:1:24: writes a unit's [Unit] section itself \
                 (\u{a7}5a): a unit goes through systemd::install, a packaged unit's conditions \
                 through systemd::condition (C-HARDENING-2)"
            ]
        );
        let timer: Vec<String> = (UNIT_WRITERS.check)(&UNIT_WRITERS.breakers.all()[2].tree())
            .into_iter()
            .map(|finding| finding.message)
            .collect();
        assert!(
            timer.len() == 1 && timer[0].starts_with("writes a unit's [Install] section"),
            "{timer:?}"
        );
        assert_eq!(
            said(&UNIT_WRITERS, &UNIT_WRITERS.breakers.all()[4].tree()),
            [
                "crates/atomos-engine/src/deliver.rs:0:0: is excepted as a unit writer, and \
                 writes no unit's section: take it off the rule's list of exceptions \
                 (C-HARDENING-2)"
            ]
        );
        // A path the lexemes end inside names nothing.
        let lexemes = crate::helpers::production_lexemes(
            "crates/atomos-alpha/src/lib.rs",
            b"use atomos_unit_file::Unit;\n",
            super::UNIT_WRITERS_ID,
        )
        .expect("read");
        let ended = lexemes.get(..4).expect("`use`, the crate and `::`");
        assert!(!super::names_the_rendering(ended, 1));
        // A header past a line systemd refuses is found all the same; a
        // refused header is none.
        assert_eq!(super::section("[Broken\n[Install]\n"), Some("Install"));
        assert_eq!(super::section("[Unit\n"), None);
        assert_eq!(super::section("[Broken\n"), None);
        assert_eq!(
            said(&UNIT_WRITERS, &UNIT_WRITERS.breakers.all()[5].tree()),
            [
                "crates/atomos-config/src/expectations/unit_files.rs:0:0: is excepted as a unit \
                 writer, and is not there: point the rule's list at where it went, or take it \
                 off (C-HARDENING-2)"
            ]
        );
        let typed = |line: usize| {
            format!(
                "crates/atomos-alpha/src/lib.rs:{line}:{}: renders a unit through atomos-unit-file's \
                 typed form itself (\u{a7}5a): a unit goes through systemd::install \
                 (C-HARDENING-2)",
                // The last line names it inside a function's body.
                if line == 9 { 10 } else { 5 }
            )
        };
        assert_eq!(
            said(&UNIT_WRITERS, &UNIT_WRITERS.breakers.all()[6].tree()),
            (1..=9).map(typed).collect::<Vec<_>>()
        );
        assert_eq!(
            said(&UNIT_WRITERS, &UNIT_WRITERS.breakers.all()[7].tree()),
            [
                "crates/atomos-modules/src/systemd/user.rs:2:13: writes a unit's [Service] section \
                 by hand (\u{a7}5a): the unit module writes every unit through atomos-unit-file's \
                 typed form, its text by text_or_refusal (C-HARDENING-2)"
            ]
        );
    }

    /// Verifies: REQ-CI-56. Technique: partition. Oracle: specification.
    /// A switch is found by its name, in any case, by a string that names
    /// or sets it, and by a name ending in hardening set off.
    #[test]
    fn each_switch_is_found_by_what_names_or_sets_it() {
        assert_eq!(
            said(&SWITCHES, &SWITCHES.breakers.all()[0].tree()),
            [
                "crates/atomos-config/src/lib.rs:3:9: disable_hardening is a switch to relax \
                 hardening, which \u{a7}12 allows as no flag, field or variable: remove it -- \
                 the escape hatch is a low-level module, not an option (C-HARDENING-3)"
            ]
        );
        let set: Vec<String> = (SWITCHES.check)(&SWITCHES.breakers.all()[2].tree())
            .into_iter()
            .map(|finding| format!("{}: {}", finding.column, finding.message))
            .collect();
        assert_eq!(set.len(), 2, "{set:?}");
        assert!(
            set[0].starts_with("21: hardening, set to off, is a switch")
                && set[1].starts_with("46: hardening, set to false, is a switch"),
            "{set:?}"
        );
        for breaker in [1, 3] {
            let found = (SWITCHES.check)(&SWITCHES.breakers.all()[breaker].tree());
            assert!(
                found.len() == 1 && found[0].message.starts_with("a string names a switch"),
                "{found:?}"
            );
        }
    }
}
