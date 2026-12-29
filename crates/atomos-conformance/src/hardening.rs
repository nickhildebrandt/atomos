// SPDX-License-Identifier: Apache-2.0

//! §12, the hardening maxim, as the code holds it: every service atomos
//! writes carries the baseline, and nothing switches hardening off.
//!
//! Units are rendered in Rust by one module (§5a), atomos-modules'
//! `systemd`, which writes into every unit the baseline the program
//! manifest's leaf holds in `baseline.rs`'s `const BASELINE` (decision
//! 0323). That no other source writes a unit's section (C-HARDENING-2) is
//! a row of the format table, `ci/formats.tsv`'s "systemd's unit files",
//! held by the rule over the owned spellings ([`crate::spellings`]). So two
//! rules here hold the rest:
//!
//! - [`BASELINE`]: the baseline the unit module writes is the table its page,
//!   `docs/modules/systemd-unit.md`, gives under "Every unit gets these" --
//!   each pair the one has, the other has -- so that a directive leaves the
//!   baseline only in a diff that says so on the page as well. A row may
//!   name several directives: with one value it is each one's, with as many
//!   values as directives they pair in order. Whether systemd then reads
//!   each of them is the systemd oracle's question. And every service unit
//!   a crate ships written by hand -- a `.service` file the row of the unit
//!   files names `beside:` the unit module -- holds each pair of that table
//!   as a line of its own, so that no packaged unit keeps an old baseline
//!   when the page and the module move (until the unit module renders them,
//!   roadmap M4.301).
//! - [`SWITCHES`]: no name or string of the product's code is a switch to
//!   relax hardening -- `disable_hardening`, `skip_hardening` and
//!   `no_hardening`, as a field, a variable or an environment variable's
//!   name in any case, and a name ending in `hardening` set to `false` or
//!   `off` (§12: "Hardening is not switchable").
//!
//! The code is read as the build compiles it: its comments and its tests
//! are no part of it, and a file the rules cannot read is a finding (fail
//! closed).

use std::collections::BTreeMap;

use crate::helpers::{Kind, Lexeme, production_lexemes};
use crate::syntax::{self, is_production};
use crate::{Case, Class, Finding, Reach, Rule, Set, Tree, formats};

/// The id of [`BASELINE`] (decision 0279).
const BASELINE_ID: &str = "C-HARDENING-1";

/// The id of [`SWITCHES`] (decision 0279).
const SWITCHES_ID: &str = "C-HARDENING-3";

/// The file that holds the baseline the unit module writes into every unit
/// (decision 0323).
const WRITER: &str = "crates/atomos-program-manifest/src/baseline.rs";

/// The page that says what the baseline is.
const PAGE: &str = "docs/modules/systemd-unit.md";

/// The row of the format table whose files `beside:` the unit module
/// write units by hand.
const UNIT_FILES: &str = "systemd's unit files";

/// The ending of a service's unit, whose file the baseline is held in.
const SERVICE: &str = ".service";

/// The places the baseline's rule reads.
const BASELINE_PLACES: &[&str] = &[WRITER, PAGE, formats::TABLE, CRATES[0]];

/// The crates, whose code the switches' rule reads.
const CRATES: &[&str] = &["crates/"];

/// This file, whose cases write what its rules find.
const OWN_SOURCE: &str = "crates/atomos-conformance/src/hardening.rs";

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
    let mut findings = packaged(tree, &documented);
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

/// Every pair of the page's table, `documented`, that a service unit the
/// format table names `beside:` the unit module does not hold as a line of
/// its own: a unit a crate ships written by hand, which the unit module's
/// baseline does not reach. A file the row names and the tree does not
/// hold is the owned spellings' to say.
fn packaged(tree: &Tree, documented: &BTreeMap<(String, String), usize>) -> Vec<Finding> {
    let text = tree.file(formats::TABLE).map_or_else(String::new, |bytes| {
        String::from_utf8_lossy(bytes).into_owned()
    });
    let beside: Vec<String> = formats::read(&text)
        .0
        .into_iter()
        .filter(|format| format.name() == UNIT_FILES)
        .flat_map(|format| format.beside)
        .filter(|path| path.ends_with(SERVICE))
        .collect();
    let mut findings = Vec::new();
    for path in &beside {
        let Some(bytes) = tree.file(path) else {
            continue;
        };
        let lines: Vec<&str> = std::str::from_utf8(bytes)
            .map_or_else(|_| Vec::new(), |unit| unit.lines().map(str::trim).collect());
        for (directive, value) in documented.keys() {
            let line = format!("{directive}={value}");
            if !lines.contains(&line.as_str()) {
                findings.push(Finding {
                    path: path.clone(),
                    line: 0,
                    column: 0,
                    rule: BASELINE_ID,
                    message: format!(
                        "is a service's unit written by hand beside the unit module \
                         ({}, {UNIT_FILES}) and lacks the line {line}, which {PAGE} says every \
                         unit gets: write it, as the unit module writes it, until the module \
                         renders the unit (roadmap M4.301)",
                        formats::TABLE
                    ),
                });
            }
        }
    }
    findings
}

/// What `rule` finds in the code outside its tests of every source of the
/// crates but this file: what `found` finds in its lexemes, and the finding
/// that a file could not be read.
fn every_production_source(
    tree: &Tree,
    rule: &'static str,
    found: impl Fn(&str, &[Lexeme]) -> Vec<Finding>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, bytes) in tree
        .under(CRATES)
        .filter(|(path, _)| is_production(path) && *path != OWN_SOURCE)
    {
        match production_lexemes(path, bytes, rule) {
            Ok(lexemes) => findings.extend(found(path, &lexemes)),
            Err(unread) => findings.push(unread),
        }
    }
    findings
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
    every_production_source(tree, SWITCHES_ID, |path, lexemes| {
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
    })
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

/// The format table's row of the unit files, with a service, a socket and
/// a service the tree does not hold beside the unit module; and the
/// service, holding the page's baseline.
pub(crate) const PACKAGED: [(&str, &str); 2] = [
    (
        formats::TABLE,
        "# kind: data\n# columns:\tformat\towner\taccess\tlibraries\tfuzz\t[foreign:]\t\
         [tests:]\t[standard:]\t[versions:]\t[spellings:]\t[beside:]\t[through:]\t\
         [unreached:]\twhy\n\
         systemd's unit files\tatomos-modules\twrites\t-\t-\tspellings: line [Unit]\t\
         beside: crates/atomos-alpha/data/alpha.service,crates/atomos-alpha/data/alpha.socket,\
         crates/atomos-beta/data/gone.service\tthrough: atomos_modules::systemd::install\t\
         unreached: a unit's text\tdecision 2\n",
    ),
    (
        "crates/atomos-alpha/data/alpha.service",
        "ExecStart=/usr/lib/atomos/alpha\n# The baseline.\nNoNewPrivileges=yes\n\
         ProtectSystem=strict\n  ProtectHome=yes\n",
    ),
];

/// §12, the baseline.
pub(crate) const BASELINE: Rule = Rule {
    id: BASELINE_ID,
    paragraph: "\u{a7}12 baseline",
    holds: "the baseline the unit module writes into every unit is the table its page states, \
            and every service unit written by hand beside the unit module holds each pair of it",
    // Positive (decision 0279): the code's table matched to the page's,
    // both ways, and each packaged service's lines to the page's.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: BASELINE_PLACES,
    check: baseline,
    breakers: &[
        Case {
            name: "the unit module and its page moved",
            files: &[],
            links: &[],
        },
        Case {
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
        },
        Case {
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
        },
        Case {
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
        },
        Case {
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
        },
        Case {
            name: "a service written by hand beside the unit module that lacks a line of the \
                   baseline, and one given another value",
            files: &[
                WRITTEN_AND_SAID[0],
                WRITTEN_AND_SAID[1],
                PACKAGED[0],
                (
                    "crates/atomos-alpha/data/alpha.service",
                    "NoNewPrivileges=yes\nProtectSystem=full\n",
                ),
                (
                    "crates/atomos-alpha/data/alpha.socket",
                    "ListenStream=/run/alpha\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a baseline the rule cannot read, and a page with no table",
            files: &[
                (
                    WRITER,
                    "const BASELINE: &[(&str, &str)] = &[(\"A\", \"b\"), PRIVATE];\n",
                ),
                (PAGE, "Every unit gets these:\n\nnothing.\n"),
            ],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "the code's baseline and the page's table alike, rows of one value and of several; \
               a service beside the unit module holding each pair, its socket and a service gone",
        files: &[
            WRITTEN_AND_SAID[0],
            WRITTEN_AND_SAID[1],
            PACKAGED[0],
            PACKAGED[1],
            (
                "crates/atomos-alpha/data/alpha.socket",
                "ListenStream=/run/alpha\n",
            ),
        ],
        links: &[],
    }],
};

/// §12, hardening that has no switch.
pub(crate) const SWITCHES: Rule = Rule {
    id: SWITCHES_ID,
    paragraph: "\u{a7}12 not switchable",
    holds: "no flag, field or variable of the product's code switches hardening off",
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
    check: switches,
    breakers: &[
        Case {
            name: "a field to switch hardening off, after a comment's line",
            files: &[(
                "crates/atomos-config/src/lib.rs",
                "// a line before it\npub struct Service {\n    pub disable_hardening: bool,\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "an environment variable's name in capitals",
            files: &[(
                "crates/atomos-engine/src/lib.rs",
                "const VARIABLE: &str = \"ATOMOS_NO_HARDENING\";\n",
            )],
            links: &[],
        },
        Case {
            name: "a field set off in a struct's literal and in a macro",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn f() -> Unit { g!(hardening = off); Unit { hardening: false } }\n",
            )],
            links: &[],
        },
        Case {
            name: "a configuration's text that sets it off",
            files: &[(
                "crates/atomos-alpha/build.rs",
                "const YAML: &str = \"service:\\n  Hardening :  Off\\n\";\n",
            )],
            links: &[],
        },
        Case {
            name: "a source that does not parse",
            files: &[("crates/atomos-alpha/src/lib.rs", "fn f( {")],
            links: &[],
        },
    ],
    passers: &[Case {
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
    }],
};

#[cfg(test)]
mod tests {
    use super::{BASELINE, SWITCHES, WRITTEN_AND_SAID, code_spans, written};
    use crate::{Finding, Rule, Tree};

    /// What `rule` says of `tree`, each finding as the driver shows it.
    fn said(rule: &Rule, tree: &Tree) -> Vec<String> {
        (rule.check)(tree).iter().map(Finding::to_string).collect()
    }

    /// Verifies: REQ-CI-56. Technique: partition (a pair absent, a pair of
    /// another value, a unit that is no text; a socket and a service gone
    /// passed). Oracle:
    /// specification (decision 0412 point 10 as the coordinator ruled on
    /// 2026-12-29: the units written by hand beside the unit module hold
    /// its baseline, so that nothing drifts unseen).
    /// A service written by hand beside the unit module is found for each
    /// pair of the page's baseline it does not hold as a line.
    #[test]
    fn a_packaged_service_without_a_line_of_the_baseline_is_found() {
        let found = said(&BASELINE, &BASELINE.breakers[5].tree());
        let lacks = |line: &str| {
            format!(
                "crates/atomos-alpha/data/alpha.service:0:0: is a service's unit written by hand \
                 beside the unit module (ci/formats.tsv, systemd's unit files) and lacks the line \
                 {line}, which docs/modules/systemd-unit.md says every unit gets: write it, as \
                 the unit module writes it, until the module renders the unit (roadmap M4.301) \
                 (C-HARDENING-1, \u{a7}12 baseline)"
            )
        };
        assert_eq!(
            found,
            [lacks("ProtectHome=yes"), lacks("ProtectSystem=strict")]
        );
        // A unit that is no text holds no line: each pair is lacking.
        let mut unread = BASELINE.breakers[5].tree();
        unread.insert("crates/atomos-alpha/data/alpha.service", vec![0xff, 0xfe]);
        assert_eq!(
            said(&BASELINE, &unread),
            [
                lacks("NoNewPrivileges=yes"),
                lacks("ProtectHome=yes"),
                lacks("ProtectSystem=strict")
            ]
        );
    }

    /// Verifies: REQ-CI-56. Technique: partition. Oracle: specification.
    /// A directive missing from either side is found where the other says
    /// it; a changed value is both.
    #[test]
    fn a_pair_on_one_side_alone_is_found_where_that_side_says_it() {
        assert_eq!(
            said(&BASELINE, &BASELINE.breakers[1].tree()),
            [
                "docs/modules/systemd-unit.md:9:0: says every unit gets ProtectHome=yes, and \
                 crates/atomos-program-manifest/src/baseline.rs's BASELINE does not write it: \
                 hardening is the default; a service that genuinely needs it relaxed is a named \
                 exception, not a missing line (C-HARDENING-1, \u{a7}12 baseline)"
            ]
        );
        assert_eq!(
            said(&BASELINE, &BASELINE.breakers[2].tree()),
            [
                "crates/atomos-program-manifest/src/baseline.rs:5:0: writes UMask=0077 into every \
                 unit, and docs/modules/systemd-unit.md does not say so: add it to the table \
                 under \"Every unit gets these\", with why (\u{a7}8) (C-HARDENING-1, \u{a7}12 baseline)"
            ]
        );
        let mut changed: Vec<(String, usize)> = (BASELINE.check)(&BASELINE.breakers[3].tree())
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
            said(&BASELINE, &BASELINE.breakers[0].tree()),
            [
                "crates/atomos-program-manifest/src/baseline.rs:0:0: is not there, and with \
                 it the one place the \u{a7}12 baseline is written: point the rule at where it \
                 went (C-HARDENING-1, \u{a7}12 baseline)",
                "docs/modules/systemd-unit.md:0:0: is not there, and with it the statement of \
                 what the \u{a7}12 baseline is: point the rule at where it went (C-HARDENING-1, \u{a7}12 baseline)"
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
            said(&BASELINE, &BASELINE.breakers[4].tree()),
            [
                "docs/modules/systemd-unit.md:3:0: the baseline's row names 3 directive(s) and \
                 2 value(s): one value is each directive's, or as many values as directives pair \
                 in order (C-HARDENING-1, \u{a7}12 baseline)"
            ]
        );
        let found: Vec<String> = (BASELINE.check)(&BASELINE.breakers[6].tree())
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
    /// A switch is found by its name, in any case, by a string that names
    /// or sets it, and by a name ending in hardening set off.
    #[test]
    fn each_switch_is_found_by_what_names_or_sets_it() {
        assert_eq!(
            said(&SWITCHES, &SWITCHES.breakers[0].tree()),
            [
                "crates/atomos-config/src/lib.rs:3:9: disable_hardening is a switch to relax \
                 hardening, which \u{a7}12 allows as no flag, field or variable: remove it -- \
                 the escape hatch is a low-level module, not an option (C-HARDENING-3, \u{a7}12 not switchable)"
            ]
        );
        let set: Vec<String> = (SWITCHES.check)(&SWITCHES.breakers[2].tree())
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
            let found = (SWITCHES.check)(&SWITCHES.breakers[breaker].tree());
            assert!(
                found.len() == 1 && found[0].message.starts_with("a string names a switch"),
                "{found:?}"
            );
        }
    }
}
