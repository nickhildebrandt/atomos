// SPDX-License-Identifier: Apache-2.0

//! A module page's table of parameters says of each field what
//! docs/schema/fields.md says of its absence. The table of fields is the one
//! statement of it, the schema registry's, generated from the descriptions
//! beside the reader's types (decision 0320); a page that says it again, in its `Default` and
//! `Required` columns, says the same: absence means nothing, never
//! something (decision 0100), and a page that names a default for a choice
//! tells its reader what the reader refuses.
//!
//! What a row has to say, by the class of its field's absence in the table:
//!
//! - **a choice**: no default -- `none: a choice` -- and required where it
//!   applies;
//! - **a field the reader refuses missing**: no default -- an em dash -- and
//!   required where it applies;
//! - **a default of one value**: that value;
//! - **a default in words**: the page's own words.
//!
//! The form held is the pages' table of parameters, one whose header names
//! `Field`, `Default` and `Required`; a page whose table has another shape
//! (dyndns, journal, telemetry, threats, wireguard) is not read until it
//! takes this one. A row is held to the table of fields by the path it
//! names -- `users.shell`, `users[].shell`, "the project's `proprietary`";
//! a row that names its field relative to its block, as `routes[].from` on
//! the firewall's page does, names none the table has and is not judged.
//! A relative name that is also a path of the table -- `name` on the
//! networks' page -- is judged as that path. Each class is asserted
//! reached, so that the check cannot pass by reading nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::common;
use crate::common::fields::Row;

/// The table's rows, by file and path ([`common::fields::rows`]).
type Rows = BTreeMap<(String, String), Row>;

/// What a page writes in the `Default` column of a choice.
const A_CHOICE: &str = "none: a choice";

/// What a page writes in the `Default` column of a field the reader refuses
/// missing: an em dash.
const NO_DEFAULT: &str = "\u{2014}";

/// The class of absence a row of the table of fields is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Class {
    /// A choice, refused missing where it applies.
    Choice,
    /// A field refused missing, with no default.
    Refused,
    /// A default of one value.
    OneValue,
    /// A default said in words, or a field refused wherever it is written:
    /// the page's to word.
    Words,
}

/// The class of `row`.
fn class(row: &Row) -> Class {
    if row.is_a_choice() {
        Class::Choice
    } else if row.has_no_default() {
        Class::Refused
    } else if row.one_value().is_some() {
        Class::OneValue
    } else {
        Class::Words
    }
}

/// The cells of a line of a Markdown table, each trimmed: split at each `|`
/// that is not escaped, as `\|` writes one inside a cell, and the text after
/// the last `|` a cell where the line does not end with one.
fn cells(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cell = String::new();
    let mut escaped = false;
    for character in line.trim().chars() {
        if character == '|' && !escaped {
            out.push(cell.trim().to_owned());
            cell.clear();
        } else {
            cell.push(character);
        }
        escaped = character == '\\';
    }
    if !cell.trim().is_empty() {
        out.push(cell.trim().to_owned());
    }
    // The text before the first `|` is no cell.
    out.remove(0);
    out
}

/// One row of a module page's table of parameters.
#[derive(Debug)]
struct Parameter {
    /// `page.md:line`.
    at: String,
    /// The `Field` cell.
    field: String,
    /// The `Default` cell.
    default: String,
    /// The `Required` cell.
    required: String,
}

/// Every row of every table of parameters in `text`: a table whose header
/// names `Field`, `Default` and `Required`.
fn parameters_of(page: &str, text: &str) -> Vec<Parameter> {
    let mut out = Vec::new();
    let mut columns: Option<(usize, usize)> = None;
    for (number, line) in text.lines().enumerate() {
        if !line.starts_with('|') {
            columns = None;
            continue;
        }
        let row = cells(line);
        if row.first().is_some_and(|first| first == "Field") {
            let at = |name: &str| row.iter().position(|cell| cell == name);
            columns = at("Default").zip(at("Required"));
            continue;
        }
        let Some((default, required)) = columns else {
            continue;
        };
        if row.iter().all(|cell| cell.chars().all(|c| c == '-')) {
            continue;
        }
        // A row short of a column says nothing there, which agrees with no
        // class but a default in words.
        let cell = |index: usize| row.get(index).cloned().unwrap_or_default();
        out.push(Parameter {
            at: format!("{page}:{}", number + 1),
            field: cell(0),
            default: cell(default),
            required: cell(required),
        });
    }
    out
}

/// Every row of a table of parameters in the module pages.
fn parameters() -> Vec<Parameter> {
    let pages = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/modules");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&pages)
        .expect("docs/modules is there")
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|kind| kind == "md"))
        .collect();
    files.sort();
    files
        .iter()
        .flat_map(|path| {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            parameters_of(&name, &std::fs::read_to_string(path).expect("readable"))
        })
        .collect()
}

/// The table's rows the `Field` cell `field` names, each by its path: one
/// field or several, each in backticks and separated by commas, a list's
/// `[]` read as its items' block; the project file's alone where the cell
/// says "the project's" or ", in `atomos.project.yaml`", else a machine's
/// file's first. None where a path is not the table's, or the cell is not
/// such a list.
fn resolved<'a>(rows: &'a Rows, field: &str) -> Vec<(String, &'a Row)> {
    let mut files: &[&str] = &["image", "project"];
    let mut named = field;
    if let Some(rest) = named.strip_prefix("the project's ") {
        files = &["project"];
        named = rest;
    }
    if let Some(rest) = named.strip_suffix(", in `atomos.project.yaml`") {
        files = &["project"];
        named = rest;
    }
    let mut out = Vec::new();
    for name in named.split(", ") {
        let Some(path) = name
            .strip_prefix('`')
            .and_then(|name| name.strip_suffix('`'))
            .filter(|path| {
                path.chars()
                    .all(|c| c.is_ascii_lowercase() || "_.[]".contains(c))
            })
        else {
            return Vec::new();
        };
        let path = path.replace("[]", "");
        if let Some(row) = files
            .iter()
            .find_map(|file| rows.get(&((*file).to_owned(), path.clone())))
        {
            out.push((path, row));
        }
    }
    out
}

/// What `parameter` says of the field at `path`, whose row of the table is
/// `row`, that the table does not: none where it agrees.
fn disagreement(parameter: &Parameter, path: &str, row: &Row) -> Option<String> {
    let at = &parameter.at;
    let (default, required) = (&parameter.default, &parameter.required);
    match class(row) {
        Class::Choice if default != A_CHOICE || required == "no" => Some(format!(
            "{at}: {path} is a choice, written where it applies ({}): Default `{A_CHOICE}`, \
             Required where it applies -- the page says {default:?} and {required:?}",
            row.absent
        )),
        Class::Refused if default != NO_DEFAULT || required == "no" => Some(format!(
            "{at}: {path} is refused missing ({}): Default `{NO_DEFAULT}`, Required where it \
             applies -- the page says {default:?} and {required:?}",
            row.absent
        )),
        Class::OneValue if row.one_value() != Some(default.replace('`', "").as_str()) => {
            Some(format!(
                "{at}: {path} defaults to {:?} -- the page says {default:?}",
                row.one_value().unwrap_or_default()
            ))
        }
        _ => None,
    }
}

/// Requirement: every module page's table of parameters says of each field
/// it names by its path what docs/schema/fields.md says of its absence
/// (decision 0100; rules.md D7). Technique: specification-based
/// conformance, one judgement per class of absence. Oracle: the table of
/// fields, the schema registry's, generated from the descriptions beside
/// the reader's types.
#[test]
fn every_module_page_s_parameters_say_what_the_table_says_of_absence() {
    let rows = common::fields::rows();
    let mut reached = BTreeSet::new();
    let mut wrong = Vec::new();
    for parameter in parameters() {
        for (path, row) in resolved(&rows, &parameter.field) {
            reached.insert(class(row));
            wrong.extend(disagreement(&parameter, &path, row));
        }
    }
    // Each class a page can say wrongly is reached: the check reads the
    // pages.
    for class in [Class::Choice, Class::Refused, Class::OneValue] {
        assert!(reached.contains(&class), "no row of class {class:?} read");
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A row of the table, of `kind`, saying `absent`.
fn row(kind: &str, absent: &str) -> Row {
    Row {
        kind: kind.to_owned(),
        absent: absent.to_owned(),
    }
}

/// A page's row, as `parameters_of` reads it from `line`.
fn parameter(line: &str) -> Parameter {
    let text = format!(
        "| Field | Type | Default | Required | Meaning |\n| --- | --- | --- | --- | --- \
         |\n{line}\n"
    );
    parameters_of("page.md", &text)
        .pop()
        .expect("the row is read")
}

/// Requirement: the judgement the conformance test makes of a row is the
/// table's class of absence (decision 0100). Technique: equivalence
/// partitioning by class, each partition with a row that agrees and one
/// that does not -- the breaker of each. Oracle: the classes as rules.md D4
/// and D7 and decision 0100 define them.
#[test]
fn a_page_s_row_is_judged_by_the_class_of_its_field_s_absence() {
    let choice = row(
        "choice",
        "choice-not-written: on every machine; us is recommended",
    );
    let refused = row("fact", "Refused: a person's account or a program's");
    let one = row("fact", "consumer, the lesser");
    let words = row("opening", "none: the account is let into no group");
    let judged = |line: &str, row: &Row| disagreement(&parameter(line), "f", row).is_none();
    assert!(judged("| `f` | s | none: a choice | yes | m |", &choice));
    assert!(judged(
        "| `f` | s | none: a choice | on a person's account | m |",
        &choice
    ));
    assert!(!judged("| `f` | s | `us` | no | m |", &choice));
    assert!(!judged("| `f` | s | none: a choice | no | m |", &choice));
    assert!(judged("| `f` | s | \u{2014} | yes | m |", &refused));
    assert!(!judged("| `f` | s | `false` | no | m |", &refused));
    assert!(!judged("| `f` | s | \u{2014} | no | m |", &refused));
    assert!(judged("| `f` | s | `consumer` | no | m |", &one));
    assert!(!judged("| `f` | s | `provider` | no | m |", &one));
    // A default in words is the page's to word.
    assert!(judged("| `f` | s | empty | no | m |", &words));
}

/// Requirement: a row is held to the table by the path it names, in the
/// file it names. Technique: equivalence partitioning of the field cell's
/// forms -- one path, a list's items, several paths, the project's, a
/// relative name, words. Oracle: the paths of docs/schema/fields.md as
/// written there.
#[test]
fn a_page_s_row_names_its_field_by_its_path() {
    let rows: Rows = [
        (("image", "users.shell"), "choice"),
        (("image", "target"), "choice"),
        (("project", "proprietary"), "choice"),
        (("project", "domain"), "fact"),
        (("image", "firewall.routes.from"), "fact"),
        (("image", "firewall.routes.to"), "fact"),
    ]
    .into_iter()
    .map(|((file, path), kind)| ((file.to_owned(), path.to_owned()), row(kind, "")))
    .collect();
    let paths = |field: &str| -> Vec<String> {
        resolved(&rows, field)
            .into_iter()
            .map(|(path, _)| path)
            .collect()
    };
    assert_eq!(paths("`users[].shell`"), ["users.shell"]);
    assert_eq!(paths("`target`"), ["target"]);
    assert_eq!(paths("the project's `proprietary`"), ["proprietary"]);
    assert_eq!(paths("`domain`, in `atomos.project.yaml`"), ["domain"]);
    assert_eq!(
        paths("`firewall.routes[].from`, `firewall.routes[].to`"),
        ["firewall.routes.from", "firewall.routes.to"]
    );
    // A field relative to its block, or a cell in words, names none.
    assert_eq!(paths("`routes[].from`"), Vec::<String>::new());
    assert_eq!(
        paths("`name` of the machine's entry, in `atomos.project.yaml`"),
        Vec::<String>::new()
    );
    // The project's alone where the cell says so: no machine's field of
    // the name is taken for it.
    assert_eq!(paths("the project's `target`"), Vec::<String>::new());
}

/// Requirement: a cell is read whole -- an escaped bar inside it, and the
/// last cell of a row that ends without a bar. Technique: boundary values
/// of the Markdown table's syntax. Oracle: GitHub Flavored Markdown's
/// tables, where `\|` is a bar in a cell and the closing bar is optional.
#[test]
fn a_cell_keeps_an_escaped_bar_and_a_row_its_last_cell() {
    assert_eq!(
        cells("| `target` | `installation` \\| `vm` | none: a choice |"),
        ["`target`", "`installation` \\| `vm`", "none: a choice"]
    );
    assert_eq!(
        cells("| `sleep` | none: a choice | yes"),
        ["`sleep`", "none: a choice", "yes"]
    );
}
