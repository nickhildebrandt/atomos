// SPDX-License-Identifier: Apache-2.0

//! The catalogue of diagnostics, `docs/pdf/diagnostics.md`, and the crate's
//! codes are one list: the page's table is every `Code` of `Code::ALL`, in
//! its order, with the identifier, the class and the words the crate says
//! (CONTRIBUTING section 6a: nothing silent, and what is said is
//! catalogued).
//!
//! A change that is meant is written into the page with
//! `ATOMOS_BLESS=1 cargo test -p atomos-pdf-syntax --test catalogue`.

use std::collections::BTreeSet;

use atomos_pdf_syntax::diagnostic::Code;

/// The page that catalogues the diagnostics.
const PAGE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/pdf/diagnostics.md");

/// The table's head, which the rows follow after its separator line.
const HEAD: &str = "| Identifier | Class | What it says |";

/// Whether the run writes the page's table instead of comparing with it.
fn blessing() -> bool {
    std::env::var_os("ATOMOS_BLESS").is_some_and(|value| value == "1")
}

/// The table's rows as the crate says them, one a code, in `Code::ALL`'s
/// order.
fn rows() -> Vec<String> {
    Code::ALL
        .iter()
        .map(|code| {
            format!(
                "| `{}` | {} | {} |",
                code.identifier(),
                code.class().word(),
                code.words()
            )
        })
        .collect()
}

/// The page's lines split around its table's rows: the lines up to the
/// head's separator, the rows, the lines after them; none where the page
/// has no such head.
fn split(page: &str) -> Option<(Vec<&str>, Vec<&str>, Vec<&str>)> {
    let lines: Vec<&str> = page.lines().collect();
    let head = lines.iter().position(|line| *line == HEAD)?;
    let first = head.checked_add(2)?;
    let before = lines.get(..first)?.to_vec();
    let after = lines.get(first..)?;
    let count = after
        .iter()
        .take_while(|line| line.starts_with('|'))
        .count();
    let (rows, rest) = after.split_at(count);
    Some((before, rows.to_vec(), rest.to_vec()))
}

/// Verifies: REQ-PDF-2. Technique: golden comparison. Oracle: golden file
/// (docs/pdf/diagnostics.md).
#[test]
fn the_catalogue_page_lists_every_code_as_the_crate_says_it() {
    let page = std::fs::read_to_string(PAGE).expect("docs/pdf/diagnostics.md read");
    let (before, _, after) = split(&page).expect("the page has the catalogue's table");
    let said = rows();
    if blessing() {
        let mut lines = before;
        lines.extend(said.iter().map(String::as_str));
        lines.extend(after);
        let mut written = lines.join("\n");
        written.push('\n');
        std::fs::write(PAGE, written).expect("docs/pdf/diagnostics.md written");
    }
    let page = std::fs::read_to_string(PAGE).expect("docs/pdf/diagnostics.md read again");
    let (_, kept, _) = split(&page).expect("the page has the catalogue's table");
    assert_eq!(
        kept, said,
        "docs/pdf/diagnostics.md's table is not Code::ALL as the crate says it; if the change \
         is meant, write it with ATOMOS_BLESS=1 cargo test -p atomos-pdf-syntax --test catalogue"
    );
}

/// Verifies: REQ-PDF-2. Technique: syntax testing. Oracle: invariant
/// (every identifier is unique, begins with the area's `pdf-` and is
/// lower-case words joined by hyphens, as the identifiers of decision
/// 0154's findings are).
#[test]
fn every_identifier_is_unique_and_names_the_pdf_area() {
    let identifiers: BTreeSet<&str> = Code::ALL.iter().map(|code| code.identifier()).collect();
    assert_eq!(identifiers.len(), Code::ALL.len());
    for identifier in identifiers {
        let words = identifier.strip_prefix("pdf-");
        assert!(words.is_some_and(|words| !words.is_empty()), "{identifier}");
        assert!(
            identifier.split('-').all(|word| !word.is_empty()
                && word
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())),
            "{identifier}"
        );
    }
}
