// SPDX-License-Identifier: Apache-2.0

//! CONTRIBUTING's table of the rules (§7a, "Every rule by its class"),
//! generated from the registry: every rule of both lists with the
//! paragraph that states it, the stage that runs it, its class and what
//! makes it of that class -- the constructions it names, the texts it
//! reads with why no construction reaches each, and the row of
//! `ci/rule-debts.tsv` a debt stands as (decision 0412 point 10).
//!
//! `ATOMOS_BLESS=1 cargo test -p atomos-conformance --test classes`, which
//! `cargo xtask build golden --package atomos-conformance --test classes`
//! runs, writes the table again; without it the page is held to what the
//! registry says. A rule added, removed or classed anew is a changed table,
//! for review beside it.
//!
//! Verifies: REQ-CI-6173.

use std::path::Path;

use atomos_conformance::{RULE_TABLE_MARK, rule_table};

/// The page the table is part of, from the crate's directory.
const PAGE: &str = "../../CONTRIBUTING.md";

/// The list of the rules that are debts, from the crate's directory.
const DEBTS: &str = "../../ci/rule-debts.tsv";

/// `page` with the part its mark begins -- to the next section, a heading
/// of level two or three -- written as `table`.
fn page_with(page: &str, table: &str) -> String {
    let (before, after) = page
        .split_once(RULE_TABLE_MARK)
        .expect("the page carries its mark");
    let rest = after
        .find("\n## ")
        .into_iter()
        .chain(after.find("\n### "))
        .min()
        .map_or("", |index| &after[index + 1..]);
    format!("{before}{RULE_TABLE_MARK}\n\n{table}\n{rest}")
}

/// Verifies: REQ-CI-6173. Technique: a golden comparison of the page's
/// generated part. Oracle: the registry itself and its debts' list, which
/// the crate's own tests hold to its rules' cases and to the tree.
#[test]
fn contributing_s_table_of_the_rules_is_the_registry() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let page_path = manifest.join(PAGE);
    let page = std::fs::read_to_string(&page_path).expect("the page");
    let debts = std::fs::read_to_string(manifest.join(DEBTS)).expect("the debts' list");
    atomos_testkit::golden::held(&page_path, page_with(&page, &rule_table(&debts)));
}

/// Verifies: REQ-CI-6173. Technique: one representative, the page's
/// sections around the part. Oracle: the mark's definition
/// (`ci/generated.tsv`, rule C-GENERATED-1): the part is replaced, and
/// nothing else.
#[test]
fn the_table_s_part_of_the_page_is_replaced_alone() {
    let page = format!("# x\n\n## A\n\nmine\n\n{RULE_TABLE_MARK}\n\nold\n\n### B\n\nmine\n");
    assert_eq!(
        page_with(&page, "| new |\n"),
        format!("# x\n\n## A\n\nmine\n\n{RULE_TABLE_MARK}\n\n| new |\n\n### B\n\nmine\n")
    );
    let last = format!("# x\n\n{RULE_TABLE_MARK}\n\nold\n");
    assert_eq!(
        page_with(&last, "| new |\n"),
        format!("# x\n\n{RULE_TABLE_MARK}\n\n| new |\n\n")
    );
}
