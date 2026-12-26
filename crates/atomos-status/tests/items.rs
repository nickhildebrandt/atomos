// SPDX-License-Identifier: Apache-2.0

//! The documentation's table of the items of `atomos status`
//! (`docs/status-items.md`) is what the one table generates: written again
//! under `ATOMOS_BLESS=1`, held to it otherwise (CONTRIBUTING §7,
//! "Generated files").

use std::path::PathBuf;

use atomos_status::table::{ALL, page};

/// Verifies: REQ-STATUS-13. Technique: exhaustive. Oracle: approved.
///
/// The page, row for row, against the file checked in; and every row of
/// the table on it once.
#[test]
fn the_documentation_s_table_of_items_is_what_the_table_generates() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/status-items.md");
    let page = page();
    for spec in ALL {
        let row = format!("| `{}`", spec.pattern());
        let lines = page.matches(&format!("{row} |")).count();
        let headlines = page.matches(&format!("{row}* |")).count();
        assert_eq!(lines + headlines, 1, "{row}");
    }
    if atomos_testkit::golden::Mode::asked().blesses() {
        if std::fs::read_to_string(&path).unwrap_or_default() != page {
            std::fs::write(&path, &page).expect("the page written");
        }
        return;
    }
    let kept = std::fs::read_to_string(&path).expect("the page");
    assert_eq!(page, kept, "write it again with ATOMOS_BLESS=1");
}
