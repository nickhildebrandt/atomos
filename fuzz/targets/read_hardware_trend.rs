// SPDX-License-Identifier: Apache-2.0

//! Verifies: C-FORMATS-2. Technique: fuzz. Oracle: invariant.
//!
//! A trend of the hardware harness's records (decision 0263; roadmap
//! M22.353), as `cargo xtask hardware compare` reads a machine's own and
//! the frozen records of another desktop it holds it against: a JSON line a
//! row -- when, which machine, which boot of which image, which harness,
//! its status, what drew the frames and the record --
//! `atomos_ci::hardware::record::trend_rows`. The frozen records come from
//! another machine, and a trend file is whatever lies at the path given.
//! The reading ends in the rows or in the line that is none; each row read
//! is written by `Row::line`, and the lines read back as the same rows.
//!
//! Its seeds are a row of each record the harness wrote on the test
//! laptop, a frozen GNOME row of no image and no harness, a blank line
//! between two rows, a field of no row, a field written twice, a verdict
//! there is none of, and nothing.
//!
//! Checksums: none.

use atomos_ci::hardware::record::{Row, trend_rows};

/// One run: the bytes as a trend.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(rows) = trend_rows(text) else {
        return;
    };
    for row in &rows {
        assert_eq!(
            Row::read(row.line().trim_end_matches('\n')).as_ref(),
            Ok(row),
            "a row written read back as another"
        );
    }
    let written: String = rows.iter().map(Row::line).collect();
    assert_eq!(
        trend_rows(&written),
        Ok(rows),
        "rows written read back as others"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
