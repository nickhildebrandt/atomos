// SPDX-License-Identifier: Apache-2.0

//! The table of budgets, `ci/budgets.tsv`, read by the tests that gate a
//! row of it (decision 0279 section 4): a gate's bound is its row's, so
//! that the table is the one place it is written.

use atomos_conformance::budgets;

/// The table, read from the checkout's `ci/`.
const TABLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/budgets.tsv");

/// The number the row `id` of the table bounds its quantity by, at most or
/// exactly: a gate's bound, which every row a test gates has.
pub(crate) fn bound(id: &str) -> f64 {
    let text = std::fs::read_to_string(TABLE).expect("the table of budgets");
    let row = budgets::read(&text)
        .into_iter()
        .filter_map(Result::ok)
        .find(|budget| budget.id == id)
        .unwrap_or_else(|| panic!("{TABLE} has a row {id}"));
    match row.bound {
        budgets::Bound::AtMost(amount) | budgets::Bound::Exactly(amount) => {
            let thousandths = u32::try_from(amount.thousandths()).expect("a bound a test holds");
            f64::from(thousandths) / 1000.0
        }
        other => panic!("{id}: {other} is no bound a test holds a count to"),
    }
}
