// SPDX-License-Identifier: Apache-2.0

//! The table of budgets, `ci/budgets.tsv`, read by the tests that gate a
//! row of it (decision 0279 section 4): a gate's bound is its row's, so
//! that the table is the one place it is written -- and so is a decided
//! trade, the row's cell, which accepts a number beside the bound until
//! its day (`atomos_conformance::budgets::Accepted`; these tests are among
//! its `READERS`).

use atomos_conformance::Day;
use atomos_conformance::budgets::{self, Amount, Beyond};

/// The table, read from the checkout's `ci/`.
const TABLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/budgets.tsv");

/// The number the row `id` of the table bounds its quantity by, at most or
/// exactly, its cell unread: for a test that writes a list and its row
/// together and holds them equal, which no cell stands on (it is none of
/// `atomos_conformance::budgets::READERS`).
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

/// The verdict over the row `id` of the table, a row held to a number --
/// which every row a test gates is -- by `within`, whether what the test
/// measured is within a number, judged today: said, `Ok` within the row's
/// bound or its cell's while the cell holds, naming the cell only where it
/// was needed, `Err` beyond both, or beyond the bound with the cell past
/// its last day (`atomos_conformance::budgets::Budget::held_by`).
pub(crate) fn judged(id: &str, within: impl Fn(f64) -> bool) -> Result<String, Beyond> {
    let text = std::fs::read_to_string(TABLE).expect("the table of budgets");
    let row = budgets::read(&text)
        .into_iter()
        .filter_map(Result::ok)
        .find(|budget| budget.id == id)
        .unwrap_or_else(|| panic!("{TABLE} has a row {id}"));
    let number = |amount: Amount| {
        f64::from(u32::try_from(amount.thousandths()).expect("a bound a test holds")) / 1000.0
    };
    // Today in UTC, as the CI's driver counts its days.
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_secs();
    let today =
        Day::from_unix_days(i64::try_from(seconds / 86_400).expect("a day of the calendar"));
    row.held_by(today, |amount| within(number(amount)))
}
