// SPDX-License-Identifier: Apache-2.0

//! A suite's report beside a test's command (`report`, decision 0277 §5,
//! roadmap M3.153): the file on the machine a person's suite writes, each
//! case of which is a result of its own, `tests:<name>/<case>`.

use super::{Test, UNPLACEABLE, absolute, invalid, within};
use crate::error::Error;
use crate::schema::at;

/// A suite's report (`report`, decision 0277 §5): a file on the machine,
/// by its absolute path, in a place a program writes -- never the system
/// the image verifies or the kernel's own file systems ([`UNPLACEABLE`]);
/// and beside a command whose own end is its verdict alone: never turned
/// round, where every case of the suite says its own outcome.
pub(super) fn reported(path: &str, test: &Test) -> Result<(), Error> {
    let Some(report) = &test.report else {
        return Ok(());
    };
    absolute(path, report, "tests.report")?;
    if let Some((_, problem, why)) = UNPLACEABLE
        .iter()
        .find(|(places, ..)| places.iter().any(|place| within(&report.value, place)))
    {
        return Err(invalid(
            path,
            at(report),
            "tests.report",
            problem,
            "a file the suite writes, in a place a program writes: /var/tmp/suite.xml",
            format!("{:?}", report.value),
            why,
        ));
    }
    if let Some(holds) = test.holds.as_ref().filter(|holds| !holds.value) {
        return Err(invalid(
            path,
            at(holds),
            "tests.holds",
            "a suite's report turned round",
            "report beside a command that holds",
            "tests.holds beside report".to_owned(),
            "every case of the suite says its own outcome, and a suite that is to fail says \
             nothing of which case: take `holds: false` out",
        ));
    }
    Ok(())
}
