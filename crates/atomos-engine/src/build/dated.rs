// SPDX-License-Identifier: Apache-2.0

//! The build's moment, read once as it starts, and the configuration
//! judged on its day before anything is built: the day the image's raised
//! detail ends must be after it, and within the days raised detail lasts
//! (decision 0352, D-20261224-1426). The record names the same moment.

use std::time::SystemTime;

use atomos_config::schema::Config;

use super::Error;

/// The build's moment, for its record, read now: the configuration of
/// `file` judged on its day before anything is built (decision 0352,
/// D-20261224-1426).
pub(super) fn dated(config: &Config, file: &str) -> Result<SystemTime, Error> {
    let moment = SystemTime::now();
    judged_at(config, file, moment).map(|()| moment)
}

/// The configuration of `file` judged on the day of `moment`: the day its
/// raised detail ends.
fn judged_at(config: &Config, file: &str, moment: SystemTime) -> Result<(), Error> {
    config.diagnostics.as_ref().map_or(Ok(()), |diagnostics| {
        atomos_config::schema::diagnostics::judged(file, diagnostics, moment)
            .map_err(|error| Error::Dated(Box::new(error)))
    })
}

#[cfg(test)]
mod tests {
    /// Verifies: decision 0352 (D-20261224-1426). Technique:
    /// boundary-value-analysis. Oracle: specification.
    ///
    /// The day raised detail ends, judged against the build's moment: the
    /// day after it is built, the day of the build refused before anything
    /// is, and a machine without the block not judged at all.
    #[test]
    fn a_build_judges_the_day_raised_detail_ends_against_its_own() {
        // 2027-01-31's first hour, as `date -u -d 2027-01-31 +%s` says in
        // seconds: 1801353600.
        let expires = std::time::UNIX_EPOCH + std::time::Duration::from_hours(500_376);
        let day_before = expires - std::time::Duration::from_secs(1);
        let raised = atomos_config::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            "diagnostics:\n  debug: [everything]\n  expires: 2027-01-31\n",
        )
        .expect("it reads");
        assert!(super::judged_at(&raised, "gw.atomos.yaml", day_before).is_ok());
        let refused = super::judged_at(&raised, "gw.atomos.yaml", expires).expect_err("refused");
        assert!(
            matches!(refused, crate::build::Error::Dated(_)),
            "{refused:?}"
        );
        assert!(
            atomos_error::said(&refused).contains("a day that is not after the build's"),
            "{}",
            atomos_error::said(&refused)
        );
        let unraised =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
        assert!(super::dated(&unraised, "gw.atomos.yaml").is_ok());
    }
}
