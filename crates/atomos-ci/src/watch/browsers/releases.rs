// SPDX-License-Identifier: Apache-2.0

//! The day each major release of Firefox came out, as Mozilla's product
//! details list them (`firefox_history_major_releases.json`): a version, a
//! day, for every major release since 1.0 -- a release not yet out is not
//! listed.

use std::collections::BTreeMap;

use jiff::civil::Date;

use super::{Unreadable, answer, day_of};

/// The major releases, each version as listed (`164.0`) with its day.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Releases(BTreeMap<String, Date>);

impl Releases {
    /// The day Firefox `release` -- its major number -- came out, where it
    /// is listed.
    #[must_use]
    pub fn day(&self, release: u32) -> Option<Date> {
        self.0.get(&format!("{release}.0")).copied()
    }

    /// How many releases are listed.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether none is.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The releases Mozilla's answer `bytes` lists.
///
/// # Errors
///
/// [`Unreadable`]: no list of versions and days, or a day that is none.
pub fn read(bytes: &[u8]) -> Result<Releases, Unreadable> {
    let listed: BTreeMap<String, String> = answer(bytes, false)?;
    listed
        .into_iter()
        .map(|(version, day)| Ok((version, day_of(&day, "day")?)))
        .collect::<Result<_, _>>()
        .map(Releases)
}

#[cfg(test)]
mod tests {
    //! The list as Mozilla served it on 2026-12-29, whole: 166 releases,
    //! from 1.0 on 2004-11-09 to 162.0 on 2026-12-08. The oracle is
    //! Mozilla's page of Firefox's releases.

    use jiff::civil::date;

    use super::read;

    const LISTED: &str =
        include_str!("../../../tests/fixtures/watch/product-details-firefox-major-releases.json");

    /// Verifies: REQ-DEP-281.
    /// Technique: partition over a recorded answer -- a release listed with its
    /// day, the first and the newest, one not yet out; partition -- a day that
    /// is none, no list.
    #[test]
    fn each_major_release_is_read_with_its_day() {
        let releases = read(LISTED.as_bytes()).expect("read");
        assert_eq!(releases.len(), 166);
        assert!(!releases.is_empty());
        assert_eq!(releases.day(1), Some(date(2004, 11, 9)));
        assert_eq!(releases.day(162), Some(date(2026, 12, 8)));
        assert_eq!(releases.day(164), None);
        assert!(read(b"{\"1.0\": \"soon\"}").is_err());
        assert!(read(b"[]").is_err());
        assert!(read(b"{}").expect("read").is_empty());
    }
}
