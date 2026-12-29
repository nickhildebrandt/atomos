// SPDX-License-Identifier: Apache-2.0

//! A bug of Mozilla's Bugzilla, by its REST interface
//! (`/rest/bug/<id>?include_fields=` [`FIELDS`]): its summary, status,
//! resolution, the bug it duplicates, and the release its fix landed in --
//! the fields the watch reads, asked for alone, so that no person's address
//! of the bug's is fetched.

use serde::Deserialize;

use super::{Unreadable, answer};

/// The fields the watch asks of a bug, as Bugzilla's REST interface names
/// them.
pub const FIELDS: &str = "id,summary,status,resolution,dupe_of,target_milestone";

/// A bug.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bug {
    /// Its id.
    pub id: u64,
    /// Its summary, as the bug says it on the day read.
    pub summary: String,
    /// Its status: `NEW`, `ASSIGNED`, `RESOLVED`, `VERIFIED` and others.
    pub status: String,
    /// Its resolution: empty while it is open, `FIXED`, `DUPLICATE` and
    /// others once it is resolved.
    pub resolution: String,
    /// The bug it duplicates, where it is resolved so.
    pub dupe_of: Option<u64>,
    /// The release its fix landed in, as Bugzilla writes it: `164 Branch`,
    /// `mozilla120`, or `---`, none.
    pub target_milestone: String,
}

impl Bug {
    /// Whether it is resolved: `RESOLVED`, `VERIFIED` or `CLOSED`.
    #[must_use]
    pub fn resolved(&self) -> bool {
        matches!(self.status.as_str(), "RESOLVED" | "VERIFIED" | "CLOSED")
    }

    /// Whether it is resolved fixed.
    #[must_use]
    pub fn fixed(&self) -> bool {
        self.resolved() && self.resolution == "FIXED"
    }

    /// The Firefox release its fix landed in, where its target milestone
    /// names one: `164 Branch` and `mozilla164` name 164.
    #[must_use]
    pub fn release(&self) -> Option<u32> {
        let milestone = self.target_milestone.as_str();
        milestone
            .strip_suffix(" Branch")
            .or_else(|| milestone.strip_prefix("mozilla"))
            .filter(|number| !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|number| number.parse().ok())
            .filter(|release| *release > 0)
    }
}

/// An answer of Bugzilla's, the fields read.
#[derive(Deserialize)]
struct Answer {
    bugs: Vec<Fields>,
}

#[derive(Deserialize)]
struct Fields {
    id: u64,
    summary: String,
    status: String,
    resolution: String,
    dupe_of: Option<u64>,
    target_milestone: String,
}

/// The one bug Bugzilla's answer `bytes` holds.
///
/// # Errors
///
/// [`Unreadable`]: no answer of Bugzilla's, one without a field asked, or
/// one that holds no bug or more than one.
pub fn read(bytes: &[u8]) -> Result<Bug, Unreadable> {
    let answer: Answer = answer(bytes, false)?;
    let count = answer.bugs.len();
    let [bug] = <[Fields; 1]>::try_from(answer.bugs).map_err(|_| Unreadable::Bugs(count))?;
    Ok(Bug {
        id: bug.id,
        summary: bug.summary,
        status: bug.status,
        resolution: bug.resolution,
        dupe_of: bug.dupe_of,
        target_milestone: bug.target_milestone,
    })
}

#[cfg(test)]
mod tests {
    //! Bugs as Bugzilla answered them on 2026-12-29, asked for the fields
    //! read alone, whole: 2100583 "Let ML-DSA support ride the trains",
    //! fixed in 164; 2092696 "Support ML-DSA certificates", fixed in 162;
    //! 2090536, a duplicate of 2086058; 2105915, assigned. The oracle is
    //! each bug's page.

    use super::{Bug, read};

    const TRAINS: &str = include_str!("../../../tests/fixtures/watch/bugzilla-bug-2100583.json");
    const CERTIFICATES: &str =
        include_str!("../../../tests/fixtures/watch/bugzilla-bug-2092696.json");
    const DUPLICATE: &str = include_str!("../../../tests/fixtures/watch/bugzilla-bug-2090536.json");
    const OPEN: &str = include_str!("../../../tests/fixtures/watch/bugzilla-bug-2105915.json");

    fn bug(text: &str) -> Bug {
        read(text.as_bytes()).expect("read")
    }

    /// Verifies: REQ-DEP-281.
    /// Technique: partition over recorded answers -- a bug fixed in a release,
    /// a duplicate, one open; partition of the target milestone's forms.
    #[test]
    fn a_bug_is_read_with_its_resolution_and_its_release() {
        let trains = bug(TRAINS);
        assert_eq!(
            trains,
            Bug {
                id: 2_100_583,
                summary: "Let ML-DSA support ride the trains".to_owned(),
                status: "RESOLVED".to_owned(),
                resolution: "FIXED".to_owned(),
                dupe_of: None,
                target_milestone: "164 Branch".to_owned(),
            }
        );
        assert!(trains.fixed());
        assert_eq!(trains.release(), Some(164));
        assert_eq!(bug(CERTIFICATES).release(), Some(162));
        let duplicate = bug(DUPLICATE);
        assert_eq!(
            (duplicate.resolved(), duplicate.fixed(), duplicate.dupe_of),
            (true, false, Some(2_086_058))
        );
        let open = bug(OPEN);
        assert_eq!(
            (open.resolved(), open.fixed(), open.release()),
            (false, false, None)
        );
        let named = |milestone: &str| {
            Bug {
                target_milestone: milestone.to_owned(),
                ..trains.clone()
            }
            .release()
        };
        assert_eq!(named("mozilla120"), Some(120));
        assert_eq!(named("---"), None);
        assert_eq!(named(" Branch"), None);
        assert_eq!(named("0 Branch"), None);
        assert_eq!(named("+1 Branch"), None);
        assert_eq!(named("99999999999 Branch"), None);
        assert_eq!(named("Future"), None);
        let verified = Bug {
            status: "VERIFIED".to_owned(),
            ..trains.clone()
        };
        assert!(verified.fixed());
        assert!(
            Bug {
                status: "CLOSED".to_owned(),
                ..trains
            }
            .fixed()
        );
    }

    /// Verifies: REQ-DEP-281.
    /// Technique: partition of the refusals -- an answer of no bug, of two,
    /// one without a field asked, Bugzilla's answer of an error.
    #[test]
    fn an_answer_of_no_one_bug_is_refused() {
        assert_eq!(
            read(b"{\"bugs\": [], \"faults\": []}").map_err(|error| error.to_string()),
            Err("it holds 0 bugs where one was asked".to_owned())
        );
        let one = "{\"dupe_of\": null, \"id\": 1, \"resolution\": \"\", \"status\": \"NEW\", \
                   \"summary\": \"s\", \"target_milestone\": \"---\"}";
        assert_eq!(
            read(format!("{{\"bugs\": [{one}, {one}]}}").as_bytes()),
            Err(super::Unreadable::Bugs(2))
        );
        assert_eq!(
            read(format!("{{\"bugs\": [{one}]}}").as_bytes()).map(|bug| bug.id),
            Ok(1)
        );
        assert!(
            read(
                TRAINS
                    .replace("\"target_milestone\"", "\"milestone\"")
                    .as_bytes()
            )
            .is_err()
        );
        assert!(
            read(b"{\"code\": 101, \"error\": 1, \"message\": \"Bug 99999999 does not exist.\"}")
                .is_err()
        );
    }
}
