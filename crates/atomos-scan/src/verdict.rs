// SPDX-License-Identifier: Apache-2.0

//! What a scan holds of the images it was given, and what it says beside
//! its report: whether every image was assessed, against feeds its
//! publishers confirmed current within a day, and whether anything found
//! holds an image back.
//!
//! A scan holds **no verdict** where it could not assess what it exists to
//! assess -- any of an image's packages, or anything of an image at all --
//! or where its feeds are older than [`AGE`]: a report of what was
//! known then. That is a result of its own, never a pass: a pipeline that
//! gates on the scan is not let through by what was never looked at, nor
//! by an old report's feeds handed to `--feeds` (decision 0075). A finding
//! that holds an image back stands above it.

use std::time::{Duration, SystemTime};

use atomos_config::warnings::{self, Warning};

use crate::fetch::Taken;
use crate::matching::Reason;
use crate::report::{Image, Report};

/// How old a feed may be and a scan still hold a verdict on today: the
/// tracker changes within hours, NVD and FIRST publish daily, and CISA
/// adds to its catalogue several times a week.
pub const AGE: Duration = Duration::from_hours(24);

/// What a scan holds of its images, from the least to the most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    /// Every image assessed against current feeds, and nothing found holds
    /// one back.
    Holds,
    /// No verdict on all of it: something it exists to assess was not, or
    /// its feeds are older than [`AGE`].
    Incomplete,
    /// A finding holds an image back.
    Vulnerable,
}

/// A scan's verdict, and the warnings that say why it is not a plain one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    /// The verdict.
    pub verdict: Verdict,
    /// What the scan says of it, each a warning of the catalogue.
    pub warnings: Vec<Warning>,
}

/// The verdict of `report`, whose feeds were taken as `taken` says, at
/// `now`.
#[must_use]
pub fn judged(report: &Report, taken: &[Taken], now: SystemTime) -> Judged {
    let mut warnings = Vec::new();
    let mut incomplete = false;
    for image in &report.images {
        let (said, short) = unassessed(image);
        warnings.extend(said);
        incomplete |= short;
    }
    if let Some(said) = out_of_date(taken, now) {
        warnings.push(said);
        incomplete = true;
    }
    let verdict = if report.blocking() > 0 {
        Verdict::Vulnerable
    } else if incomplete {
        Verdict::Incomplete
    } else {
        Verdict::Holds
    };
    Judged { verdict, warnings }
}

/// What a scan says of what of `image` it could not assess, a warning a
/// reason; and whether that leaves it no verdict: any package it could not
/// assess, whatever the reason -- one rule for every package, Debian's,
/// atomos's own and another ecosystem's -- or nothing of the image assessed
/// at all.
fn unassessed(image: &Image) -> (Vec<Warning>, bool) {
    let name = image
        .image
        .as_ref()
        .map_or(image.bill_of_materials.as_str(), |described| {
            described.name.as_str()
        });
    let named = |reason: Reason| -> Vec<&str> {
        image
            .unassessed
            .iter()
            .filter(|unassessed| unassessed.reason == reason)
            .map(|unassessed| unassessed.component.as_str())
            .collect()
    };
    // `1 package names`, `2 packages name`.
    let counted = |count: usize, what: &str| {
        if count == 1 {
            (format!("1 {what}"), "names")
        } else {
            (format!("{count} {what}s"), "name")
        }
    };
    let mut said = Vec::new();
    let unsourced = named(Reason::NoSource).len();
    if unsourced > 0 {
        let (packages, verb) = counted(unsourced, "package");
        said.push(format!(
            "{name}: {packages} {verb} no source: the bill was written before atomos recorded \
             sources -- build the image again to scan it"
        ));
    }
    let unversioned = named(Reason::NoVersion).len();
    if unversioned > 0 {
        let (packages, verb) = counted(unversioned, "Debian package");
        said.push(format!(
            "{name}: {packages} {verb} a source package with no version, which no feed can be \
             held to"
        ));
    }
    let unfed = named(Reason::NoFeed);
    if !unfed.is_empty() {
        said.push(format!(
            "{name}: {} of an ecosystem a scan has no feed for yet (roadmap M4.4): {}",
            counted(unfed.len(), "component").0,
            unfed.join(", ")
        ));
    }
    let unknown = named(Reason::UnknownUpstream);
    if !unknown.is_empty() {
        said.push(format!(
            "{name}: {} atomos built from a release of no upstream a scan knows: {}",
            counted(unknown.len(), "package").0,
            unknown.join(", ")
        ));
    }
    if image.assessed == 0 && said.is_empty() {
        said.push(format!(
            "{name}: its bill names no package the scan could assess: nothing of it was \
             assessed"
        ));
    }
    let short = !said.is_empty();
    (
        said.into_iter()
            .map(|text| Warning::new(&warnings::NOT_ASSESSED, text))
            .collect(),
        short,
    )
}

/// The warning that a feed of `taken` is older than [`AGE`] at `now`, as
/// this machine knows when its publisher last confirmed it -- the oldest
/// named -- where one is.
fn out_of_date(taken: &[Taken], now: SystemTime) -> Option<Warning> {
    let aged = |took: &Taken| {
        took.confirmed
            .map(|confirmed| now.duration_since(confirmed).unwrap_or_default())
    };
    let oldest = taken
        .iter()
        .filter(|took| aged(took).is_none_or(|age| age > AGE))
        .max_by_key(|took| aged(took).unwrap_or(Duration::MAX))?;
    let text = match oldest.confirmed {
        Some(confirmed) => {
            let days = aged(oldest).unwrap_or_default().as_secs() / 86_400;
            format!(
                "{} was last confirmed current by its publisher {}, {days} {} ago: the report \
                 is of what was known then",
                oldest.kept.feed,
                atomos_engine::moment::recorded(confirmed),
                if days == 1 { "day" } else { "days" }
            )
        }
        None => format!(
            "{} of SHA-256 {} was never fetched here: how current it is cannot be told",
            oldest.kept.feed, oldest.kept.sha256
        ),
    };
    Some(Warning::new(&warnings::FEEDS_OUT_OF_DATE, text))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::{AGE, Verdict, judged};
    use crate::feeds::Kept;
    use crate::fetch::Taken;
    use crate::finding::{Affected, Severity, Status, Vulnerability};
    use crate::matching::{Reason, Unassessed};
    use crate::report::{Counts, Described, Image, Report};

    fn image(assessed: usize, unassessed: &[(&str, Reason)], found: &[Vulnerability]) -> Image {
        Image {
            bill_of_materials: "gw.cdx.json".to_owned(),
            image: Some(Described {
                name: "gw".to_owned(),
                sha256: None,
            }),
            release: Some("trixie".to_owned()),
            assessed,
            counts: Counts::of(found),
            vulnerabilities: found.to_vec(),
            unassessed: unassessed
                .iter()
                .map(|(component, reason)| Unassessed {
                    component: (*component).to_owned(),
                    reason: *reason,
                    why: String::new(),
                })
                .collect(),
        }
    }

    fn critical() -> Vulnerability {
        Vulnerability {
            id: "CVE-1".to_owned(),
            aliases: std::collections::BTreeSet::new(),
            package: Affected {
                ecosystem: "Debian:13".to_owned(),
                name: "openssh".to_owned(),
                version: "1".to_owned(),
                upstream: None,
                binaries: std::collections::BTreeSet::new(),
                carried_by: std::collections::BTreeSet::new(),
            },
            status: Status::Unfixed,
            fixed: None,
            severity: Severity::Critical,
            cvss: None,
            exploited: None,
            epss: None,
            debian: None,
            description: String::new(),
            sources: std::collections::BTreeSet::new(),
        }
    }

    fn taken(feed: &str, confirmed: Option<SystemTime>) -> Taken {
        Taken {
            kept: Kept {
                feed: feed.to_owned(),
                url: String::new(),
                sha256: "ab".repeat(32),
                size: 1,
                fetched: String::new(),
                modified: None,
                entity_tag: None,
            },
            current: true,
            confirmed,
        }
    }

    fn report(images: Vec<Image>) -> Report {
        Report {
            feeds: Vec::new(),
            images,
        }
    }

    fn said(judged: &super::Judged) -> Vec<String> {
        judged
            .warnings
            .iter()
            .map(|warning| format!("{} {}", warning.id(), warning.text))
            .collect()
    }

    #[test]
    fn an_image_assessed_against_current_feeds_holds_and_a_finding_holds_it_back() {
        let now = SystemTime::now();
        let fresh = [taken("cisa-kev", Some(now))];
        let holds = judged(&report(vec![image(3, &[], &[])]), &fresh, now);
        assert_eq!((holds.verdict, holds.warnings.len()), (Verdict::Holds, 0));
        let vulnerable = judged(&report(vec![image(3, &[], &[critical()])]), &fresh, now);
        assert_eq!(vulnerable.verdict, Verdict::Vulnerable);
        // A finding stands above what was not assessed.
        let both = judged(
            &report(vec![image(3, &[("old", Reason::NoSource)], &[critical()])]),
            &fresh,
            now,
        );
        assert_eq!(both.verdict, Verdict::Vulnerable);
        assert_eq!(both.warnings.len(), 1);
        assert!(Verdict::Vulnerable > Verdict::Incomplete && Verdict::Incomplete > Verdict::Holds);
    }

    #[test]
    fn any_package_not_assessed_or_nothing_assessed_leaves_no_verdict() {
        let now = SystemTime::now();
        let fresh = [taken("cisa-kev", Some(now))];
        let unsourced = judged(
            &report(vec![image(
                2,
                &[
                    ("old", Reason::NoSource),
                    ("atomos-openzfs", Reason::NoSource),
                    ("odd", Reason::NoVersion),
                ],
                &[],
            )]),
            &fresh,
            now,
        );
        assert_eq!(unsourced.verdict, Verdict::Incomplete);
        assert_eq!(
            said(&unsourced),
            [
                "not-assessed gw: 2 packages name no source: the bill was written before \
                 atomos recorded sources -- build the image again to scan it",
                "not-assessed gw: 1 Debian package names a source package with no version, \
                 which no feed can be held to",
            ]
        );
        // A component of another ecosystem, and a package atomos built from
        // a release of no upstream the scan knows: one rule for every
        // package -- said, and no verdict.
        let others = judged(
            &report(vec![image(
                2,
                &[
                    ("a", Reason::NoFeed),
                    ("b", Reason::NoFeed),
                    ("atomos-other", Reason::UnknownUpstream),
                ],
                &[],
            )]),
            &fresh,
            now,
        );
        assert_eq!(others.verdict, Verdict::Incomplete);
        assert_eq!(
            said(&others),
            [
                "not-assessed gw: 2 components of an ecosystem a scan has no feed for yet \
                 (roadmap M4.4): a, b",
                "not-assessed gw: 1 package atomos built from a release of no upstream a scan \
                 knows: atomos-other"
            ]
        );
        let two = judged(
            &report(vec![image(
                2,
                &[
                    ("old", Reason::NoSource),
                    ("odd", Reason::NoVersion),
                    ("older", Reason::NoVersion),
                    ("a", Reason::NoFeed),
                    ("atomos-a", Reason::UnknownUpstream),
                    ("atomos-b", Reason::UnknownUpstream),
                ],
                &[],
            )]),
            &fresh,
            now,
        );
        assert_eq!(
            said(&two),
            [
                "not-assessed gw: 1 package names no source: the bill was written before \
                 atomos recorded sources -- build the image again to scan it",
                "not-assessed gw: 2 Debian packages name a source package with no version, \
                 which no feed can be held to",
                "not-assessed gw: 1 component of an ecosystem a scan has no feed for yet \
                 (roadmap M4.4): a",
                "not-assessed gw: 2 packages atomos built from a release of no upstream a scan \
                 knows: atomos-a, atomos-b"
            ]
        );
        // Nothing assessed at all, and nothing else said: no verdict, said
        // once.
        let mut nothing = image(0, &[], &[]);
        nothing.image = None;
        let empty = judged(&report(vec![nothing]), &fresh, now);
        assert_eq!(empty.verdict, Verdict::Incomplete);
        assert_eq!(
            said(&empty),
            [
                "not-assessed gw.cdx.json: its bill names no package the scan could assess: \
              nothing of it was assessed"
            ]
        );
        let unversioned = judged(
            &report(vec![image(0, &[("odd", Reason::NoVersion)], &[])]),
            &fresh,
            now,
        );
        assert_eq!(unversioned.verdict, Verdict::Incomplete);
        assert_eq!(
            unversioned.warnings.len(),
            1,
            "no second word for nothing assessed"
        );
    }

    #[test]
    fn feeds_older_than_a_day_or_never_fetched_here_leave_no_verdict() {
        let now = SystemTime::now();
        let day = Duration::from_hours(24);
        let feeds = [
            taken("cisa-kev", Some(now - AGE)),
            taken("first-epss", Some(now - day * 3)),
            taken("nvd-2024", Some(now - day * 2)),
            taken("osv-debian-13", Some(now + day)),
        ];
        let old = judged(&report(vec![image(1, &[], &[])]), &feeds, now);
        assert_eq!(old.verdict, Verdict::Incomplete);
        let text = &said(&old)[0];
        assert!(
            text.starts_with(
                "feeds-out-of-date first-epss was last confirmed current by its publisher "
            ) && text.ends_with(", 3 days ago: the report is of what was known then"),
            "{text}"
        );
        let one = judged(
            &report(vec![image(1, &[], &[])]),
            &[taken("cisa-kev", Some(now - day - Duration::from_secs(60)))],
            now,
        );
        assert!(said(&one)[0].contains(", 1 day ago"), "{:?}", said(&one));
        let never = judged(
            &report(vec![image(1, &[], &[])]),
            &[
                taken("cisa-kev", Some(now - day * 9)),
                taken("nvd-2024", None),
            ],
            now,
        );
        assert_eq!(never.verdict, Verdict::Incomplete);
        assert_eq!(
            said(&never),
            [format!(
                "feeds-out-of-date nvd-2024 of SHA-256 {} was never fetched here: how current \
                 it is cannot be told",
                "ab".repeat(32)
            )]
        );
        // A critical finding stands above old feeds.
        let vulnerable = judged(&report(vec![image(1, &[], &[critical()])]), &feeds, now);
        assert_eq!(vulnerable.verdict, Verdict::Vulnerable);
    }
}
