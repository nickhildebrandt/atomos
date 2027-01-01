// SPDX-License-Identifier: Apache-2.0

//! What a scan holds of the images it was given, and what it says beside
//! its report: whether every image was assessed, against feeds its
//! publishers confirmed current within a day and whose content is current,
//! and whether the software-advisory step holds an image back.
//!
//! A scan holds **no verdict** where it could not assess what it exists to
//! assess -- any of an image's packages, or anything of an image at all --
//! or where its feeds are old: confirmed by their publishers longer ago than
//! [`AGE`], a report of what was known then; or of content older than its
//! publisher ever leaves it ([`Feed::freshness_lifetime`]) -- a feed frozen
//! at its source, however recently it was fetched, since a fetch or a `304
//! Not Modified` shows a document reachable, not current (claim
//! `scan:feed_content_age`). That is a result of its own, never a pass: a
//! pipeline that gates on the scan is not let through by what was never
//! looked at, nor
//! by an old report's feeds handed to `--feeds` (decision 0075). An image the
//! step withholds stands above it.

use std::time::{Duration, SystemTime};

use atomos_config::warnings::{self, Said, Warning};

use crate::feeds::Feed;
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
    /// The software-advisory step holds an image back: an error, or a
    /// warning the machine's file does not acknowledge (decision 0162).
    Withheld,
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
/// `now`, and of which the step said `said` -- its findings, each with the
/// acknowledgement that answers it (`atomos_config::warnings::said_of_the_image`):
/// withheld where one of them stops ([`warnings::stops`]), the one rule of
/// every held finding of atomos; the scan has no rule of its own.
#[must_use]
pub fn judged(report: &Report, taken: &[Taken], now: SystemTime, said: &[Said]) -> Judged {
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
    let frozen = frozen(taken);
    incomplete |= !frozen.is_empty();
    warnings.extend(frozen);
    let verdict = if said.iter().any(warnings::stops) {
        Verdict::Withheld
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
            "{name}: {packages} {verb} no source package, which every vulnerability of \
             Debian's is filed against"
        ));
    }
    let unversioned = named(Reason::NoVersion);
    if !unversioned.is_empty() {
        let (components, verb) = counted(unversioned.len(), "component");
        said.push(format!(
            "{name}: {components} {verb} no version -- of a Debian package's source package, a \
             crate, a Go module or a recipe of atomos's line -- which no feed can be held to: {}",
            unversioned.join(", ")
        ));
    }
    let unfed = named(Reason::NoFeed);
    if !unfed.is_empty() {
        said.push(format!(
            "{name}: {} of an ecosystem a scan has no feed for yet (roadmap M4.82): {}",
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
    let unlined = named(Reason::UnknownLine);
    if !unlined.is_empty() {
        said.push(format!(
            "{name}: {} of atomos's line taken above the image's base, whose upstream a scan \
             knows no Debian source package of: {}",
            counted(unlined.len(), "recipe").0,
            unlined.join(", ")
        ));
    }
    let unlisted = named(Reason::UnknownCrates);
    if !unlisted.is_empty() {
        said.push(format!(
            "{name}: {} atomos laid, whose crates no list names: {}",
            counted(unlisted.len(), "program").0,
            unlisted.join(", ")
        ));
    }
    let unmapped = named(Reason::Fork);
    if !unmapped.is_empty() {
        said.push(format!(
            "{name}: {} linked as a fork no table of forks maps to its upstream: {}",
            counted(unmapped.len(), "Go module").0,
            unmapped.join(", ")
        ));
    }
    for carrying in image
        .unassessed
        .iter()
        .filter(|unassessed| unassessed.reason == Reason::Carried)
    {
        said.push(format!(
            "{name}: {} carries what no reader of the build opens, which nothing assessed: {}",
            carrying.component, carrying.why
        ));
    }
    if image.assessed.none() && said.is_empty() {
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
        Some(confirmed) => format!(
            "{} was last confirmed current by its publisher {}, {} ago: the report is of what \
             was known then",
            oldest.kept.feed,
            atomos_engine::moment::recorded(confirmed),
            ago(aged(oldest).unwrap_or_default())
        ),
        None => format!(
            "{} of SHA-256 {} was never fetched here: how current it is cannot be told",
            oldest.kept.feed, oldest.kept.sha256
        ),
    };
    Some(Warning::new(&warnings::FEEDS_OUT_OF_DATE, text))
}

/// `age`, as a person says how long ago: in whole hours below three days,
/// where a day either way is half the age, and in whole days from there.
fn ago(age: Duration) -> String {
    let hours = age.as_secs() / 3_600;
    match hours {
        1 => "1 hour".to_owned(),
        0 | 2..72 => format!("{hours} hours"),
        _ => format!("{} days", hours / 24),
    }
}

/// The warnings that feeds of `taken` are frozen at their source: content
/// older than its publisher ever leaves it ([`Feed::freshness_lifetime`])
/// at the moment its publisher confirmed it, or of no credible moment --
/// however recently it was fetched. Measured at the confirmation, not at the
/// judgement: a report's feeds taken again days later are old, which
/// [`out_of_date`] says once, not frozen. One warning a cause: NVD's years
/// are dated by one witness, its newest publication, so they are said in
/// one. None for a feed no fetch here took, which [`out_of_date`] says.
fn frozen(taken: &[Taken]) -> Vec<Warning> {
    let (years, others): (Vec<&Taken>, Vec<&Taken>) = taken
        .iter()
        .partition(|took| matches!(took.feed, Feed::Nvd(_)));
    let mut said: Vec<Warning> = others
        .into_iter()
        .filter_map(|took| frozen_as(took, &format!("{}'s content is", took.kept.feed)))
        .collect();
    // The years of no credible moment apart from those merely old: each
    // group is said in the words of its own case.
    let (undated, old): (Vec<&Taken>, Vec<&Taken>) = years
        .into_iter()
        .filter(|took| frozen_as(took, "").is_some())
        .partition(|took| took.dated.is_none());
    for group in [undated, old] {
        said.extend(years_frozen(&group));
    }
    said
}

/// The one warning of `years`, NVD's year feeds frozen alike: by the name
/// of one, or as NVD's years from the first to the last.
fn years_frozen(years: &[&Taken]) -> Option<Warning> {
    match years {
        [] => None,
        [one] => frozen_as(one, &format!("{}'s content is", one.kept.feed)),
        [first, .., last] => frozen_as(
            first,
            &format!(
                "the content of NVD's {} year feeds, {} to {}, is",
                years.len(),
                first.kept.feed,
                last.kept.feed
            ),
        ),
    }
}

/// The warning that `took` is frozen at its source, said of `subject`.
fn frozen_as(took: &Taken, subject: &str) -> Option<Warning> {
    let confirmed = took.confirmed?;
    let dating = took.feed.dating();
    let Some(dated) = took.dated else {
        return Some(Warning::new(
            &warnings::FEEDS_OUT_OF_DATE,
            format!(
                "{subject} of no credible moment by {dating}: how current it is cannot be told"
            ),
        ));
    };
    let age = confirmed.duration_since(dated).unwrap_or_default();
    let lifetime = took.feed.freshness_lifetime();
    (age > lifetime).then(|| {
        Warning::new(
            &warnings::FEEDS_OUT_OF_DATE,
            format!(
                "{subject} of {} by {dating}, {} before its publisher confirmed it {}: older \
                 than the {} days {} is ever left unchanged, it is frozen at its source -- the \
                 report is of what was known then",
                atomos_engine::moment::recorded(dated),
                ago(age),
                atomos_engine::moment::recorded(confirmed),
                lifetime.as_secs() / 86_400,
                publisher(&took.feed),
            ),
        )
    })
}

/// Whose `feed` is, as a person names it.
fn publisher(feed: &Feed) -> &'static str {
    match feed {
        Feed::Tracker => "Debian's tracker",
        Feed::Osv(_) => "OSV's archive",
        Feed::Nvd(_) => "NVD",
        Feed::Kev => "CISA's catalogue",
        Feed::Epss => "FIRST's scoring",
        Feed::Chromium => "Google's release dashboard",
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use atomos_config::warnings::{self, Said, Warning};

    use super::{AGE, Verdict};
    use crate::feeds::{Feed, Kept};
    use crate::fetch::Taken;
    use crate::finding::{Affected, Cvss, Rating, Status, Vulnerability};
    use crate::matching::{Reason, Unassessed};
    use crate::report::{Assessed, Counts, Described, Image, Report};

    fn image(assessed: usize, unassessed: &[(&str, Reason)], found: &[Vulnerability]) -> Image {
        let assessed = Assessed {
            source_packages: assessed,
            crates: 0,
            go_modules: 0,
        };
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
            maintenance: Vec::new(),
            unassessed: unassessed
                .iter()
                .map(|(component, reason)| Unassessed {
                    component: (*component).to_owned(),
                    reason: *reason,
                    why: String::new(),
                })
                .collect(),
            supplied: Vec::new(),
            analysed: Vec::new(),
            browsers: Vec::new(),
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
                fork: None,
                binaries: std::collections::BTreeSet::new(),
                carried_by: std::collections::BTreeSet::new(),
                declared_by: std::collections::BTreeSet::new(),
            },
            status: Status::Unfixed,
            fixed: None,
            rating: Rating::Critical,
            cvss: Some(Cvss {
                version: "3.1".to_owned(),
                vector: String::new(),
                score: 98,
                source: "nvd.nist.gov".to_owned(),
                primary: true,
            }),
            nvd: None,
            exploited: None,
            epss: None,
            debian: None,
            advisory: None,
            description: String::new(),
            sources: std::collections::BTreeSet::new(),
            statements: Vec::new(),
        }
    }

    /// `feed` as a scan took it, confirmed current by its publisher at
    /// `confirmed`, its content of that moment too.
    fn taken(feed: &str, confirmed: Option<SystemTime>) -> Taken {
        Taken {
            feed: Feed::named(feed).expect("a feed"),
            kept: Kept {
                feed: feed.to_owned(),
                url: String::new(),
                sha256: "ab".repeat(32),
                size: 1,
                fetched: String::new(),
                modified: None,
                entity_tag: None,
                dated: None,
            },
            current: true,
            confirmed,
            dated: confirmed,
        }
    }

    /// `feed` as a scan took it, confirmed current at `confirmed`, its
    /// content of `dated`.
    fn dated(feed: &str, confirmed: SystemTime, dated: Option<SystemTime>) -> Taken {
        Taken {
            dated,
            ..taken(feed, Some(confirmed))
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

    /// The verdict of `report` of which the step said nothing.
    fn judged(report: &Report, taken: &[Taken], now: SystemTime) -> super::Judged {
        super::judged(report, taken, now, &[])
    }

    /// What the step said of a known vulnerability: acknowledged with a
    /// reason, or not.
    fn stepped(because: Option<&str>) -> Vec<Said> {
        vec![Said {
            warning: Warning::held(&warnings::KNOWN_VULNERABILITY, "CVE-1", "gw: CVE-1")
                .of("CVE-1 openssh"),
            because: because.map(str::to_owned),
            lapsed: None,
        }]
    }

    #[test]
    fn an_image_assessed_against_current_feeds_holds_and_the_step_holds_it_back() {
        // Requirement: the scan has no rule of its own of what holds an
        // image back: the step's findings do, by the one rule of every held
        // finding (decision 0162, 0154). Technique: state transition --
        // nothing said, a warning unacknowledged, the same acknowledged.
        // Oracle: `warnings::stops`.
        let now = SystemTime::now();
        let fresh = [taken("cisa-kev", Some(now))];
        let holds = judged(&report(vec![image(3, &[], &[])]), &fresh, now);
        assert_eq!((holds.verdict, holds.warnings.len()), (Verdict::Holds, 0));
        let found = report(vec![image(3, &[], &[critical()])]);
        let withheld = super::judged(&found, &fresh, now, &stepped(None));
        assert_eq!(withheld.verdict, Verdict::Withheld);
        let acknowledged = super::judged(
            &found,
            &fresh,
            now,
            &stepped(Some("the port is closed by the firewall")),
        );
        assert_eq!(acknowledged.verdict, Verdict::Holds);
        // A withheld image stands above what was not assessed.
        let both = super::judged(
            &report(vec![image(3, &[("old", Reason::NoSource)], &[critical()])]),
            &fresh,
            now,
            &stepped(None),
        );
        assert_eq!(both.verdict, Verdict::Withheld);
        assert_eq!(both.warnings.len(), 1);
        assert!(Verdict::Withheld > Verdict::Incomplete && Verdict::Incomplete > Verdict::Holds);
    }

    #[test]
    fn programs_atomos_laid_whose_crates_are_not_known_are_said_and_leave_no_verdict() {
        // Requirement: a program whose crates no list names is reported
        // as not assessed, and the scan holds no verdict (decisions 0075
        // and 0162, roadmap M4.102). Technique: one and two such programs.
        // Oracle: the warning's words, written by hand.
        let now = SystemTime::now();
        let fresh = [taken("cisa-kev", Some(now))];
        for (programs, words) in [
            (
                &["atomos-keyring"][..],
                "1 program atomos laid, whose crates no list names: atomos-keyring",
            ),
            (
                &["atomos-keyring", "atomos-pools"][..],
                "2 programs atomos laid, whose crates no list names: atomos-keyring, atomos-pools",
            ),
        ] {
            let unassessed: Vec<(&str, Reason)> = programs
                .iter()
                .map(|program| (*program, Reason::UnknownCrates))
                .collect();
            let judged = judged(&report(vec![image(2, &unassessed, &[])]), &fresh, now);
            assert_eq!(judged.verdict, Verdict::Incomplete);
            assert_eq!(said(&judged), [format!("not-assessed gw: {words}")]);
        }
    }

    /// Verifies: REQ-SCAN-11. Technique: partition. Oracle: specification.
    /// A recipe of atomos's line an image took above its base whose
    /// upstream the scan knows no Debian source package of, one and two,
    /// beside a package atomos built of no known upstream and a recipe of
    /// the line named with no version: each is not assessed and leaves no
    /// verdict, and the recipe -- no package atomos built -- is said apart,
    /// as what it is, and one with no version is named as a recipe may be
    /// (roadmap M24.21).
    #[test]
    fn a_recipe_of_the_line_not_assessed_is_said_apart_from_a_package_atomos_built() {
        let now = SystemTime::now();
        let fresh = [taken("cisa-kev", Some(now))];
        for (recipes, words) in [
            (
                &["kbd"][..],
                "1 recipe of atomos's line taken above the image's base, whose upstream a scan \
                 knows no Debian source package of: kbd",
            ),
            (
                &["kbd", "xkeyboard-config"][..],
                "2 recipes of atomos's line taken above the image's base, whose upstream a scan \
                 knows no Debian source package of: kbd, xkeyboard-config",
            ),
        ] {
            let mut unassessed = vec![
                ("atomos-other", Reason::UnknownUpstream),
                ("unversioned", Reason::NoVersion),
            ];
            unassessed.extend(recipes.iter().map(|recipe| (*recipe, Reason::UnknownLine)));
            let judged = judged(&report(vec![image(2, &unassessed, &[])]), &fresh, now);
            assert_eq!(judged.verdict, Verdict::Incomplete);
            assert_eq!(
                said(&judged),
                [
                    "not-assessed gw: 1 component names no version -- of a Debian package's \
                     source package, of a crate, or of a recipe of atomos's line -- which no \
                     feed can be held to: unversioned"
                        .to_owned(),
                    "not-assessed gw: 1 package atomos built from a release of no upstream a \
                     scan knows: atomos-other"
                        .to_owned(),
                    format!("not-assessed gw: {words}"),
                ]
            );
        }
    }

    /// Verifies: REQ-SCAN-11. Technique: partition. Oracle: specification.
    /// Each reason a package is not assessed, one and two of each: said, in
    /// the one order, and no verdict.
    #[test]
    fn any_package_not_assessed_leaves_no_verdict() {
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
                "not-assessed gw: 2 packages name no source package, which every \
                 vulnerability of Debian's is filed against",
                "not-assessed gw: 1 component names no version -- of a Debian package's \
                 source package, a crate, a Go module or a recipe of atomos's line -- which no \
                 feed can be held to: odd",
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
                 (roadmap M4.82): a, b",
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
                "not-assessed gw: 1 package names no source package, which every \
                 vulnerability of Debian's is filed against",
                "not-assessed gw: 2 components name no version -- of a Debian package's source \
                 package, a crate, a Go module or a recipe of atomos's line -- which no feed can \
                 be held to: odd, older",
                "not-assessed gw: 1 component of an ecosystem a scan has no feed for yet \
                 (roadmap M4.82): a",
                "not-assessed gw: 2 packages atomos built from a release of no upstream a scan \
                 knows: atomos-a, atomos-b"
            ]
        );
    }

    /// Verifies: REQ-SCAN-11. Technique: partition. Oracle: specification.
    /// Nothing assessed at all, and nothing else said: no verdict, said
    /// once; a component not assessed beside nothing assessed: said once,
    /// for the component.
    #[test]
    fn nothing_assessed_is_said_once_and_leaves_no_verdict() {
        let now = SystemTime::now();
        let fresh = [taken("cisa-kev", Some(now))];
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
    fn a_download_that_carries_what_no_reader_opens_is_said_and_leaves_no_verdict() {
        // Requirement: a download that carries what no reader of the build
        // opens is said by the bill's own words, and the scan holds no
        // verdict (attack-r12-4, open until M24.74). Technique: example.
        // Oracle: the warning's words, written by hand.
        let now = SystemTime::now();
        let fresh = [taken("cisa-kev", Some(now))];
        let mut carrying = image(2, &[("k3s", Reason::Carried)], &[]);
        carrying.unassessed[0].why = "its server: carried, not inventoried (M24.74)".to_owned();
        let carried = judged(&report(vec![carrying]), &fresh, now);
        assert_eq!(carried.verdict, Verdict::Incomplete);
        assert_eq!(
            said(&carried),
            [
                "not-assessed gw: k3s carries what no reader of the build opens, which nothing \
              assessed: its server: carried, not inventoried (M24.74)"
            ]
        );
    }

    #[test]
    fn go_modules_linked_as_forks_no_table_maps_are_said_and_leave_no_verdict() {
        // Requirement: a module a program links a fork of that the table of
        // forks does not map is not assessed, and the scan holds no verdict:
        // one rule for every package (decisions 0075 and 0162, roadmap
        // M4.82). Technique: one and two such modules. Oracle: the
        // warning's words, written by hand.
        let now = SystemTime::now();
        let fresh = [taken("cisa-kev", Some(now))];
        for (modules, words) in [
            (
                &["github.com/a/b"][..],
                "1 Go module linked as a fork no table of forks maps to its upstream: \
                 github.com/a/b",
            ),
            (
                &["github.com/a/b", "k8s.io/c"][..],
                "2 Go modules linked as a fork no table of forks maps to its upstream: \
                 github.com/a/b, k8s.io/c",
            ),
        ] {
            let unassessed: Vec<(&str, Reason)> = modules
                .iter()
                .map(|module| (*module, Reason::Fork))
                .collect();
            let mut held = image(0, &unassessed, &[]);
            held.assessed.go_modules = 3;
            let judged = judged(&report(vec![held]), &fresh, now);
            assert_eq!(judged.verdict, Verdict::Incomplete);
            assert_eq!(said(&judged), [format!("not-assessed gw: {words}")]);
        }
        // Go's modules assessed, and nothing else: no word of nothing
        // assessed.
        let mut modules = image(0, &[], &[]);
        modules.assessed.go_modules = 2;
        let held = judged(&report(vec![modules]), &fresh, now);
        assert_eq!((held.verdict, held.warnings), (Verdict::Holds, Vec::new()));
    }

    #[test]
    fn an_image_of_crates_alone_every_one_assessed_holds_a_verdict() {
        // Requirement: an image whose crates a feed covers scans to a
        // verdict (M4.117). Technique: an image of no source package and
        // three crates. Oracle: nothing not assessed, nothing found.
        let now = SystemTime::now();
        let mut crates = image(0, &[], &[]);
        crates.assessed.crates = 3;
        let held = judged(&report(vec![crates]), &[], now);
        assert_eq!((held.verdict, held.warnings), (Verdict::Holds, Vec::new()));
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
        assert!(said(&one)[0].contains(", 24 hours ago"), "{:?}", said(&one));
        // In hours below three days, where a day either way is half the age.
        for (age, said) in [
            (Duration::from_secs(3_599), "0 hours"),
            (Duration::from_hours(1), "1 hour"),
            (Duration::from_hours(71), "71 hours"),
            (Duration::from_hours(72), "3 days"),
            (Duration::from_hours(47 + 24 * 3), "4 days"),
        ] {
            assert_eq!(super::ago(age), said);
        }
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
        // A withheld image stands above old feeds.
        let withheld = super::judged(
            &report(vec![image(1, &[], &[critical()])]),
            &feeds,
            now,
            &stepped(None),
        );
        assert_eq!(withheld.verdict, Verdict::Withheld);
    }

    /// The claim `scan:feed_content_age`: a feed whose content is older
    /// than its publisher ever leaves it gives no verdict, however recently
    /// it was fetched -- OSV's archive of Debian 13 as it was served,
    /// fetched a minute ago and last changed on 2024-10-04. Its negative
    /// counterpart: content within that is a verdict. And its breaker, the
    /// age taken from the fetch alone, which lets the frozen archive pass.
    #[test]
    fn scan_feed_content_age_a_feed_frozen_at_its_source_holds_no_verdict_however_fetched() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_797_789_607);
        let fetched = now - Duration::from_secs(60);
        let frozen_since = SystemTime::UNIX_EPOCH + Duration::from_secs(1_728_057_204);
        let clean = || report(vec![image(3, &[], &[])]);
        let frozen = dated("osv-debian-13", fetched, Some(frozen_since));
        let claim = judged(&clean(), std::slice::from_ref(&frozen), now);
        assert_eq!(claim.verdict, Verdict::Incomplete);
        assert_eq!(
            said(&claim),
            [
                "feeds-out-of-date osv-debian-13's content is of 2024-10-04T15:53:24Z by the \
                 newest modified of its ecosystem's records, 807 days before its publisher \
                 confirmed it 2026-12-20T17:59:07Z: older than the 2 days OSV's archive is ever \
                 left unchanged, it is frozen at its source -- the report is of what was known \
                 then"
            ]
        );
        // The negative counterpart: content of three hours ago, a verdict.
        let current = dated(
            "osv-debian-13",
            fetched,
            Some(now - Duration::from_hours(3)),
        );
        let holds = judged(&clean(), std::slice::from_ref(&current), now);
        assert_eq!((holds.verdict, holds.warnings.len()), (Verdict::Holds, 0));
        // The breaker: the age taken from the fetch alone -- the archive
        // dated by when it was fetched -- and the frozen archive passes.
        let broken = Taken {
            dated: frozen.confirmed,
            ..frozen
        };
        assert_eq!(
            judged(&clean(), &[broken], now).verdict,
            Verdict::Holds,
            "the flaw the claim exists to catch"
        );
    }

    #[test]
    fn each_feed_is_held_to_its_own_publishers_freshness_lifetime() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_797_789_607);
        let day = Duration::from_hours(24);
        let clean = || report(vec![image(3, &[], &[])]);
        // CISA's catalogue goes weeks without a release: twenty days old is
        // current, twenty-two is not.
        for (feed, current, frozen) in [
            ("cisa-kev", day * 20, day * 22),
            ("debian-security-tracker", day, day * 3),
            ("first-epss", day, day * 3),
            ("nvd-2002", day, day * 3),
            // Google pauses Chromium's Stable for weeks over the summer and
            // the year's end: 27 days without a release is current, 29 is
            // not (measurement 0479).
            ("google-chromium-releases", day * 27, day * 29),
        ] {
            let fresh = judged(&clean(), &[dated(feed, now, Some(now - current))], now);
            assert_eq!(fresh.verdict, Verdict::Holds, "{feed}");
            let old = judged(&clean(), &[dated(feed, now, Some(now - frozen))], now);
            assert_eq!(old.verdict, Verdict::Incomplete, "{feed}");
        }
        let kev = judged(
            &clean(),
            &[dated("cisa-kev", now, Some(now - day * 22))],
            now,
        );
        assert!(
            said(&kev)[0].contains(
                " by its dateReleased, 22 days before its publisher confirmed it \
                 2026-12-20T18:00:07Z: older than the 21 days CISA's catalogue is ever left"
            ),
            "{:?}",
            said(&kev)
        );
        let nvd = judged(
            &clean(),
            &[dated("nvd-2002", now, Some(now - day * 3))],
            now,
        );
        assert!(
            said(&nvd)[0].contains("by NVD's newest publication")
                && said(&nvd)[0].contains("the 2 days NVD is ever left unchanged"),
            "{:?}",
            said(&nvd)
        );
        // A moment ahead of the clock is no age at all.
        let ahead = judged(&clean(), &[dated("first-epss", now, Some(now + day))], now);
        assert_eq!(ahead.verdict, Verdict::Holds);
        // Each feed frozen is said, after the oldest confirmation.
        let both = judged(
            &clean(),
            &[
                dated("debian-security-tracker", now, Some(now - day * 3)),
                taken("cisa-kev", Some(now - day * 2)),
                dated("first-epss", now, Some(now - day * 4)),
            ],
            now,
        );
        let ids: Vec<String> = said(&both)
            .iter()
            .map(|text| {
                text.split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_owned()
            })
            .collect();
        assert_eq!(
            ids,
            ["cisa-kev", "debian-security-tracker's", "first-epss's"]
        );
        assert!(said(&both)[2].contains("FIRST's scoring is ever left"));
        let google = judged(
            &clean(),
            &[dated("google-chromium-releases", now, Some(now - day * 29))],
            now,
        );
        assert!(
            said(&google)[0].contains(
                "by the newest release it lists, 29 days before its publisher confirmed it \
                 2026-12-20T18:00:07Z: older than the 28 days Google's release dashboard is \
                 ever left"
            ),
            "{:?}",
            said(&google)
        );
    }

    #[test]
    fn a_cause_is_said_once_however_many_feeds_it_reaches() {
        let confirmed = SystemTime::UNIX_EPOCH + Duration::from_secs(1_797_789_607);
        let day = Duration::from_hours(24);
        let clean = || report(vec![image(3, &[], &[])]);
        // Current feeds taken again three days on, as `--feeds` takes a
        // report's: the report is old, said once -- nothing is frozen.
        let current: Vec<Taken> = [
            "debian-security-tracker",
            "osv-debian-13",
            "cisa-kev",
            "first-epss",
            "nvd-2004",
            "nvd-2005",
            "nvd-2026",
        ]
        .into_iter()
        .map(|feed| dated(feed, confirmed, Some(confirmed - Duration::from_hours(3))))
        .collect();
        let again = judged(&clean(), &current, confirmed + day * 3);
        assert_eq!(again.verdict, Verdict::Incomplete);
        assert_eq!(said(&again).len(), 1, "{:?}", said(&again));
        assert!(said(&again)[0].contains("was last confirmed current by its publisher"));
        // NVD's years, dated by one witness gone quiet: one warning for all.
        let years: Vec<Taken> = ["nvd-2004", "nvd-2005", "nvd-2026"]
            .into_iter()
            .map(|feed| dated(feed, confirmed, Some(confirmed - day * 3)))
            .collect();
        let quiet = judged(&clean(), &years, confirmed);
        assert_eq!(
            said(&quiet),
            [
                "feeds-out-of-date the content of NVD's 3 year feeds, nvd-2004 to nvd-2026, is of \
                 2026-12-17T18:00:07Z by NVD's newest publication, 3 days before its publisher \
                 confirmed it 2026-12-20T18:00:07Z: older than the 2 days NVD is ever left \
                 unchanged, it is frozen at its source -- the report is of what was known then"
            ]
        );
        // A year of no credible moment beside them is said apart, in its
        // own words.
        let mut mixed = years.clone();
        mixed.push(dated("nvd-2027", confirmed, None));
        let mixed = said(&judged(&clean(), &mixed, confirmed));
        assert_eq!(mixed.len(), 2, "{mixed:?}");
        assert!(
            mixed[0].starts_with(
                "feeds-out-of-date nvd-2027's content is of no credible moment by NVD's newest \
                 publication"
            ),
            "{mixed:?}"
        );
        assert!(mixed[1].contains("NVD's 3 year feeds, nvd-2004 to nvd-2026"));
        // And one year alone, by its name.
        let one = judged(&clean(), &years[..1], confirmed);
        assert!(
            said(&one)[0].starts_with("feeds-out-of-date nvd-2004's content is of "),
            "{:?}",
            said(&one)
        );
    }

    #[test]
    fn content_that_says_no_moment_it_is_of_holds_no_verdict() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_797_789_607);
        let clean = || report(vec![image(3, &[], &[])]);
        let undated = judged(
            &clean(),
            &[dated("debian-security-tracker", now, None)],
            now,
        );
        assert_eq!(undated.verdict, Verdict::Incomplete);
        assert_eq!(
            said(&undated),
            [
                "feeds-out-of-date debian-security-tracker's content is of no credible moment by \
                 its publisher's Last-Modified: how current it is cannot be told"
            ]
        );
        // Never fetched here: said once, as never fetched.
        let never = judged(&clean(), &[taken("osv-debian-13", None)], now);
        assert_eq!(never.warnings.len(), 1);
        assert!(said(&never)[0].contains("was never fetched here"));
    }
}
