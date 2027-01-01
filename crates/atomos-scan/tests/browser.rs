// SPDX-License-Identifier: Apache-2.0

//! How far an image's browser is behind its maker's newest release
//! (roadmap M4.257), from Google's listing to the software-advisory step's
//! finding: the listing as Google answered it, read by its one reader; an
//! image's bill holding Debian's Chromium; the fact in the report and the
//! step's finding with its numbers -- on the recorded state of 2026-12-22,
//! and through the scan's own fetch from a publisher on the loopback.

#[expect(
    dead_code,
    reason = "the feeds as they are published: this target changes none of them"
)]
mod common;

use std::collections::BTreeSet;
use std::time::SystemTime;

use atomos_catalogue::{Kind, Severity};
use atomos_intake::chromiumdash::{self, STABLE_LINUX};
use atomos_scan::browser::{self, CHROMIUM};
use atomos_scan::fetch::{Feeds, Releases, Taking};
use atomos_scan::level::{Level, Weighing};
use atomos_scan::matching::Subject;
use atomos_scan::report::{Assessed, Counts, Described, Image};
use atomos_scan::scanning::{self, Scanned};
use atomos_scan::step;
use atomos_scan::verdict::{self, Verdict};
use atomos_security_documents::evidence::Digest;
use jiff::civil::date;

use common::{fixture, keeper, published};

/// Debian's source package `chromium` at `version`, as an image's bill
/// holds it by its package `chromium`.
fn debian(version: &str) -> Subject {
    Subject {
        name: "chromium".to_owned(),
        version: version.to_owned(),
        upstream: None,
        binaries: BTreeSet::from(["chromium".to_owned()]),
        carried_by: BTreeSet::new(),
    }
}

/// Google's listing of Stable for Linux as recorded on 2026-12-28, the
/// state of 2026-12-22 (`data/feeds/make-fixtures.py`), read.
fn recorded() -> Vec<chromiumdash::Published> {
    chromiumdash::read(&fixture("chromium-releases.json"), STABLE_LINUX).expect("the listing")
}

/// The image `kiosk` holding the browser `lag` alone.
fn kiosk(lag: browser::Lag) -> Image {
    Image {
        bill_of_materials: "kiosk.cdx.json".to_owned(),
        image: Some(Described {
            name: "kiosk".to_owned(),
            sha256: None,
        }),
        release: Some("trixie".to_owned()),
        assessed: Assessed {
            source_packages: 1,
            crates: 0,
            go_modules: 0,
        },
        counts: Counts::default(),
        vulnerabilities: Vec::new(),
        maintenance: Vec::new(),
        unassessed: Vec::new(),
        supplied: Vec::new(),
        analysed: Vec::new(),
        browsers: vec![lag],
    }
}

/// Verifies: REQ-SCAN-148, REQ-SCAN-149. An image that carries Debian's
/// Chromium of Extended Stable, 156.0.8078.159, is said behind Google's Stable
/// for Linux, 159.0.8154.112 -- the state of 2026-12-22 (the brief;
/// withoutdebian finished.md §2) -- a warning held until acknowledged, with the
/// numbers. Technique: known answer on the recorded listing. Oracle: the
/// listing read by hand -- 120 releases, the newest 159.0.8154.112 of
/// 2026-12-17; the first above 156.0.8078.159 is 157.0.8103.38 of 2026-11-03,
/// 49 days before, due by the intake's week on 2026-11-10.
fn debian_s_chromium_of_2026_12_22_is_a_warning_three_milestones_behind_stable() {
    let listed = recorded();
    assert_eq!(listed.len(), 120);
    let lag = browser::lag(
        CHROMIUM,
        &debian("156.0.8078.159-1~deb13u1"),
        &listed,
        &[],
        date(2026, 12, 22),
    )
    .expect("assessed");
    let behind = lag.behind.as_ref().expect("behind");
    assert_eq!(
        (
            behind.since.version.as_str(),
            behind.days,
            behind.milestones,
            behind.releases,
            behind.level
        ),
        ("157.0.8103.38", 49, 3, 9, Level::Warning)
    );
    let raised = step::raised(&kiosk(lag), Weighing::UNKNOWN, &[]);
    assert_eq!(raised.len(), 1, "{raised:?}");
    let warning = &raised[0];
    assert_eq!(
        (
            warning.id(),
            warning.entry.kind,
            warning.subject.as_deref(),
            warning.severity
        ),
        (
            "browser-behind",
            Kind::Held,
            Some("chromium 156.0.8078.159-1~deb13u1"),
            Some(Weighing::UNKNOWN.weighed(Severity::High))
        )
    );
    assert_eq!(
        warning.text,
        "kiosk: Chromium 156.0.8078.159 is 3 milestones and 49 days behind the newest of \
         Google's Stable for Linux, 159.0.8154.112 of 2026-12-17: 157.0.8103.38 of 2026-11-03, \
         the first release it lacks, was due by the intake on 2026-11-10"
    );
    // The digest its page's acknowledgement names
    // (`docs/warnings/browser-behind.md`).
    assert_eq!(
        warning.digest().as_deref(),
        Some("d9950d3b2781f3371ec24e2e377dcf798ceb5d604ac7fc7940d21c6782158a7f")
    );
}

/// Verifies: REQ-SCAN-148, REQ-SCAN-149. An image at Google's newest Stable
/// release, within a day of it, yields nothing but the fact itself (the brief).
/// Technique: boundary -- the day it came out and the day after. Oracle: the
/// recorded listing's newest.
fn a_stable_build_within_a_day_of_its_release_says_nothing() {
    for day in [date(2026, 12, 17), date(2026, 12, 18)] {
        let lag = browser::lag(
            CHROMIUM,
            &debian("159.0.8154.112-1~deb13u1"),
            &recorded(),
            &[],
            day,
        )
        .expect("assessed");
        assert_eq!(lag.behind, None);
        assert_eq!(lag.newest.version, "159.0.8154.112");
        assert_eq!(step::raised(&kiosk(lag), Weighing::UNKNOWN, &[]), []);
    }
    // A day before the newest came out, the release before it is the
    // newest the listing could have said; with it, one release behind,
    // within the intake's week: a hint.
    let lag = browser::lag(
        CHROMIUM,
        &debian("159.0.8154.107-1~deb13u1"),
        &recorded(),
        &[],
        date(2026, 12, 18),
    )
    .expect("assessed");
    let raised = step::raised(&kiosk(lag), Weighing::UNKNOWN, &[]);
    assert_eq!(
        raised
            .iter()
            .map(|warning| (warning.id(), warning.entry.kind, warning.text.as_str()))
            .collect::<Vec<_>>(),
        [(
            "browser-release-pending",
            Kind::Information,
            "kiosk: Chromium 159.0.8154.107 lacks the newest of Google's Stable for Linux, \
             159.0.8154.112 of 2026-12-17, out 1 day: the intake takes it on 2026-12-24"
        )]
    );
}

/// Verifies: REQ-SCAN-149. An acknowledgement answers the facts it was given
/// for and lapses the day they change (evening item 3.4 (a)): the version held,
/// the milestone of the maker's newest, what makes a release due at once --
/// never the days, which grow every day, nor the maker's next release of the
/// same milestone, which comes about every week (the coordinator's ruling of
/// 2026-12-28, point 2). Technique: metamorphic -- the same image a week
/// later; a release of the newest milestone fewer; a milestone fewer; another
/// version held. Oracle: specification, the facts' definition.
fn an_acknowledgement_of_a_browser_behind_lapses_with_its_maker_s_next_milestone() {
    let digest = |version: &str, listed: &[chromiumdash::Published], day| {
        let lag = browser::lag(CHROMIUM, &debian(version), listed, &[], day).expect("assessed");
        step::raised(&kiosk(lag), Weighing::UNKNOWN, &[])[0]
            .digest()
            .expect("held for its facts")
    };
    let listed = recorded();
    let without = |left_out: &dyn Fn(&str) -> bool| -> Vec<chromiumdash::Published> {
        listed
            .iter()
            .filter(|one| !left_out(&one.version.to_string()))
            .cloned()
            .collect()
    };
    let before = digest("156.0.8078.159-1~deb13u1", &listed, date(2026, 12, 22));
    assert_eq!(
        digest("156.0.8078.159-1~deb13u1", &listed, date(2026, 12, 29)),
        before,
        "a week on: the same facts"
    );
    assert_eq!(
        digest(
            "156.0.8078.159-1~deb13u1",
            &without(&|version| version == "159.0.8154.112"),
            date(2026, 12, 22)
        ),
        before,
        "another newest of the same milestone: the same facts"
    );
    assert_ne!(
        digest(
            "156.0.8078.159-1~deb13u1",
            &without(&|version| version.starts_with("159.")),
            date(2026, 12, 22)
        ),
        before,
        "another newest milestone"
    );
    assert_ne!(
        digest("156.0.8078.183-1~deb13u1", &listed, date(2026, 12, 22)),
        before,
        "another version held"
    );
}

/// Verifies: REQ-SCAN-150, REQ-SCAN-148. The step takes Google's listing where
/// an image holds a browser -- fetched, kept under its digest and named in the
/// report as every feed is, dated by its newest release (decision 0147) -- and
/// the report carries the fact, which the step raises; a scan of images without
/// a browser names no listing. Technique: end to end through the keeper,
/// against the recorded listing as the test publisher serves it, its days moved
/// to end the day before. Oracle: the recorded listing's own distances --
/// 157.0.8103.38 came out 44 days before 159.0.8154.112.
fn an_image_holding_chromium_is_held_to_google_s_releases_through_the_scan_s_fetch() {
    let directory = tempfile::tempdir().expect("a directory");
    let published = published();
    let keeper = keeper(directory.path(), &published);
    let bill = br#"{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": {"type": "operating-system", "bom-ref": "image",
                                   "name": "kiosk"}},
        "components": [{"type": "application", "bom-ref": "package-chromium",
            "name": "chromium", "version": "156.0.8078.159-1~deb13u1",
            "purl": "pkg:deb/debian/chromium@156.0.8078.159-1~deb13u1?arch=amd64&distro=trixie",
            "pedigree": {"ancestors": [{"type": "library", "name": "chromium",
                "version": "156.0.8078.159-1~deb13u1",
                "purl": "pkg:deb/debian/chromium@156.0.8078.159-1~deb13u1?arch=source&distro=trixie",
                "properties": [{"name": "atomos:relation", "value": "source"}]}]}}]}"#;
    // Both bills are read as atomos's, as their builds' records beside them
    // name them (roadmap M4.105): a third party's loses the relation to its
    // source package that tells Debian's Chromium.
    let scanned = vec![
        Scanned::read("kiosk.cdx.json", bill, &BTreeSet::from([Digest::of(bill)])).expect("a bill"),
    ];
    assert!(scanning::holds_a_browser(&scanned));
    let gw_bill = fixture("gw.cdx.json");
    let gw = Scanned::read(
        "gw.cdx.json",
        &gw_bill,
        &BTreeSet::from([Digest::of(&gw_bill)]),
    )
    .expect("a bill");
    assert!(!scanning::holds_a_browser(std::slice::from_ref(&gw)));
    let feeds = keeper
        .feeds(
            &scanning::ecosystem(&scanned),
            &scanning::packages(&scanned),
            &scanning::crates(&scanned),
            &scanning::modules(&scanned),
            &Taking::Live,
        )
        .expect("the feeds");
    let releases = keeper.releases(&Taking::Live).expect("Google's releases");
    assert_eq!(releases.taken.kept.feed, "google-chromium-releases");
    assert_eq!(releases.listed.len(), 120);
    let found = scanning::matched(&scanned, &feeds);
    let report = scanning::reported(
        &scanned,
        found,
        (&std::collections::BTreeMap::new(), &[]),
        &feeds,
        Some(&releases),
    );
    assert!(
        report
            .feeds
            .iter()
            .any(|kept| kept.feed == "google-chromium-releases"),
        "named in the report"
    );
    let lag = &report.images[0].browsers[0];
    let behind = lag.behind.as_ref().expect("behind");
    let of: jiff::civil::Date = lag.of.parse().expect("a day");
    let since: jiff::civil::Date = behind.since.day.parse().expect("a day");
    let newest: jiff::civil::Date = lag.newest.day.parse().expect("a day");
    assert_eq!(
        (
            behind.since.version.as_str(),
            (newest - since).get_days(),
            i64::from((of - since).get_days()),
            behind.milestones
        ),
        ("157.0.8103.38", 44, behind.days, 3)
    );
    let taken: Vec<_> = feeds
        .taken
        .iter()
        .cloned()
        .chain([releases.taken.clone()])
        .collect();
    let stepped: Vec<_> = step::raised(&report.images[0], Weighing::UNKNOWN, &[])
        .into_iter()
        .map(|warning| atomos_config::warnings::Said {
            warning,
            because: None,
            lapsed: None,
        })
        .collect();
    assert_eq!(stepped[0].warning.id(), "browser-behind");
    // Current by its content, and the image held back by its browser.
    let judged = verdict::judged(&report, &taken, SystemTime::now(), &stepped);
    assert_eq!(judged.verdict, Verdict::Withheld, "{:?}", judged.warnings);
    // Taken again as the report names it: the same fact.
    let pinned = Taking::Pinned(report.feeds.clone());
    let again = keeper.releases(&pinned).expect("taken again");
    assert_eq!(again.listed, releases.listed);
    what_holds_no_fact_is_not_assessed(&scanned, &feeds, &releases);
}

/// An image holding a browser is not assessed where its fact cannot be
/// said: no releases taken, the listing's day unsaid, or a version Google's
/// releases are not ordered by.
fn what_holds_no_fact_is_not_assessed(scanned: &[Scanned], feeds: &Feeds, releases: &Releases) {
    // An image holding a browser with no releases taken: not assessed.
    let unheld = scanning::reported(
        scanned,
        vec![atomos_scan::finding::Findings::default()],
        (&std::collections::BTreeMap::new(), &[]),
        feeds,
        None,
    );
    assert_eq!(unheld.images[0].browsers, []);
    assert_eq!(
        unheld.images[0].unassessed[0].why,
        "a browser whose maker's releases it is held to: its maker's releases were not taken"
    );
    // Its listing's day unsaid -- a report's word that is no moment.
    let mut undated = releases.clone();
    "yesterday".clone_into(&mut undated.taken.kept.fetched);
    let unsaid = scanning::reported(
        scanned,
        vec![atomos_scan::finding::Findings::default()],
        (&std::collections::BTreeMap::new(), &[]),
        feeds,
        Some(&undated),
    );
    assert!(
        unsaid.images[0].unassessed[0]
            .why
            .ends_with("the day its listing was fetched is unsaid"),
        "{:?}",
        unsaid.images[0].unassessed
    );
    // And one whose version orders nowhere.
    let mut unordered = scanned.to_vec();
    "latest".clone_into(&mut unordered[0].subjects.subjects[0].version);
    let unordered = scanning::reported(
        &unordered,
        vec![atomos_scan::finding::Findings::default()],
        (&std::collections::BTreeMap::new(), &[]),
        feeds,
        Some(releases),
    );
    assert_eq!(unordered.images[0].browsers, []);
    assert_eq!(unordered.images[0].unassessed.len(), 1);
}

fn main() -> std::process::ExitCode {
    common::main(|| {
        vec![
            common::trial(
                "debian_s_chromium_of_2026_12_22_is_a_warning_three_milestones_behind_stable",
                debian_s_chromium_of_2026_12_22_is_a_warning_three_milestones_behind_stable,
            ),
            common::trial(
                "a_stable_build_within_a_day_of_its_release_says_nothing",
                a_stable_build_within_a_day_of_its_release_says_nothing,
            ),
            common::trial(
                "an_acknowledgement_of_a_browser_behind_lapses_with_its_maker_s_next_milestone",
                an_acknowledgement_of_a_browser_behind_lapses_with_its_maker_s_next_milestone,
            ),
            common::trial(
                "an_image_holding_chromium_is_held_to_google_s_releases_through_the_scan_s_fetch",
                an_image_holding_chromium_is_held_to_google_s_releases_through_the_scan_s_fetch,
            ),
        ]
    })
}
