// SPDX-License-Identifier: Apache-2.0

//! A scan of an image's bill of materials against the feeds, from the bill
//! to the report, in the steps `atomos scan` takes: the fixtures' image
//! `gw` ([`common::fixtures`]), whose packages the feeds say a vulnerability
//! of each kind of.

#[expect(
    dead_code,
    reason = "the feeds as they are published: this target changes none of them"
)]
mod common;

use std::collections::BTreeSet;
use std::time::{Duration, SystemTime};

use atomos_scan::feeds::kev::Exploited;
use atomos_scan::fetch::{Taken, Taking};
use atomos_scan::finding::Vulnerability;
use atomos_scan::report::{self, Report};
use atomos_scan::scanning::{self, ECOSYSTEM, Error, Scanned};
use atomos_scan::verdict::{self, Verdict};
use atomos_testkit::published::Published;

use common::{fixture, fixtures, keeper, published};

/// The report of the scan of `bills` -- each named and read -- against the
/// fixtures' feeds, kept in `directory`, taken as `taking` says; and every
/// feed as it was taken.
fn scanned(
    directory: &std::path::Path,
    bills: &[(&str, Vec<u8>)],
    taking: &Taking,
) -> (Report, Vec<Taken>) {
    let published = published();
    let keeper = keeper(directory, &published);
    let scanned: Vec<Scanned> = bills
        .iter()
        .map(|(named, bill)| Scanned::read(named, bill).expect("a bill"))
        .collect();
    let feeds = keeper
        .feeds(
            &scanning::ecosystem(&scanned),
            &scanning::packages(&scanned),
            taking,
        )
        .expect("the feeds");
    let found = scanning::matched(&scanned, &feeds);
    let (wanted, years) = scanning::wanted(&found);
    let (assessments, assessing) = keeper
        .assessments(&wanted, &years, taking)
        .expect("the assessments");
    let report = scanning::reported(&scanned, found, (&assessments, &assessing), &feeds);
    let taken = feeds.taken.into_iter().chain(assessing).collect();
    (report, taken)
}

/// Each finding as a line: its name, package, severity, status, the
/// version that fixes it, and whether it fails the scan.
fn found(vulnerabilities: &[Vulnerability]) -> Vec<String> {
    vulnerabilities
        .iter()
        .map(|vulnerability| {
            format!(
                "{} {} {} {} {}{}",
                vulnerability.id,
                vulnerability.package.name,
                vulnerability.severity.word(),
                vulnerability.status.word(),
                vulnerability.fixed.as_deref().unwrap_or("-"),
                if vulnerability.blocking() {
                    " blocking"
                } else {
                    ""
                }
            )
        })
        .collect()
}

/// The report of the fixtures' image `gw`, with every feed fetched into
/// `directory`.
fn of_gw(directory: &std::path::Path, taking: &Taking) -> Report {
    gw_taken(directory, taking).0
}

/// [`of_gw`], and every feed as it was taken.
fn gw_taken(directory: &std::path::Path, taking: &Taking) -> (Report, Vec<Taken>) {
    scanned(
        directory,
        &[("gw.cdx.json", fixture("gw.cdx.json"))],
        taking,
    )
}

#[test]
fn an_images_vulnerabilities_are_found_judged_and_ordered_as_the_feeds_say() {
    let directory = tempfile::tempdir().expect("a directory");
    let (report, taken) = gw_taken(directory.path(), &Taking::Live);
    let feeds: Vec<&str> = report.feeds.iter().map(|kept| kept.feed.as_str()).collect();
    assert_eq!(
        feeds.join(" "),
        "debian-security-tracker osv-debian-13 cisa-kev first-epss nvd-2008 nvd-2024 nvd-2026"
    );
    assert_eq!(report.images.len(), 1);
    let image = &report.images[0];
    let described = image.image.as_ref().expect("the image");
    assert_eq!(described.name, "gw");
    assert_eq!(image.release.as_deref(), Some("trixie"));
    assert_eq!(
        found(&image.vulnerabilities),
        [
            "CVE-2026-2 openssl critical unfixed - blocking",
            "CVE-2024-6387 openssh high fixable 1:9.7p1-7 blocking",
            "CVE-2026-3 linux medium fixable 6.12.58-1",
            "CVE-2026-5 golang-1.24 medium fixable 1.24.6-1",
            "CVE-2026-6 zfs-linux medium fixable 2.4.6",
            "CVE-2008-3844 openssh negligible unfixed -",
            "CVE-2026-4 busybox unknown fixable 1:1.37.0-7",
        ],
        "most severe first; fixed at exactly the version held, or never in trixie, not there; \
         Debian's advisory and OSV's record of the tracker's not again; high and exploited in \
         the wild holding back; OpenZFS, which atomos built, as Debian's zfs-linux, fixed in \
         its next release; Debian 12's fix of CVE-2026-8 and its advisory of openssl not read \
         as trixie's"
    );
    assert_eq!(image.counts.blocking, 2);
    assert_eq!(report.blocking(), 2);
    assert_eq!(image.unassessed, []);
    assert_eq!(
        image.assessed, 9,
        "source packages, built-using, linked in, and the upstream atomos built"
    );
    let judged = verdict::judged(&report, &taken, std::time::SystemTime::now());
    assert_eq!(
        (judged.verdict, judged.warnings.len()),
        (Verdict::Vulnerable, 0)
    );
}

#[test]
fn a_finding_carries_what_every_feed_says_of_it() {
    let directory = tempfile::tempdir().expect("a directory");
    let report = of_gw(directory.path(), &Taking::Live);
    let image = &report.images[0];
    let regression = &image.vulnerabilities[1];
    assert_eq!(
        regression.exploited,
        Some(Exploited {
            added: "2026-11-02".to_owned(),
            due: Some("2026-11-23".to_owned()),
            ransomware: false,
        })
    );
    assert_eq!(
        regression.epss.map(|likelihood| likelihood.probability),
        Some(43_180)
    );
    assert_eq!(
        regression.sources,
        BTreeSet::from([
            "debian-security-tracker".to_owned(),
            "osv-debian-13".to_owned()
        ]),
        "the tracker's assessment, OSV's beside it"
    );
    assert_eq!(
        regression.aliases,
        BTreeSet::from(["DEBIAN-CVE-2024-6387".to_owned(), "DSA-5724-1".to_owned()])
    );
    assert_eq!(
        regression.package.binaries,
        BTreeSet::from(["openssh-client".to_owned(), "openssh-server".to_owned()])
    );
    let cvss = regression.cvss.as_ref().expect("a CVSS assessment");
    assert_eq!((cvss.version.as_str(), cvss.score), ("3.1", 81));
    let kernel = &image.vulnerabilities[2];
    assert_eq!(
        kernel.package.carried_by,
        BTreeSet::from(["linux-image-6.12.57+deb13-amd64".to_owned()]),
        "the signed kernel carries linux built in"
    );
    assert_eq!(
        kernel.cvss.as_ref().map(|cvss| cvss.version.as_str()),
        Some("4.0")
    );
    let go = &image.vulnerabilities[3];
    assert_eq!(
        go.package.carried_by,
        BTreeSet::from(["containerd".to_owned()]),
        "linked into containerd statically"
    );
    let openzfs = &image.vulnerabilities[4];
    assert_eq!(
        (
            openzfs.package.upstream.as_deref(),
            openzfs.package.version.as_str()
        ),
        (Some("OpenZFS"), "2.4.5"),
        "the release atomos built it from"
    );
    assert_eq!(
        openzfs.package.binaries,
        BTreeSet::from(["atomos-openzfs".to_owned()])
    );
    let osv_alone = &image.vulnerabilities[6];
    assert_eq!(
        osv_alone.sources,
        BTreeSet::from(["osv-debian-13".to_owned()])
    );
    assert_eq!(
        osv_alone.description,
        "busybox's wget follows a redirect to a file."
    );

    // The report names its feeds by their digests: a scan pinned to them
    // makes the same report, exactly -- and holds its verdict, the feeds
    // confirmed current here within the day.
    let pinned = report::read(report.json(&[]).as_bytes()).expect("its feeds");
    let (again, taken) = gw_taken(directory.path(), &Taking::Pinned(pinned));
    assert_eq!(again, report);
    assert_eq!(again.json(&[]), report.json(&[]));
    let judged = verdict::judged(&again, &taken, std::time::SystemTime::now());
    assert_eq!(judged.verdict, Verdict::Vulnerable);
    // A day on, the same reproduction holds no verdict on today; the
    // findings that hold the image back still do.
    let later = std::time::SystemTime::now() + verdict::AGE * 2;
    let judged = verdict::judged(&again, &taken, later);
    assert_eq!(judged.verdict, Verdict::Vulnerable);
    // One warning of the cause, the report's age -- not one a feed that its
    // content is older than its publisher leaves it: nothing is frozen.
    let feeds: Vec<&str> = judged
        .warnings
        .iter()
        .filter(|warning| warning.id() == "feeds-out-of-date")
        .map(|warning| warning.text.as_str())
        .collect();
    assert_eq!(feeds.len(), 1, "{feeds:?}");
    assert!(
        feeds[0].contains("was last confirmed current by its publisher"),
        "{feeds:?}"
    );
}

/// The claim `scan:feed_content_age`, end to end: publishers that went on
/// serving what they last wrote on 2024-10-04 -- as OSV served its archive
/// of Debian 13 -- fetched now, and found unchanged a moment later, hold
/// the scan of an image without a finding to no verdict, each feed said.
#[test]
fn feeds_frozen_at_their_source_hold_no_verdict_however_recently_fetched() {
    let directory = tempfile::tempdir().expect("a directory");
    let frozen_since = SystemTime::UNIX_EPOCH + Duration::from_secs(1_728_057_204);
    let published = Published::feeds_at(&fixtures(), frozen_since);
    let keeper = keeper(directory.path(), &published);
    // zlib alone: its one issue never in trixie, nothing found.
    let zlib = BTreeSet::from(["zlib".to_owned()]);
    let bill = Scanned::read("gw.cdx.json", &fixture("gw.cdx.json")).expect("a bill");
    for fetch in ["fetched", "found unchanged"] {
        let feeds = keeper
            .feeds(ECOSYSTEM, &zlib, &Taking::Live)
            .expect("the feeds");
        let (assessments, assessing) = keeper
            .assessments(&BTreeSet::new(), &BTreeSet::from([2024]), &Taking::Live)
            .expect("NVD's feed");
        let mut report = scanning::reported(
            std::slice::from_ref(&bill),
            vec![Vec::new()],
            (&assessments, &assessing),
            &feeds,
        );
        report.images[0].unassessed.clear();
        let taken: Vec<Taken> = feeds.taken.into_iter().chain(assessing).collect();
        assert!(
            taken
                .iter()
                .all(|took| took.current == (fetch == "found unchanged")),
            "{fetch}: as said"
        );
        assert!(
            taken
                .iter()
                .all(|took| took.confirmed.is_some_and(|at| at > frozen_since)),
            "{fetch}: confirmed current now"
        );
        let judged = verdict::judged(&report, &taken, SystemTime::now());
        assert_eq!(judged.verdict, Verdict::Incomplete, "{fetch}");
        let frozen: Vec<&str> = judged
            .warnings
            .iter()
            .map(|warning| {
                assert_eq!(warning.id(), "feeds-out-of-date");
                warning.text.split('\'').next().unwrap_or_default()
            })
            .collect();
        assert_eq!(
            frozen,
            [
                "debian-security-tracker",
                "osv-debian-13",
                "cisa-kev",
                "first-epss",
                "nvd-2024"
            ],
            "{fetch}"
        );
        assert!(
            judged.warnings.iter().all(|warning| warning
                .text
                .contains("is ever left unchanged, it is frozen at its source")),
            "{fetch}: {:?}",
            judged.warnings
        );
        // The breaker: the same feeds aged by the fetch alone -- each of the
        // moment it was confirmed -- hold a verdict, the frozen source
        // unseen.
        let by_the_fetch: Vec<Taken> = taken
            .into_iter()
            .map(|mut took| {
                took.dated = took.confirmed;
                took
            })
            .collect();
        let unseen = verdict::judged(&report, &by_the_fetch, SystemTime::now());
        assert_eq!(
            (unseen.verdict, unseen.warnings.len()),
            (Verdict::Holds, 0),
            "{fetch}"
        );
    }
    // The same publishers, current: a verdict.
    let current = Published::feeds(&fixtures());
    let fresh = common::keeper(directory.path(), &current)
        .feeds(ECOSYSTEM, &zlib, &Taking::Live)
        .expect("the feeds, current");
    let report = scanning::reported(
        std::slice::from_ref(&bill),
        vec![Vec::new()],
        (&std::collections::BTreeMap::new(), &[]),
        &fresh,
    );
    let mut report = report;
    report.images[0].unassessed.clear();
    let judged = verdict::judged(&report, &fresh.taken, SystemTime::now());
    assert_eq!((judged.verdict, judged.warnings.len()), (Verdict::Holds, 0));
}

#[test]
fn a_bill_without_debian_packages_is_scanned_for_nothing_and_one_that_cannot_be_is_said() {
    let directory = tempfile::tempdir().expect("a directory");
    let crates = b"{\"bomFormat\": \"CycloneDX\", \"components\": [{\"type\": \"library\", \
                   \"name\": \"a-crate\", \"purl\": \"pkg:cargo/a-crate@1\"}]}"
        .to_vec();
    let (report, taken) = scanned(
        directory.path(),
        &[("crates.cdx.json", crates)],
        &Taking::Live,
    );
    let image = &report.images[0];
    assert_eq!(image.release, None);
    assert_eq!(image.vulnerabilities, []);
    assert_eq!(image.unassessed.len(), 1);
    assert_eq!(report.feeds.len(), 4, "no NVD year wanted");
    let judged = verdict::judged(&report, &taken, std::time::SystemTime::now());
    assert_eq!(
        judged.verdict,
        Verdict::Incomplete,
        "nothing assessed is no pass"
    );
    assert_eq!(scanning::ecosystem(&[]), ECOSYSTEM);

    let refused = Scanned::read("x.json", b"[]").expect_err("no bill");
    assert!(matches!(refused, Error::Bill { .. }), "{refused:?}");
    assert_eq!(
        refused.to_string(),
        "x.json is no bill of materials a scan reads"
    );
    let bookworm = String::from_utf8(fixture("gw.cdx.json"))
        .expect("text")
        .replace("distro=trixie", "distro=bookworm");
    let refused = Scanned::read("old.cdx.json", bookworm.as_bytes()).expect_err("bookworm");
    assert!(matches!(refused, Error::Matching { .. }), "{refused:?}");
    assert_eq!(refused.to_string(), "old.cdx.json cannot be scanned");
}
