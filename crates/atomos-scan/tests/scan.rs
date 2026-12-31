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

use atomos_config::warnings::Said;
use atomos_scan::feeds::kev::Exploited;
use atomos_scan::fetch::{Taken, Taking};
use atomos_scan::finding::{Advisory, Cvss, Findings, Rating, Vulnerability};
use atomos_scan::level::Weighing;
use atomos_scan::matching::Reason;
use atomos_scan::report::{self, Assessed, Report};
use atomos_scan::scanning::{self, ECOSYSTEM, Error, Scanned};
use atomos_scan::step;
use atomos_scan::verdict::{self, Verdict};
use atomos_testkit::published::Published;

use common::{fixture, fixtures, keeper, published};

/// The bill `bill`, named `named`, read as the scan reads the bill of an
/// image whose build's record beside it names its digest: as atomos's
/// (roadmap M4.105).
fn as_built(named: &str, bill: &[u8]) -> Result<Scanned, Error> {
    Scanned::read(
        named,
        bill,
        &BTreeSet::from([atomos_security_documents::evidence::Digest::of(bill)]),
    )
}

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
        .map(|(named, bill)| as_built(named, bill).expect("a bill"))
        .collect();
    let feeds = keeper
        .feeds(
            &scanning::ecosystem(&scanned),
            &scanning::packages(&scanned),
            &scanning::crates(&scanned),
            &scanning::modules(&scanned),
            taking,
        )
        .expect("the feeds");
    let found = scanning::matched(&scanned, &feeds);
    let (wanted, years) = scanning::wanted(&found);
    let (assessments, assessing) = keeper
        .assessments(&wanted, &years, taking)
        .expect("the assessments");
    let releases = scanning::holds_a_browser(&scanned)
        .then(|| keeper.releases(taking).expect("Google's releases"));
    let report = scanning::reported(
        &scanned,
        found,
        (&assessments, &assessing),
        &feeds,
        releases.as_ref(),
    );
    let taken = feeds
        .taken
        .into_iter()
        .chain(assessing)
        .chain(releases.map(|releases| releases.taken))
        .collect();
    (report, taken)
}

/// Each finding as a line: its name, package, rating, status, the version
/// that fixes it, and whether it is urgent, which fails the scan.
fn found(vulnerabilities: &[Vulnerability]) -> Vec<String> {
    vulnerabilities
        .iter()
        .map(|vulnerability| {
            format!(
                "{} {} {} {} {}{}",
                vulnerability.id,
                vulnerability.package.name,
                vulnerability.rating.word(),
                vulnerability.status.word(),
                vulnerability.fixed.as_deref().unwrap_or("-"),
                if vulnerability.urgent() {
                    " urgent"
                } else {
                    ""
                }
            )
        })
        .collect()
}

/// The finding of `vulnerabilities` named `id`: the order a report lists
/// them in is held to once, by the test of it.
fn named<'a>(vulnerabilities: &'a [Vulnerability], id: &str) -> &'a Vulnerability {
    vulnerabilities
        .iter()
        .find(|vulnerability| vulnerability.id == id)
        .unwrap_or_else(|| panic!("{id} is found"))
}

/// What the software-advisory step says of every image of `report`, no
/// machine named: each finding weighed as on the most exposed machine, and
/// none acknowledged.
fn stepped(report: &Report) -> Vec<Said> {
    report
        .images
        .iter()
        .flat_map(|image| step::raised(image, Weighing::UNKNOWN, &[]))
        .map(|warning| Said {
            warning,
            because: None,
            lapsed: None,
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
        "debian-security-tracker osv-debian-13 osv-crates.io osv-go cisa-kev first-epss \
         nvd-2008 nvd-2024 nvd-2026"
    );
    assert_eq!(report.images.len(), 1);
    let image = &report.images[0];
    let described = image.image.as_ref().expect("the image");
    assert_eq!(described.name, "gw");
    assert_eq!(image.release.as_deref(), Some("trixie"));
    assert_eq!(
        found(&image.vulnerabilities),
        [
            "CVE-2026-2 openssl critical unfixed - urgent",
            "CVE-2024-6387 openssh high fixable 1:9.7p1-7 urgent",
            "CVE-2026-3 linux medium fixable 6.12.58-1",
            "CVE-2026-4 dbus unknown fixable 1.16.2-3",
            "CVE-2026-5 golang-1.24 medium fixable 1.24.6-1",
            "CVE-2026-6 zfs-linux medium fixable 2.4.6",
            "CVE-2008-3844 openssh negligible unfixed -",
            "RUSTSEC-2024-0393 cggmp21 low fixable 0.4.0",
        ],
        "of the greatest severity first, an unknown rating among the medium and a negligible \
         among the low, the more likely exploited first among one; a CVSS 2.0 score of 9.3 \
         Debian holds unimportant not urgent (Q-567); fixed at exactly the version held, or \
         never in trixie, not there; Debian's advisory and OSV's record of the tracker's not again; high and exploited in \
         the wild holding back; OpenZFS, which atomos built, as Debian's zfs-linux, fixed in \
         its next release; Debian 12's fix of CVE-2026-8 and its advisory of openssl not read \
         as trixie's; a crate RustSec and GitHub both name once, rated by GitHub, smallvec past \
         its fix and lzw merely unmaintained no finding"
    );
    assert_eq!(image.counts.urgent, 2);
    assert_eq!(image.unassessed, []);
    assert_eq!(
        image.assessed,
        Assessed {
            source_packages: 9,
            crates: 3,
            go_modules: 0
        },
        "source packages, built-using, linked in, and the upstream atomos built; the crates \
         the programs are built from, not the procedural macro's"
    );
    // One finding of the step for one root cause (Q-617, the review's
    // finding 1): each urgent vulnerability its own, every other warning of
    // a package at the version held one finding of that package, the hints
    // one for the image, and the unmaintained crate its own.
    let raised: Vec<String> = stepped(&report)
        .into_iter()
        .map(|said| {
            format!(
                "{} {}",
                said.warning.id(),
                said.warning.subject.as_deref().unwrap_or("-")
            )
        })
        .collect();
    assert_eq!(
        raised,
        [
            "known-vulnerability CVE-2026-2 openssl 3.5.1-1",
            "known-vulnerability CVE-2024-6387 openssh 1:9.2p1-2",
            "vulnerable-package linux 6.12.57-1",
            "vulnerable-package dbus 1.16.2-2",
            "vulnerable-package golang-1.24 1.24.4-1",
            "vulnerable-package zfs-linux 2.4.5",
            "vulnerable-package cggmp21 0.3.0",
            "vulnerabilities-of-little-weight -",
            "component-unmaintained -",
        ],
        "nine findings of the fixtures' eight vulnerabilities and one unmaintained crate"
    );
    let judged = verdict::judged(
        &report,
        &taken,
        std::time::SystemTime::now(),
        &stepped(&report),
    );
    assert_eq!(
        (judged.verdict, judged.warnings.len()),
        (Verdict::Withheld, 0)
    );
    // Not urgent, and why: the distribution's word on its build (the
    // coordinator's ruling of 2026-12-23 on review finding 2).
    assert_eq!(
        named(&image.vulnerabilities, "CVE-2008-3844")
            .exception()
            .as_deref(),
        Some("a CVSS score of 9.3, and not urgent: Debian holds it unimportant for its build")
    );
    assert_eq!(
        named(&image.vulnerabilities, "CVE-2024-6387").exception(),
        None,
        "urgent: nothing outweighs its listing"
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
    let kernel = named(&image.vulnerabilities, "CVE-2026-3");
    assert_eq!(
        kernel.package.carried_by,
        BTreeSet::from(["linux-image-6.12.57+deb13-amd64".to_owned()]),
        "the signed kernel carries linux built in"
    );
    assert_eq!(
        kernel.cvss.as_ref().map(|cvss| cvss.version.as_str()),
        Some("4.0")
    );
    let go = named(&image.vulnerabilities, "CVE-2026-5");
    assert_eq!(
        go.package.carried_by,
        BTreeSet::from(["containerd".to_owned()]),
        "linked into containerd statically"
    );
    let openzfs = named(&image.vulnerabilities, "CVE-2026-6");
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
    let osv_alone = named(&image.vulnerabilities, "CVE-2026-4");
    assert_eq!(
        osv_alone.sources,
        BTreeSet::from(["osv-debian-13".to_owned()])
    );
    assert_eq!(
        osv_alone.description,
        "dbus-daemon lets one connection hold another's file descriptors."
    );

    // The report names its feeds by their digests: a scan pinned to them
    // makes the same report, exactly -- and holds its verdict, the feeds
    // confirmed current here within the day.
    let written = report.json(&[]).expect("written");
    let pinned = report::read(written.as_bytes()).expect("its feeds");
    let (again, taken) = gw_taken(directory.path(), &Taking::Pinned(pinned));
    assert_eq!(again, report);
    assert_eq!(again.json(&[]).expect("written"), written);
    let judged = verdict::judged(
        &again,
        &taken,
        std::time::SystemTime::now(),
        &stepped(&again),
    );
    assert_eq!(judged.verdict, Verdict::Withheld);
    // A day on, the same reproduction holds no verdict on today; the
    // findings that hold the image back still do.
    let later = std::time::SystemTime::now() + verdict::AGE * 2;
    let judged = verdict::judged(&again, &taken, later, &stepped(&again));
    assert_eq!(judged.verdict, Verdict::Withheld);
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

#[test]
fn a_crates_finding_names_the_programs_built_from_it_its_names_and_its_rating() {
    // Requirement: a crate's vulnerability is reported as one finding of
    // the programs built from it (M4.117). Technique: the fixtures' image,
    // whose two programs are built from cggmp21 0.3.0. Oracle: RustSec's
    // and GitHub's records of RUSTSEC-2024-0393, read by hand.
    let directory = tempfile::tempdir().expect("a directory");
    let report = of_gw(directory.path(), &Taking::Live);
    let image = &report.images[0];
    let advised = named(&image.vulnerabilities, "RUSTSEC-2024-0393");
    assert_eq!(
        (
            advised.package.ecosystem.as_str(),
            advised.package.version.as_str()
        ),
        ("crates.io", "0.3.0")
    );
    assert_eq!(
        advised.package.carried_by,
        BTreeSet::from(["atomos-init".to_owned(), "atomos-pools".to_owned()]),
        "one crate, built into two programs"
    );
    assert_eq!(
        advised.aliases,
        BTreeSet::from(["GHSA-rm66-9gh4-4gp8".to_owned()])
    );
    assert_eq!(
        advised.sources,
        BTreeSet::from(["osv-crates.io".to_owned()])
    );
    assert_eq!(
        advised.advisory,
        Some(Advisory {
            cvss: Some(Cvss {
                version: "4.0".to_owned(),
                vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N/E:U"
                    .to_owned(),
                score: 27,
                source: "GHSA-rm66-9gh4-4gp8".to_owned(),
                primary: false,
            }),
            rating: Some(Rating::Low),
            malicious: false,
            unsound: false
        }),
        "GitHub's assessment and rating of its record of the same"
    );
    assert_eq!(
        advised.description,
        "cggmp21 vulnerable to ambiguous challenge derivation"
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
    let none = BTreeSet::new();
    let bill = as_built("gw.cdx.json", &fixture("gw.cdx.json")).expect("a bill");
    for fetch in ["fetched", "found unchanged"] {
        let feeds = keeper
            .feeds(ECOSYSTEM, &zlib, &none, &none, &Taking::Live)
            .expect("the feeds");
        let (assessments, assessing) = keeper
            .assessments(&BTreeSet::new(), &BTreeSet::from([2024]), &Taking::Live)
            .expect("NVD's feed");
        let mut report = scanning::reported(
            std::slice::from_ref(&bill),
            vec![Findings::default()],
            (&assessments, &assessing),
            &feeds,
            None,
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
        let judged = verdict::judged(&report, &taken, SystemTime::now(), &[]);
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
                "osv-crates.io",
                "osv-go",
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
        let unseen = verdict::judged(&report, &by_the_fetch, SystemTime::now(), &[]);
        assert_eq!(
            (unseen.verdict, unseen.warnings.len()),
            (Verdict::Holds, 0),
            "{fetch}"
        );
    }
    // The same publishers, current: a verdict.
    let current = Published::feeds(&fixtures());
    let fresh = common::keeper(directory.path(), &current)
        .feeds(ECOSYSTEM, &zlib, &none, &none, &Taking::Live)
        .expect("the feeds, current");
    let report = scanning::reported(
        std::slice::from_ref(&bill),
        vec![Findings::default()],
        (&std::collections::BTreeMap::new(), &[]),
        &fresh,
        None,
    );
    let mut report = report;
    report.images[0].unassessed.clear();
    let judged = verdict::judged(&report, &fresh.taken, SystemTime::now(), &[]);
    assert_eq!((judged.verdict, judged.warnings.len()), (Verdict::Holds, 0));
}

#[test]
fn a_bill_of_crates_alone_is_assessed_to_a_verdict_but_a_crate_of_another_registry() {
    // Requirement: an image of crates scans to a verdict (M4.117), what
    // no feed covers still none (decision 0075). Technique: two bills of
    // crates alone, one with a crate of another registry. Oracle: OSV's
    // fixtures name neither crate.
    let directory = tempfile::tempdir().expect("a directory");
    let crate_of = |purl: &str| {
        format!(
            "{{\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.7\", \"components\": [{{\"type\": \"application\", \
             \"name\": \"tool\", \"components\": [{{\"type\": \"library\", \
             \"name\": \"a-crate\", \"purl\": \"pkg:cargo/a-crate@1\"}}, {purl}]}}]}}"
        )
        .into_bytes()
    };
    let (report, taken) = scanned(
        directory.path(),
        &[
            (
                "crates.cdx.json",
                crate_of("{\"type\": \"library\", \"name\": \"b\", \"purl\": \"pkg:cargo/b@2\"}"),
            ),
            (
                "elsewhere.cdx.json",
                crate_of(
                    "{\"type\": \"library\", \"name\": \"c\", \
                     \"purl\": \"pkg:cargo/c@3?repository_url=https://registry.example.invalid\"}",
                ),
            ),
        ],
        &Taking::Live,
    );
    assert_eq!(report.feeds.len(), 6, "no NVD year wanted");
    let crates = &report.images[0];
    assert_eq!(crates.release, None);
    assert_eq!(crates.vulnerabilities, []);
    assert_eq!(
        (crates.assessed, crates.unassessed.len()),
        (
            Assessed {
                source_packages: 0,
                crates: 2,
                go_modules: 0
            },
            0
        )
    );
    let elsewhere = &report.images[1];
    assert_eq!(elsewhere.assessed.crates, 1);
    assert_eq!(elsewhere.unassessed.len(), 1);
    assert_eq!(
        elsewhere.unassessed[0].why,
        "a crate of `https://registry.example.invalid`, for which a scan has no feed: OSV's \
         crates are crates.io's"
    );
    let judged = verdict::judged(&report, &taken, std::time::SystemTime::now(), &[]);
    assert_eq!(judged.verdict, Verdict::Incomplete, "what no feed covers");
    let first = Report {
        images: vec![crates.clone()],
        ..report.clone()
    };
    let judged = verdict::judged(&first, &taken, std::time::SystemTime::now(), &[]);
    assert_eq!(
        (judged.verdict, judged.warnings.len()),
        (Verdict::Holds, 0),
        "every crate assessed: a verdict"
    );
    assert_eq!(scanning::ecosystem(&[]), ECOSYSTEM);

    let refused = as_built("x.json", b"[]").expect_err("no bill");
    assert!(matches!(refused, Error::Bill { .. }), "{refused:?}");
    assert_eq!(
        refused.to_string(),
        "x.json is no bill of materials a scan reads, and none of its statements counted"
    );
    let bookworm = String::from_utf8(fixture("gw.cdx.json"))
        .expect("text")
        .replace("distro=trixie", "distro=bookworm");
    let refused = as_built("old.cdx.json", bookworm.as_bytes()).expect_err("bookworm");
    assert!(matches!(refused, Error::Matching { .. }), "{refused:?}");
    assert_eq!(refused.to_string(), "old.cdx.json cannot be scanned");
}

/// The bill of an image that downloads k3s, as `atomos build` names a
/// downloaded Go program: the download, of no feed's ecosystem, and nested
/// in it, where `linked`, its standard library and containerd 2 as k3s's
/// fork, as its build information names them, through which it is
/// assessed -- beside data downloaded, no software of its own.
fn k3s_bill(linked: bool) -> Vec<u8> {
    let modules = if linked {
        atomos_json::json!([
            {"type": "library", "name": "stdlib", "version": "go1.26.12",
             "purl": "pkg:golang/stdlib@go1.26.12"},
            {"type": "library", "name": "github.com/containerd/containerd/v2",
             "version": "v2.3.8-k3s1",
             "purl": "pkg:golang/github.com/k3s-io/containerd/v2@v2.3.8-k3s1",
             "properties": [{"name": "atomos:replaces",
                             "value": "github.com/containerd/containerd/v2"}]}
        ])
    } else {
        atomos_json::json!([])
    };
    atomos_json::json!({
        "bomFormat": "CycloneDX", "specVersion": "1.7",
        "components": [
            {"type": "application", "name": "k3s", "version": "v1.37.4+k3s1",
             "purl": "pkg:github/k3s-io/k3s@v1.37.4%2Bk3s1", "components": modules},
            {"type": "data", "name": "k3s-airgap-images-amd64",
             "purl": "pkg:generic/k3s-airgap-images-amd64@v1.37.4%2Bk3s1"}
        ]
    })
    .to_string()
    .into_bytes()
}

#[test]
fn a_go_program_s_modules_are_held_to_osv_s_records_of_go_and_raise_vulnerable_package() {
    // Requirement: the advisory step holds a Go module, a fork through its
    // named table, to OSV's Go records in SemVer order (roadmap M4.82,
    // M15.69): an image that downloads k3s raises `vulnerable-package` for
    // a fault of containerd that k3s's fork carries, end to end -- the bill
    // read by the one reader, the feeds fetched, the step's findings.
    // Technique: scenario, and its breaker -- the same bill with the
    // modules left out raises nothing, and its download is not assessed. Oracle: the planted records of the
    // fixtures' archive of Go (`data/feeds/osv-go`), read by hand -- fixed
    // in 2.3.9 affects containerd 2.3.8, fixed in 2.3.8 does not.
    let directory = tempfile::tempdir().expect("a directory");
    let (report, taken) = scanned(
        directory.path(),
        &[
            ("k3s.cdx.json", k3s_bill(true)),
            ("bare.cdx.json", k3s_bill(false)),
        ],
        &Taking::Live,
    );
    let feeds: Vec<&str> = report.feeds.iter().map(|kept| kept.feed.as_str()).collect();
    assert_eq!(
        feeds.join(" "),
        "debian-security-tracker osv-debian-13 osv-crates.io osv-go cisa-kev first-epss nvd-2026"
    );
    let image = &report.images[0];
    assert_eq!(image.release, None);
    assert_eq!(
        image.assessed,
        Assessed {
            source_packages: 0,
            crates: 0,
            go_modules: 2
        }
    );
    assert_eq!(
        found(&image.vulnerabilities),
        [
            "CVE-2026-9001 github.com/containerd/containerd/v2 unknown fixable 2.3.9",
            "GO-2026-9003 stdlib unknown fixable 1.26.13",
        ],
        "GO-2026-9002, fixed in 2.3.8, the release the fork carries: none"
    );
    let containerd = named(&image.vulnerabilities, "CVE-2026-9001");
    assert_eq!(
        (
            containerd.package.ecosystem.as_str(),
            containerd.package.version.as_str(),
            containerd.package.fork.as_deref()
        ),
        ("Go", "v2.3.8-k3s1", Some("github.com/k3s-io/containerd/v2"))
    );
    assert_eq!(
        containerd.package.carried_by,
        BTreeSet::from(["k3s".to_owned()])
    );
    assert_eq!(containerd.sources, BTreeSet::from(["osv-go".to_owned()]));
    // The download is assessed through the modules read from it; the data
    // downloaded, no software of its own, is nothing to assess.
    let unassessed = |image: &report::Image| -> Vec<(String, Reason)> {
        image
            .unassessed
            .iter()
            .map(|unassessed| (unassessed.component.clone(), unassessed.reason))
            .collect()
    };
    assert_eq!(unassessed(image), []);
    let raised: Vec<(String, Option<String>, String)> = report
        .images
        .iter()
        .flat_map(|image| step::raised(image, Weighing::UNKNOWN, &[]))
        .map(|warning| (warning.id().to_owned(), warning.subject, warning.text))
        .collect();
    assert_eq!(
        raised,
        [
            (
                "vulnerable-package".to_owned(),
                Some("github.com/containerd/containerd/v2 v2.3.8-k3s1".to_owned()),
                "k3s.cdx.json: CVE-2026-9001 of the Go module \
                 github.com/containerd/containerd/v2, linked as its fork \
                 github.com/k3s-io/containerd/v2 v2.3.8-k3s1, not rated by its sources: 2.3.9 \
                 mends it"
                    .to_owned()
            ),
            (
                "vulnerable-package".to_owned(),
                Some("stdlib go1.26.12".to_owned()),
                "k3s.cdx.json: GO-2026-9003 of Go's standard library go1.26.12, not rated by its \
                 sources: 1.26.13 mends it"
                    .to_owned()
            ),
        ],
        "the breaker, the bill of no modules, raises nothing"
    );
    let bare = &report.images[1];
    assert_eq!(
        (bare.vulnerabilities.len(), bare.assessed.go_modules),
        (0, 0)
    );
    assert_eq!(
        unassessed(bare),
        [("k3s".to_owned(), Reason::NoFeed)],
        "a download no module was read from is of no feed's ecosystem"
    );
    let judged = verdict::judged(&report, &taken, SystemTime::now(), &stepped(&report));
    assert_eq!(judged.verdict, Verdict::Withheld);
}

#[test]
fn a_crate_a_supplier_declares_and_the_image_holds_is_one_with_both_origins() {
    // Requirement: a supplier's crate of `crates.io` enters the inventory
    // declared by its copy's document, carried by nothing atomos measured;
    // one the image's own programs are built from already is the same
    // crate, scanned once, with both origins named apart -- what atomos
    // measured and what a supplier declared are never one statement
    // (decision 0281, R1 and R7; roadmap M4.105). Technique: partitions of a
    // supplier's crates -- one the image holds, one it does not. Oracle:
    // relation -- the scan of the bill alone, joined with the declaration.
    let supplier = atomos_json::json!({
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {"component": {"type": "application", "name": "shop"}},
        "components": [
            {"type": "library", "name": "a-crate", "purl": "pkg:cargo/a-crate@1"},
            {"type": "library", "name": "own", "purl": "pkg:cargo/own@5"}
        ]
    })
    .to_string()
    .into_bytes();
    let referred = atomos_security_documents::evidence::Digest::of(&supplier);
    let image = atomos_json::json!({
        "bomFormat": "CycloneDX", "specVersion": "1.7",
        "components": [
            {"type": "application", "name": "tool", "components": [
                {"type": "library", "name": "a-crate", "purl": "pkg:cargo/a-crate@1"}]},
            {"type": "file", "bom-ref": "copied-0-opt-shop", "name": "/opt/shop",
             "properties": [{"name": "atomos:path", "value": "/opt/shop"}],
             "externalReferences": [{"type": "bom", "url": "shop.cdx.json",
                 "hashes": [{"alg": "SHA-256", "content": referred.to_string()}]}]}
        ]
    })
    .to_string()
    .into_bytes();
    let alone = as_built("image.cdx.json", &image).expect("the image's bill");
    let held = alone.subjects.crates.clone();
    let found = std::collections::BTreeMap::from([(
        referred,
        atomos_scan::supplied::Found::Read(
            atomos_security_documents::attachment::read(&supplier).expect("the supplier's bill"),
        ),
    )]);
    let joined = alone.supplied(&found);
    let by = BTreeSet::from([atomos_scan::matching::Declaration {
        subject: "/opt/shop".to_owned(),
        document: referred.to_string(),
    }]);
    let said = |crates: &[atomos_scan::matching::Crate]| {
        crates
            .iter()
            .map(|one| {
                (
                    one.name.clone(),
                    one.carried_by.clone(),
                    one.declared_by.clone(),
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        said(&held),
        [(
            "a-crate".to_owned(),
            held[0].carried_by.clone(),
            BTreeSet::new()
        )],
        "measured alone"
    );
    assert!(!held[0].carried_by.is_empty());
    assert_eq!(
        said(&joined.subjects.crates),
        [
            ("a-crate".to_owned(), held[0].carried_by.clone(), by.clone()),
            ("own".to_owned(), BTreeSet::new(), by),
        ]
    );
}

/// Whether Debian's own order of versions, the pinned dpkg's (decision
/// 0077), holds `installed` older than `fixed`: run in namespaces of its
/// own -- user, mount, network and process -- with the pinned environment
/// laid over the machine's.
fn dpkg_holds_older(installed: &str, fixed: &str) -> bool {
    let environment = std::env::var_os(atomos_testkit::oracle::ENVIRONMENT)
        .map_or_default(std::path::PathBuf::from);
    let script = format!(
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin; {}; exec \"$@\"",
        atomos_testkit::oracle::laid_over()
    );
    assert!(
        environment.join("usr/bin/dpkg").is_file(),
        "dpkg is not in the pinned environment {}: name its package in ci/oracles/packages, \
         and run `cargo xtask oracle update`",
        environment.display()
    );
    let bound = atomos_testkit::timeout::Timeout::Start
        .duration()
        .as_secs()
        .to_string();
    let output = atomos_testkit::run::command("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--net",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "timeout",
            &bound,
            "sh",
            "-c",
            &script,
            "oracle",
            "dpkg",
            "--compare-versions",
            installed,
            "lt",
            fixed,
        ])
        .env("LC_ALL", "C.UTF-8")
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "unshare runs: util-linux's, which every Debian machine has: {}",
                atomos_error::said(&error)
            )
        });
    match output.status.code() {
        Some(0) => true,
        Some(1) => false,
        _ => panic!(
            "dpkg --compare-versions {installed} lt {fixed} ended with {} (timeout's 124: past \
             {bound} s): {}{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
    }
}

/// The source packages a bill names in Debian's namespace, each at the
/// version the image holds: its packages' ancestors of the architecture
/// `source`, their purls' names and versions percent-decoded -- each purl
/// read by the one reader of them (`atomos_security_documents::purl`),
/// which decodes by the one percent-encoding (decision 0366).
fn debian_sources(bill: &[u8]) -> std::collections::BTreeMap<String, String> {
    let document: atomos_json::Value = atomos_json::from_slice(bill).expect("a bill");
    document["components"]
        .as_array()
        .expect("components")
        .iter()
        .flat_map(|component| {
            component["pedigree"]["ancestors"]
                .as_array()
                .cloned()
                .unwrap_or_default()
        })
        .filter_map(|ancestor| {
            let purl = atomos_security_documents::purl::read(ancestor["purl"].as_str()?).ok()?;
            (purl.kind == "deb"
                && purl.namespace == ["debian"]
                && purl.qualifiers.get("arch").map(String::as_str) == Some("source"))
            .then_some(())?;
            Some((purl.name, purl.version?))
        })
        .collect()
}

#[test]
#[ignore = "an oracle: needs the pinned dpkg, and unshare, and the mechanism stage runs it"]
fn the_step_holds_back_what_debian_itself_says_a_released_version_mends() {
    // Requirement: the step's warning "a released version mends it" stands
    // on Debian's own word (decision 0162, roadmap M4.82; the brief's
    // oracle, decision 0077): for the pinned package set -- the fixture
    // bill's source packages at the versions it holds -- each vulnerability
    // Debian's tracker gives a version that fixes it in trixie is a finding,
    // fixable at exactly that version, held back as a warning even on a
    // household's machine, where Debian's own dpkg holds the image's version
    // older; and no finding where dpkg holds it not older. What the tracker
    // holds open is a finding no released version mends. Technique:
    // equivalence partitioning by the tracker's word (resolved and older,
    // resolved and not older, open; `unimportant` and `0` are no finding's
    // to mend). Oracle: the tracker's own fixture, read as JSON here, and
    // the pinned dpkg's `--compare-versions`.
    let directory = tempfile::tempdir().expect("a directory");
    let report = of_gw(directory.path(), &Taking::Live);
    let image = &report.images[0];
    let sources = debian_sources(&fixture("gw.cdx.json"));
    let tracker: atomos_json::Value =
        atomos_json::from_slice(&fixture("tracker.json")).expect("the tracker's fixture");
    let household = Weighing {
        exposure: atomos_catalogue::Severity::Low,
        tier: atomos_config::risk::Tier::Micro,
    };
    let mut asked = BTreeSet::new();
    for (source, vulnerabilities) in tracker.as_object().expect("by source package") {
        let Some(installed) = sources.get(source) else {
            continue;
        };
        for (id, entry) in vulnerabilities.as_object().expect("by vulnerability") {
            let trixie = &entry["releases"]["trixie"];
            if trixie["urgency"] == "unimportant" || trixie["fixed_version"] == "0" {
                continue;
            }
            let finding = image
                .vulnerabilities
                .iter()
                .find(|one| one.id == *id && one.package.name == *source);
            let fixed = trixie["fixed_version"].as_str();
            let case = match (trixie["status"].as_str(), fixed) {
                (Some("resolved"), Some(fixed)) if dpkg_holds_older(installed, fixed) => {
                    let finding = finding.unwrap_or_else(|| panic!("{id} of {source}"));
                    assert_eq!(finding.fixed.as_deref(), Some(fixed), "{id} of {source}");
                    assert_eq!(
                        atomos_scan::level::levelled(finding, household).level,
                        atomos_scan::level::Level::Warning,
                        "{id} of {source}"
                    );
                    "mended"
                }
                (Some("resolved"), Some(_)) => {
                    assert!(finding.is_none(), "{id} of {source}: {finding:?}");
                    "past"
                }
                (Some("open"), None) => {
                    let finding = finding.unwrap_or_else(|| panic!("{id} of {source}"));
                    assert_eq!(finding.fixed, None, "{id} of {source}");
                    "open"
                }
                other => panic!("{id} of {source}: the tracker's word {other:?}"),
            };
            asked.insert(case);
        }
    }
    assert_eq!(
        asked,
        BTreeSet::from(["mended", "open", "past"]),
        "every partition asked"
    );
}

#[test]
fn a_document_lacking_a_member_cyclonedx_requires_is_refused_aloud() {
    // Requirement: a document lacking a member the form names and
    // CycloneDX's schema requires is refused, and never silently: the scan
    // names the file, the member, and that none of its statements counted
    // (decision 0281, R2 as amended 2026-12-27, the coordinator's ruling).
    // Technique: a statement on a vulnerability whose alias names no
    // `source`. Oracle: CycloneDX 1.7's schema requires an alias's
    // `source`.
    let lacking = concat!(
        r#"{"bomFormat": "CycloneDX", "specVersion": "1.7", "vulnerabilities": "#,
        r#"[{"id": "CVE-2024-6387", "references": [{"id": "GHSA-xxxx"}], "#,
        r#""analysis": {"state": "not_affected", "justification": "code_not_present"}}]}"#,
    );
    let refused = as_built("vex.cdx.json", lacking.as_bytes()).expect_err("lacking a member");
    assert!(matches!(refused, Error::Bill { .. }), "{refused:?}");
    assert_eq!(
        atomos_error::said(&refused),
        "vex.cdx.json is no bill of materials a scan reads, and none of its statements \
         counted: it is no CycloneDX document: missing field `source` at line 1 column 127"
    );
}
