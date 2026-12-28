// SPDX-License-Identifier: Apache-2.0

//! `atomos scan` through the binary: the fixtures' image `gw` scanned
//! against the fixtures' feeds, kept in a cache the test fills from a
//! publisher on the loopback as a scan with the network fills it
//! ([`atomos_testkit::published::Published::feeds`]) -- the report as a
//! table and as JSON held to its golden copy, the exit that says the
//! software-advisory step holds the image back, its machine's file that
//! acknowledges what it holds it back by -- the step alone run again -- the
//! same report again from the feeds it names, and what is refused.

#[expect(
    dead_code,
    reason = "a directory of the test's own and the summary's reader alone"
)]
mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use atomos_scan::feeds::{Addresses, Kept};
use atomos_scan::fetch::{Keeper, Taking};
use atomos_testkit::published::{Published, YEARS};

use common::Workspace;
use common::summary::report_line;

/// Where the scan's fixtures are: the image's bill and the feeds.
fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../atomos-scan/data/feeds")
}

/// The scan's client, trusting `published` alone and reaching its host.
fn client(published: &Published) -> atomos_https::Client {
    atomos_https::Client::trusting_only(atomos_https::policy::SCAN, published.pem())
        .expect("a client")
        .reaching(&published.url("/"))
}

/// A cache at `at` holding every feed of the fixtures, as a scan with the
/// network leaves it -- where `atomos scan --cache <at>` keeps them -- or,
/// not `with_nvd`, all but NVD's; and a report at `report`, naming those
/// feeds, that `--feeds` takes them by.
fn kept_feeds_in(at: &Path, with_nvd: bool, report: &Path) {
    let published = Published::feeds(&fixtures());
    let keeper = Keeper::open(
        &at.join("scan"),
        &atomos_cache::usage::Usage::new(),
        client(&published),
        Addresses {
            tracker: published.url("/tracker/data/json"),
            osv: published.url("/osv"),
            nvd: published.url("/nvd"),
            kev: published.url("/kev.json"),
            epss: published.url("/epss/current.csv.gz"),
            chromiumdash: published.url(atomos_testkit::published::CHROMIUMDASH),
        },
    )
    .expect("a keeper");
    let wanted: BTreeSet<String> = [
        "openssh",
        "openssl",
        "linux",
        "zlib",
        "busybox",
        "golang-1.24",
    ]
    .map(str::to_owned)
    .into();
    let crates: BTreeSet<String> = ["cggmp21", "lzw", "smallvec"].map(str::to_owned).into();
    let feeds = keeper
        .feeds("Debian:13", &wanted, &crates, &Taking::Live)
        .expect("the feeds");
    let mut named: Vec<Kept> = feeds.taken.into_iter().map(|taken| taken.kept).collect();
    if with_nvd {
        let (_, assessing) = keeper
            .assessments(
                &BTreeSet::new(),
                &YEARS.into_iter().collect(),
                &Taking::Live,
            )
            .expect("NVD's feeds");
        named.extend(assessing.into_iter().map(|taken| taken.kept));
    }
    write_report(report, &named);
}

/// A report naming `feeds`, as `atomos scan --json` writes one, at `path`.
fn write_report(path: &Path, feeds: &[Kept]) {
    let report = serde_json::json!({"result": {"feeds": feeds, "images": []}, "findings": []});
    std::fs::write(path, report.to_string()).expect("the report");
}

/// What `atomos <arguments>` in `at` exits with, answers and says.
fn scanned(at: &Path, arguments: &[&str]) -> (Option<i32>, String, String) {
    let produced = common::atomos()
        .args(arguments)
        .current_dir(at)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (
        produced.status.code(),
        String::from_utf8_lossy(&produced.stdout).into_owned(),
        String::from_utf8_lossy(&produced.stderr).into_owned(),
    )
}

/// The feeds whose document says the moment it is of in its content: the
/// test publisher writes each anew as of the moment it publishes it, so
/// that its digest and its size change from run to run.
const DATED_INSIDE: [&str; 4] = ["osv-debian-13", "osv-crates.io", "cisa-kev", "first-epss"];

/// A report as it was answered, with what changes from run to run -- when
/// each feed was fetched, the moment its content is of, its publisher's
/// date, the publisher's port, and the digest and size of a document dated
/// inside -- written as words.
fn steady(report: &str) -> String {
    let value: serde_json::Value = serde_json::from_str(report).expect("JSON");
    let mut steady = report.to_owned();
    for feed in value["result"]["feeds"].as_array().expect("its feeds") {
        for (key, said) in [
            ("dated", "<when its content is of>"),
            ("modified", "<its publisher's date>"),
        ] {
            if let Some(moment) = feed[key].as_str() {
                steady = steady.replace(
                    &format!("\"{key}\": \"{moment}\""),
                    &format!("\"{key}\": \"{said}\""),
                );
            }
        }
        if DATED_INSIDE.contains(&feed["feed"].as_str().expect("its name")) {
            let sha256 = feed["sha256"].as_str().expect("its digest");
            let at = steady.find(sha256).expect("its digest, written");
            let (before, after) = steady.split_at(at);
            let after = after.replacen(sha256, "<as published then>", 1).replacen(
                &format!("\"size\": {},", feed["size"]),
                "\"size\": \"<as published then>\",",
                1,
            );
            steady = format!("{before}{after}");
        }
        let fetched = feed["fetched"].as_str().expect("when");
        steady = steady.replace(fetched, "<when it was fetched>");
        steady = steady.replace(
            "fetched <when it was fetched> to <when it was fetched>",
            "fetched <when it was fetched>",
        );
        let url = feed["url"].as_str().expect("a URL");
        let port = url
            .strip_prefix("https://localhost:")
            .and_then(|rest| rest.split_once('/'))
            .map(|(port, _)| port)
            .expect("the publisher's");
        steady = steady.replace(&format!("localhost:{port}/"), "localhost:<port>/");
    }
    steady
}

#[test]
fn an_image_with_a_finding_that_holds_it_back_is_reported_and_exits_four() {
    let at = Workspace::new("scan");
    kept_feeds_in(&at.join("cache"), true, &at.join("feeds.json"));
    let bill = fixtures().join("gw.cdx.json");
    std::fs::copy(&bill, at.join("gw.cdx.json")).expect("the bill, beside");
    let (code, answered, said) = scanned(
        &at,
        &[
            "scan",
            "--feeds",
            "feeds.json",
            "--cache",
            "cache",
            "--bill-of-materials",
            "gw.cdx.json",
            "--json",
        ],
    );
    assert_eq!(code, Some(4), "{said}");
    assert!(
        said.contains("the software-advisory step holds the image back: it exits with 4"),
        "{said}"
    );
    assert!(
        said.contains("note[feeds-reproduced]: the feeds of feeds.json, fetched "),
        "{said}"
    );
    atomos_testkit::golden::held(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/scan/gw.json"),
        steady(&answered),
    );

    // The feeds it names, taken again: the same report.
    std::fs::write(at.join("report.json"), &answered).expect("the report");
    let (code, again, said) = scanned(
        &at,
        &[
            "scan",
            "--feeds",
            "report.json",
            "--cache",
            "cache",
            "--bill-of-materials",
            "gw.cdx.json",
            "--json",
        ],
    );
    assert_eq!(code, Some(4), "{said}");
    let result = |text: &str| {
        serde_json::from_str::<serde_json::Value>(text).expect("JSON")["result"].clone()
    };
    assert_eq!(result(&again), result(&answered), "exactly the same report");
}

#[test]
fn an_image_s_findings_are_said_as_tables_weighed_as_on_the_most_exposed_machine() {
    let at = Workspace::new("scan-tables");
    kept_feeds_in(&at.join("cache"), true, &at.join("feeds.json"));
    std::fs::copy(fixtures().join("gw.cdx.json"), at.join("gw.cdx.json"))
        .expect("the bill, beside");
    let (code, tables, said) = scanned(
        &at,
        &[
            "scan",
            "--feeds",
            "feeds.json",
            "--cache",
            "cache",
            "--bill-of-materials",
            "gw.cdx.json",
        ],
    );
    assert_eq!(code, Some(4), "{said}");
    assert!(tables.contains("Scan of gw"), "{tables}");
    assert_eq!(report_line(&tables, "Bill of materials"), "gw.cdx.json");
    assert_eq!(
        report_line(&tables, "Assessed"),
        "9 source packages, 3 crates"
    );
    assert_eq!(
        report_line(&tables, "Found"),
        "1 critical, 1 high, 3 medium, 1 low, 1 negligible, 1 unknown"
    );
    // No machine named: weighed as on the most exposed, every finding of
    // weight a warning; the one Debian holds unimportant a hint.
    assert_eq!(
        vulnerability_row(&tables, "CVE-2026-2"),
        "warning critical critical CVE-2026-2 openssl no 0.1% not yet"
    );
    assert_eq!(
        vulnerability_row(&tables, "CVE-2024-6387"),
        "warning critical high CVE-2024-6387 openssh 2026-11-02 43.2% 1:9.7p1-7"
    );
    assert_eq!(
        vulnerability_row(&tables, "CVE-2008-3844"),
        "hint low negligible CVE-2008-3844 openssh no 1.3% not yet"
    );
    assert_eq!(
        report_line(&tables, "openssh"),
        "1:9.2p1-2 2 findings, held by openssh-client, openssh-server"
    );
    assert_eq!(
        report_line(&tables, "linux"),
        "6.12.57-1 1 finding, held by linux-image-6.12.57+deb13-amd64"
    );
    assert_eq!(
        report_line(&tables, "golang-1.24"),
        "1.24.4-1 1 finding, held by containerd"
    );
    // The package atomos built, as the upstream release it was built from.
    assert_eq!(
        report_line(&tables, "zfs-linux"),
        "OpenZFS 2.4.5 1 finding, held by atomos-openzfs"
    );
    tables_end_as_the_fixtures_say(&tables);
}

/// The row of the table's vulnerability `id`, its cells joined by one
/// space: the first row that names it, the vulnerabilities' own.
fn vulnerability_row(tables: &str, id: &str) -> String {
    tables
        .lines()
        .find(|line| line.split_whitespace().any(|cell| cell == id))
        .map_or_else(
            || panic!("no row of {id}:\n{tables}"),
            |line| {
                line.split_whitespace()
                    .filter(|cell| *cell != "\u{2502}")
                    .collect::<Vec<_>>()
                    .join(" ")
            },
        )
}

/// The end of the tables of the fixtures' image: a finding Debian's word
/// on its build keeps from being urgent, with why, and the tracker's feed.
fn tables_end_as_the_fixtures_say(tables: &str) {
    // Scored 9.3 and held unimportant by Debian for its build: shown, with
    // why it is not urgent (the coordinator's ruling of 2026-12-23 on
    // review finding 2).
    assert_eq!(
        report_line(tables, "CVE-2008-3844"),
        "a CVSS score of 9.3, and not urgent: Debian holds it unimportant for its build"
    );
    let tracker = std::fs::read(fixtures().join("tracker.json")).expect("the export");
    // When the tracker's export was fetched, and its digest on a line of
    // its own: the fixtures' export.
    let row = report_line(tables, "debian-security-tracker");
    let digest = hex::encode(atomos_cryptography::digest::sha256(&tracker));
    let moments = row.strip_suffix(&format!(" {digest}")).unwrap_or_default();
    // When it was fetched, and the moment its content is of: its
    // publisher's Last-Modified, as it published the export.
    let (fetched, dated) = moments.split_once(' ').unwrap_or_default();
    assert!(fetched.len() == 20 && fetched.ends_with('Z'), "{row}");
    assert!(dated.len() == 20 && dated.ends_with('Z'), "{row}");
}

#[test]
fn an_image_assessed_whole_without_findings_exits_zero_and_one_not_assessed_has_no_verdict() {
    let at = Workspace::new("scan-clean");
    kept_feeds_in(&at.join("cache"), true, &at.join("feeds.json"));
    // A bill of zlib alone: its one issue never in trixie.
    let gw = std::fs::read_to_string(fixtures().join("gw.cdx.json")).expect("the bill");
    let mut bill: serde_json::Value = serde_json::from_str(&gw).expect("JSON");
    let components = bill["components"].as_array_mut().expect("components");
    components.retain(|component| component["name"] == "zlib1g");
    std::fs::write(at.join("zlib.cdx.json"), bill.to_string()).expect("a bill");
    let (code, tables, said) = scanned(
        &at,
        &[
            "scan",
            "--feeds",
            "feeds.json",
            "--cache",
            "cache",
            "--bill-of-materials",
            "zlib.cdx.json",
        ],
    );
    assert_eq!(code, Some(0), "{said}");
    assert_eq!(
        report_line(&tables, "Assessed"),
        "1 source package, 0 crates"
    );
    assert!(!said.contains("warning["), "{said}");

    // A bill of crates alone, twice: every crate held to OSV's records of
    // crates.io, a verdict (M4.117).
    std::fs::write(
        at.join("crates.cdx.json"),
        "{\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.7\", \"metadata\": {\"component\": {\"type\": \"application\", \
         \"name\": \"tool\"}}, \"components\": [{\"type\": \"library\", \"name\": \"a-crate\", \
         \"purl\": \"pkg:cargo/a-crate@1\"}]}",
    )
    .expect("a bill");
    let (code, tables, said) = scanned(
        &at,
        &[
            "scan",
            "--feeds",
            "feeds.json",
            "--cache",
            "cache",
            "--bill-of-materials",
            "crates.cdx.json",
            "--bill-of-materials",
            "crates.cdx.json",
        ],
    );
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("Read 2 bills of materials"), "{said}");
    assert_eq!(tables.matches("Scan of tool").count(), 2, "{tables}");
    assert_eq!(
        report_line(&tables, "Assessed"),
        "0 source packages, 1 crate"
    );
    assert!(!said.contains("warning["), "{said}");

    // A bill that names no source package: no verdict either.
    let mut old: serde_json::Value = serde_json::from_str(&gw).expect("JSON");
    for component in old["components"].as_array_mut().expect("components") {
        if let Some(object) = component.as_object_mut() {
            object.remove("pedigree");
        }
    }
    std::fs::write(at.join("old.cdx.json"), old.to_string()).expect("a bill");
    let (code, answered, said) = scanned(
        &at,
        &[
            "scan",
            "--feeds",
            "feeds.json",
            "--cache",
            "cache",
            "--bill-of-materials",
            "old.cdx.json",
            "--json",
        ],
    );
    // What names no source leaves no verdict; its crates' findings, weighed
    // as on the most exposed machine, hold it back besides.
    assert_eq!(code, Some(4), "{said}");
    let findings = &serde_json::from_str::<serde_json::Value>(&answered).expect("JSON")["findings"];
    assert_eq!(findings[0]["id"], "not-assessed", "{findings}");
    assert_eq!(findings[0]["kind"], "operational", "{findings}");
    assert!(
        findings[0]["text"]
            .as_str()
            .expect("text")
            .starts_with("gw: 7 packages name no source"),
        "{findings}"
    );
    assert_eq!(findings[1]["id"], "feeds-reproduced", "{findings}");
    assert_eq!(findings[1]["kind"], "information", "{findings}");
}

/// The browsers' section of `tables`, its rows' words in one line: each
/// cell's lines as the table wraps them, joined.
fn browsers_said(tables: &str) -> String {
    tables
        .lines()
        .skip_while(|line| !line.contains("Browsers: behind their makers' newest release"))
        .skip(1)
        .take_while(|line| line.starts_with('\u{2502}'))
        .flat_map(|line| line.trim_matches('\u{2502}').split_whitespace())
        .collect::<Vec<_>>()
        .join(" ")
}

/// A bill of the image `kiosk` holding Debian's Chromium at `version`.
fn kiosk_bill(version: &str) -> String {
    format!(
        "{{\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.7\", \"version\": 1, \
         \"metadata\": {{\"component\": {{\"type\": \"operating-system\", \"bom-ref\": \"image\", \
         \"name\": \"kiosk\"}}}}, \"components\": [{{\"type\": \"application\", \
         \"bom-ref\": \"package-chromium\", \"name\": \"chromium\", \"version\": \"{version}\", \
         \"purl\": \"pkg:deb/debian/chromium@{version}?arch=amd64&distro=trixie\", \
         \"pedigree\": {{\"ancestors\": [{{\"type\": \"library\", \"name\": \"chromium\", \
         \"version\": \"{version}\", \
         \"purl\": \"pkg:deb/debian/chromium@{version}?arch=source&distro=trixie\", \
         \"properties\": [{{\"name\": \"atomos:relation\", \"value\": \"source\"}}]}}]}}}}]}}"
    )
}

/// A cache in `at` holding the feeds of Debian's Chromium, as a scan with
/// the network leaves it: Google's listing among them, named by the report
/// `feeds.json`, and left out of the report `without.json`; and the
/// kiosk's bills beside, `old.cdx.json` of Debian's Chromium of 2026-12-22
/// and `new.cdx.json` at Google's newest release.
fn kept_with_and_without_releases(at: &Path) {
    let published = Published::feeds(&fixtures());
    let keeper = Keeper::open(
        &at.join("cache").join("scan"),
        &atomos_cache::usage::Usage::new(),
        client(&published),
        Addresses {
            tracker: published.url("/tracker/data/json"),
            osv: published.url("/osv"),
            nvd: published.url("/nvd"),
            kev: published.url("/kev.json"),
            epss: published.url("/epss/current.csv.gz"),
            chromiumdash: published.url(atomos_testkit::published::CHROMIUMDASH),
        },
    )
    .expect("a keeper");
    let feeds = keeper
        .feeds(
            "Debian:13",
            &BTreeSet::from(["chromium".to_owned()]),
            &BTreeSet::new(),
            &Taking::Live,
        )
        .expect("the feeds");
    let named: Vec<Kept> = feeds.taken.into_iter().map(|taken| taken.kept).collect();
    write_report(&at.join("without.json"), &named);
    let releases = keeper.releases(&Taking::Live).expect("Google's releases");
    let with: Vec<Kept> = named.into_iter().chain([releases.taken.kept]).collect();
    write_report(&at.join("feeds.json"), &with);
    for (bill, version) in [
        ("old.cdx.json", "156.0.8078.159-1~deb13u1"),
        ("new.cdx.json", "159.0.8154.112-1~deb13u1"),
    ] {
        std::fs::write(at.join(bill), kiosk_bill(version)).expect("a bill");
    }
}

/// Verifies: REQ-SCAN-150, REQ-SCAN-148, REQ-SCAN-149. A scan of an image that
/// holds Chromium takes Google's listing of its releases, names it among its
/// feeds and says the browser in a section of its own -- behind, with its
/// level, the milestones and days and the first release it lacks, or current --
/// and the step holds the image back by `browser-behind`; a report whose feeds
/// name no listing reproduces no scan of a browser (roadmap M4.257). Technique:
/// end to end through the binary on the recorded listing, its days moved to end
/// the day before. Oracle: the recorded listing -- 157.0.8103.38 the first
/// release above 156.0.8078.159, 44 days before the newest, 159.0.8154.112,
/// three milestones up.
#[test]
fn an_image_s_browser_is_said_against_google_s_newest_release_and_held_back_behind_it() {
    let at = Workspace::new("scan-browser");
    kept_with_and_without_releases(&at);
    let scan = |report: &str, bill: &str, json: bool| {
        let arguments = [
            "scan",
            "--feeds",
            report,
            "--cache",
            "cache",
            "--bill-of-materials",
            bill,
            "--json",
        ];
        scanned(&at, &arguments[..if json { 8 } else { 7 }])
    };

    let (code, answered, said) = scan("feeds.json", "old.cdx.json", true);
    assert_eq!(code, Some(4), "{said}");
    assert!(
        said.contains("Take Google's releases of Chromium"),
        "{said}"
    );
    let answered: serde_json::Value = serde_json::from_str(&answered).expect("JSON");
    assert!(
        answered["result"]["feeds"]
            .as_array()
            .expect("its feeds")
            .iter()
            .any(|feed| feed["feed"] == "google-chromium-releases"),
        "{answered}"
    );
    let lag = &answered["result"]["images"][0]["browsers"][0];
    let behind = &lag["behind"];
    assert_eq!(
        (
            &lag["browser"],
            &lag["version"],
            &lag["newest"]["version"],
            &behind["since"]["version"],
            &behind["milestones"],
            &behind["level"],
        ),
        (
            &serde_json::json!("Chromium"),
            &serde_json::json!("156.0.8078.159"),
            &serde_json::json!("159.0.8154.112"),
            &serde_json::json!("157.0.8103.38"),
            &serde_json::json!(3),
            &serde_json::json!("warning"),
        ),
        "{lag}"
    );
    let findings = answered["findings"].as_array().expect("findings");
    assert!(
        findings
            .iter()
            .any(|finding| finding["id"] == "browser-behind"),
        "{findings:?}"
    );
    let day = |value: &serde_json::Value| value.as_str().expect("a day").to_owned();
    let (of, newest, since) = (
        day(&lag["of"]),
        day(&lag["newest"]["day"]),
        day(&behind["since"]["day"]),
    );
    let (code, tables, said) = scan("feeds.json", "old.cdx.json", false);
    assert_eq!(code, Some(4), "{said}");
    assert_eq!(
        browsers_said(&tables),
        format!(
            "Chromium 156.0.8078.159 warning on {of}: 3 milestones and {} days behind Google's \
             Stable for Linux 159.0.8154.112 of {newest}, since 157.0.8103.38 of {since}",
            behind["days"]
        ),
        "{tables}"
    );

    // At Google's newest: current, and nothing holds it back.
    let (code, tables, said) = scan("feeds.json", "new.cdx.json", false);
    assert_eq!(code, Some(0), "{said}");
    assert_eq!(
        browsers_said(&tables),
        format!(
            "Chromium 159.0.8154.112 current on {of}: Google's Stable for Linux 159.0.8154.112 \
             of {newest}"
        ),
        "{tables}"
    );

    // Feeds that name no listing reproduce no scan of a browser.
    let (code, _, said) = scan("without.json", "new.cdx.json", false);
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("google-chromium-releases"), "{said}");
}

#[test]
fn a_crate_is_said_as_one_and_one_of_another_registry_holds_no_verdict() {
    // Requirement: the table says a crate's finding as a crate's, carried
    // by its programs, an advisory of no vulnerability as maintenance, and
    // a crate no feed covers leaves no verdict (M4.117, decision 0287). Technique: the fixtures' image, and a bill of one crate of
    // another registry. Oracle: the fixtures' records of crates.io.
    let at = Workspace::new("scan-crates");
    kept_feeds_in(&at.join("cache"), true, &at.join("feeds.json"));
    std::fs::copy(fixtures().join("gw.cdx.json"), at.join("gw.cdx.json")).expect("the bill");
    let (code, tables, said) = scanned(
        &at,
        &[
            "scan",
            "--feeds",
            "feeds.json",
            "--cache",
            "cache",
            "--bill-of-materials",
            "gw.cdx.json",
        ],
    );
    assert_eq!(code, Some(4), "{said}");
    assert_eq!(
        vulnerability_row(&tables, "RUSTSEC-2024-0393"),
        "warning high low RUSTSEC-2024-0393 cggmp21 no - 0.4.0"
    );
    assert_eq!(
        report_line(&tables, "cggmp21"),
        "crate 0.3.0 1 finding, held by atomos-init, atomos-pools"
    );
    // RustSec's advisory that lzw is unmaintained: said, as maintenance,
    // and a hint, holding nothing back (decision 0287, 0162).
    assert!(
        tables.contains("Maintenance: advisories of no vulnerability"),
        "{tables}"
    );
    assert_eq!(
        report_line(&tables, "unmaintained"),
        "RUSTSEC-2020-0144 lzw 0.10.0 - 0.10.1-0"
    );
    assert!(
        said.contains(
            "note[component-unmaintained]: gw: RUSTSEC-2020-0144 of the crate lzw 0.10.0: \
             RustSec's advisory of the kind `unmaintained`, not of 0.10.1-0 and later"
        ),
        "{said}"
    );

    std::fs::write(
        at.join("elsewhere.cdx.json"),
        "{\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.7\", \"metadata\": {\"component\": {\"type\": \"application\", \
         \"name\": \"tool\"}}, \"components\": [{\"type\": \"library\", \"name\": \"a-crate\", \
         \"purl\": \"pkg:cargo/a-crate@1?repository_url=https://registry.example.invalid\"}]}",
    )
    .expect("a bill");
    let (code, tables, said) = scanned(
        &at,
        &[
            "scan",
            "--feeds",
            "feeds.json",
            "--cache",
            "cache",
            "--bill-of-materials",
            "elsewhere.cdx.json",
        ],
    );
    assert_eq!(code, Some(3), "{said}");
    assert!(
        report_line(&tables, "a-crate").ends_with("OSV's crates are crates.io's"),
        "{tables}"
    );
    assert!(
        said.contains(
            "warning[not-assessed]: tool: 1 component of an ecosystem a scan has no feed for yet"
        ),
        "{said}"
    );
    assert!(
        said.contains("the scan holds no verdict on all it was given: it exits with 3"),
        "{said}"
    );
}

#[test]
fn feeds_no_fetch_here_confirmed_leave_no_verdict() {
    let at = Workspace::new("scan-unconfirmed");
    kept_feeds_in(&at.join("cache"), true, &at.join("feeds.json"));
    let gw = std::fs::read_to_string(fixtures().join("gw.cdx.json")).expect("the bill");
    let mut bill: serde_json::Value = serde_json::from_str(&gw).expect("JSON");
    bill["components"]
        .as_array_mut()
        .expect("components")
        .retain(|component| component["name"] == "zlib1g");
    std::fs::write(at.join("zlib.cdx.json"), bill.to_string()).expect("a bill");
    // CISA's catalogue as another machine fetched it, copied here: kept
    // here, but never fetched here.
    let published = Published::feeds(&fixtures());
    published.publish(
        "/kev.json",
        atomos_testkit::published::Document {
            body: b"{\"catalogVersion\": \"1\", \"dateReleased\": \"2026-12-12T20:00:00Z\", \
                \"vulnerabilities\": []}"
                .to_vec(),
            ..atomos_testkit::published::Document::default()
        },
    );
    let elsewhere = Keeper::open(
        &at.join("elsewhere/scan"),
        &atomos_cache::usage::Usage::new(),
        client(&published),
        Addresses {
            kev: published.url("/kev.json"),
            ..Addresses::default()
        },
    )
    .expect("a keeper")
    .take(&atomos_scan::feeds::Feed::Kev, &Taking::Live)
    .expect("the catalogue")
    .kept;
    let sha256 = elsewhere.sha256.clone();
    let document = atomos_cache::Store::open(at.join("elsewhere/scan"))
        .expect("the store there")
        .get(&sha256)
        .expect("read")
        .expect("kept there");
    atomos_cache::Store::open(at.join("cache/scan"))
        .expect("the store")
        .put(&sha256, &document)
        .expect("copied");
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(at.join("feeds.json")).expect("the report"))
            .expect("JSON");
    let mut feeds: Vec<Kept> =
        serde_json::from_value(report["result"]["feeds"].clone()).expect("its feeds");
    let kev = feeds
        .iter_mut()
        .find(|kept| kept.feed == "cisa-kev")
        .expect("the catalogue");
    *kev = elsewhere;
    write_report(&at.join("foreign.json"), &feeds);
    let (code, _, said) = scanned(
        &at,
        &[
            "scan",
            "--feeds",
            "foreign.json",
            "--cache",
            "cache",
            "--bill-of-materials",
            "zlib.cdx.json",
        ],
    );
    assert_eq!(code, Some(3), "{said}");
    assert!(
        said.contains(&format!(
            "warning[feeds-out-of-date]: cisa-kev of SHA-256 {sha256} was never fetched here"
        )),
        "{said}"
    );
}

#[test]
fn a_package_atomos_built_is_assessed_as_its_upstream_release_or_leaves_no_verdict() {
    let at = Workspace::new("scan-built");
    kept_feeds_in(&at.join("cache"), true, &at.join("feeds.json"));
    let gw = std::fs::read_to_string(fixtures().join("gw.cdx.json")).expect("the bill");
    // zlib, and the package atomos built from OpenZFS 2.4.5: held to
    // Debian's zfs-linux, its one finding fixed in a later release. Built
    // from a release of no upstream a scan knows, or from none the bill
    // names: not assessed, and no verdict -- as any package not assessed.
    let with_zfs = |name: &str, release: Option<&str>| {
        let mut bill: serde_json::Value = serde_json::from_str(&gw).expect("JSON");
        let components = bill["components"].as_array_mut().expect("components");
        components.retain(|component| {
            component["name"] == "zlib1g" || component["name"] == "atomos-openzfs"
        });
        let zfs = components
            .iter_mut()
            .find(|component| component["name"] == "atomos-openzfs")
            .and_then(serde_json::Value::as_object_mut)
            .expect("atomos-openzfs");
        match release {
            Some(url) => {
                zfs["externalReferences"][0]["url"] = url.into();
            }
            None => {
                zfs.remove("externalReferences");
            }
        }
        std::fs::write(at.join(name), bill.to_string()).expect("a bill");
    };
    with_zfs("zfs.cdx.json", Some(&atomos_modules::zfs::release_url()));
    with_zfs(
        "other.cdx.json",
        Some("https://example.org/zfs-2.4.5.tar.gz"),
    );
    with_zfs("unsourced.cdx.json", None);
    let scan = |bill: &str| {
        scanned(
            &at,
            &[
                "scan",
                "--feeds",
                "feeds.json",
                "--cache",
                "cache",
                "--bill-of-materials",
                bill,
            ],
        )
    };
    let (code, tables, said) = scan("zfs.cdx.json");
    // Its one finding is mended by a later release: a warning, which holds
    // the image back until it is acknowledged.
    assert_eq!(code, Some(4), "{said}");
    assert_eq!(
        report_line(&tables, "Assessed"),
        "2 source packages, 0 crates"
    );
    assert_eq!(
        vulnerability_row(&tables, "CVE-2026-6"),
        "warning critical medium CVE-2026-6 zfs-linux no - 2.4.6"
    );
    let (code, tables, said) = scan("other.cdx.json");
    assert_eq!(code, Some(3), "{said}");
    assert!(
        said.contains(
            "warning[not-assessed]: gw: 1 package atomos built from a release of no upstream a \
             scan knows: atomos-openzfs"
        ),
        "{said}"
    );
    assert!(
        report_line(&tables, "atomos-openzfs").starts_with(
            "a package atomos built from https://example.org/zfs-2.4.5.tar.gz, a release of no \
             upstream"
        ),
        "{tables}"
    );
    let (code, _, said) = scan("unsourced.cdx.json");
    assert_eq!(code, Some(3), "{said}");
    assert!(
        said.contains("warning[not-assessed]: gw: 1 package names no source"),
        "{said}"
    );
}

#[test]
fn every_package_atomos_builds_is_one_a_scan_holds_to_its_upstream() {
    // The release the zfs module builds atomos-openzfs from, as the build
    // records it: a scan knows it as OpenZFS's, at the module's version, and
    // holds it to Debian's zfs-linux. A module that builds from another
    // release than a scan knows fails here, not in a scan that exits 3.
    let (upstream, version) = atomos_scan::upstream::release(&atomos_modules::zfs::release_url())
        .expect("a release of an upstream a scan knows");
    assert_eq!(
        (upstream.project, upstream.debian, version.as_str()),
        ("OpenZFS", "zfs-linux", atomos_modules::zfs::VERSION)
    );
}

#[test]
fn a_scan_that_cannot_be_made_says_why_and_exits_one_and_a_misuse_two() {
    let at = Workspace::new("scan-refused");
    let bill = fixtures().join("gw.cdx.json");
    let bill = bill.to_str().expect("a path");
    // Feeds named that are not kept here.
    kept_feeds_in(&at.join("elsewhere"), false, &at.join("feeds.json"));
    let (code, _, said) = scanned(
        &at,
        &[
            "scan",
            "--feeds",
            "feeds.json",
            "--cache",
            "cache",
            "--bill-of-materials",
            bill,
        ],
    );
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("is not kept here (any more)"), "{said}");
    // A report that names no NVD feed a finding needs.
    kept_feeds_in(&at.join("cache"), false, &at.join("feeds.json"));
    let (code, _, said) = scanned(
        &at,
        &[
            "scan",
            "--feeds",
            "feeds.json",
            "--cache",
            "cache",
            "--bill-of-materials",
            bill,
        ],
    );
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("names no nvd-2008, which it needs"), "{said}");
    let (code, _, said) = scanned(
        &at,
        &[
            "scan",
            "--feeds",
            "feeds.json",
            "--cache",
            "cache",
            "--bill-of-materials",
            "none.json",
        ],
    );
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("reading none.json"), "{said}");
    let (code, _, said) = scanned(&at, &["scan", "--feeds", "feeds.json"]);
    assert_eq!(code, Some(2), "{said}");
    assert!(said.contains("--bill-of-materials <FILE>"), "{said}");
    let (code, _, said) = scanned(&at, &["scan", "--offline", "--bill-of-materials", bill]);
    assert_eq!(code, Some(2), "{said}");
    assert!(said.contains("unexpected argument '--offline'"), "{said}");
}

/// The file of the machine `gw` of a project of it alone in `at`, its
/// choices written and nothing else, as `atomos init` makes one; and what
/// it says.
fn machine_in(at: &Path) -> (PathBuf, String) {
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: test\nsites:\n  - name: here\n    timezone: UTC\nmachines:\n  - name: gw\n    \
         instances: one\n",
    )
    .expect("a project");
    let machine = at.join("gw.atomos.yaml");
    std::fs::write(&machine, "").expect("a machine");
    atomos_config::recommended::write(&machine).expect("its choices written");
    let chosen = std::fs::read_to_string(&machine).expect("its choices");
    (machine, chosen)
}

/// The acknowledgement `said` -- what a stop of the step printed to copy --
/// asks of the finding `id`, as the lines of an `acknowledge:` item, its
/// reason `because`.
fn acknowledgement_asked(said: &str, id: &str, because: &str) -> String {
    let at = said
        .find(&format!("- warning: {id}"))
        .unwrap_or_else(|| panic!("no acknowledgement of {id} asked:\n{said}"));
    let field = |name: &str| -> String {
        said[at..]
            .lines()
            .map(str::trim)
            .find_map(|line| line.strip_prefix(&format!("{name}: ")))
            .unwrap_or_else(|| panic!("no {name} asked:\n{said}"))
            .to_owned()
    };
    format!(
        "  - warning: {id}\n    subject: {}\n    digest: {}\n    because: {because}\n",
        field("subject"),
        field("digest")
    )
}

#[test]
fn the_step_withholds_an_image_until_its_machine_acknowledges_and_runs_alone_again() {
    // Requirement: the one software-advisory step holds a finished image
    // with a known vulnerability back until the machine's file acknowledges
    // it with a reason; the acknowledgement changes nothing of the image,
    // and only the step runs again (decision 0162, Q-567, Q-479); one that
    // answers nothing is refused (decision 0154) -- by a run that held every
    // image whole to today's feeds, and kept by one that reproduces an
    // earlier report's (the review's finding 2). Technique: state
    // transition -- unacknowledged, acknowledged, the finding gone with the
    // acknowledgement left. Oracle: the decisions' rules.
    let at = Workspace::new("scan-acknowledged");
    kept_feeds_in(&at.join("cache"), true, &at.join("feeds.json"));
    let gw = std::fs::read_to_string(fixtures().join("gw.cdx.json")).expect("the bill");
    let mut bill: serde_json::Value = serde_json::from_str(&gw).expect("JSON");
    let components = bill["components"].as_array_mut().expect("components");
    components
        .retain(|component| component["name"] == "zlib1g" || component["name"] == "atomos-openzfs");
    std::fs::write(at.join("gw.cdx.json"), bill.to_string()).expect("a bill");
    let (machine, chosen) = machine_in(&at);
    let step = || {
        scanned(
            &at,
            &[
                "scan",
                "--feeds",
                "feeds.json",
                "--cache",
                "cache",
                "--machine",
                "gw",
                "--bill-of-materials",
                "gw.cdx.json",
            ],
        )
    };
    let (code, _, said) = step();
    assert_eq!(code, Some(4), "{said}");
    assert!(
        said.contains(
            "gw.atomos.yaml: warning[vulnerable-package] holds the image back until it is \
             acknowledged"
        ),
        "{said}"
    );
    let item = acknowledgement_asked(
        &said,
        "vulnerable-package",
        "the pools of this machine hold nothing anybody else can write",
    );
    assert!(item.contains("subject: zfs-linux 2.4.5\n"), "{item}");

    std::fs::write(&machine, format!("{chosen}acknowledge:\n{item}")).expect("acknowledged");
    let (code, _, said) = step();
    assert_eq!(code, Some(0), "{said}");
    assert!(
        said.contains(
            "warning[vulnerable-package] acknowledged: the pools of this machine hold nothing"
        ),
        "{said}"
    );

    // The finding gone -- a bill of zlib alone -- and its acknowledgement
    // left: a run on the feeds an earlier report names is no run against
    // today's, so it cannot say that nothing raises it; it keeps it, and
    // says so. A run on today's feeds refuses it (`whole`, and
    // `warnings::said_of_the_image`).
    let components = bill["components"].as_array_mut().expect("components");
    components.retain(|component| component["name"] == "zlib1g");
    std::fs::write(at.join("gw.cdx.json"), bill.to_string()).expect("a bill");
    let (code, _, said) = step();
    assert_eq!(code, Some(0), "{said}");
    assert!(
        said.contains(
            "1 acknowledgement(s) of the image's findings answer nothing in this run, which did \
             not hold every image whole to today's feeds: kept"
        ),
        "{said}"
    );
    assert!(!said.contains("and nothing raises it"), "{said}");
}

#[test]
fn an_error_of_the_step_is_acknowledged_by_no_file_nor_a_hint() {
    // Requirement: an error cannot be acknowledged (Q-479, decision 0162);
    // malicious code is one (evening item 4.9); a hint holds nothing back,
    // so nothing acknowledges it either (decision 0154). Technique:
    // equivalence partitioning of the levels an acknowledgement is
    // refused for -- the error and each hint of the step -- against an
    // image that reads and is assessed. Oracle: the catalogue: an
    // acknowledgement of a finding that is not held is refused at its
    // line.
    let at = Workspace::new("scan-malicious");
    kept_feeds_in(&at.join("cache"), true, &at.join("feeds.json"));
    std::fs::copy(fixtures().join("gw.cdx.json"), at.join("gw.cdx.json")).expect("a bill");
    let (machine, chosen) = machine_in(&at);
    for refused in [
        "malicious-component",
        "vulnerabilities-of-little-weight",
        "component-unmaintained",
    ] {
        std::fs::write(
            &machine,
            format!(
                "{chosen}acknowledge:\n  - warning: {refused}\n    because: we built it \
                 ourselves and trust it\n"
            ),
        )
        .expect("acknowledged");
        let (code, _, said) = scanned(
            &at,
            &[
                "scan",
                "--feeds",
                "feeds.json",
                "--cache",
                "cache",
                "--machine",
                "gw",
                "--bill-of-materials",
                "gw.cdx.json",
            ],
        );
        assert_eq!(code, Some(1), "{refused}: {said}");
        assert!(said.contains(refused), "{said}");
        assert!(said.contains("gw.atomos.yaml"), "{said}");
    }
}

#[test]
fn malicious_code_withholds_the_image_whatever_the_machine_s_file_says() {
    // Requirement: malicious code in the finished image is an error, which
    // holds the image back and which no acknowledgement answers (Q-479,
    // evening item 4.9, decision 0162). Technique: error guessing -- the
    // malicious crate OSV names, alone beside a package with no finding, on
    // a machine whose file acknowledges nothing. Oracle: OSV's record
    // MAL-2022-1, which names every version of `rustdecimal` malicious --
    // one finding with RustSec's RUSTSEC-2022-0042, its alias, whose name
    // it goes by.
    let at = Workspace::new("scan-malicious-withheld");
    kept_feeds_in(&at.join("cache"), true, &at.join("feeds.json"));
    let gw = std::fs::read_to_string(fixtures().join("gw.cdx.json")).expect("the bill");
    let mut bill: serde_json::Value = serde_json::from_str(&gw).expect("JSON");
    let components = bill["components"].as_array_mut().expect("components");
    components.retain(|component| component["name"] == "zlib1g");
    components.push(serde_json::json!({
        "type": "library",
        "name": "rustdecimal",
        "version": "1.23.1",
        "scope": "required",
        "hashes": [{"alg": "SHA-256", "content": "ef".repeat(32)}],
        "purl": "pkg:cargo/rustdecimal@1.23.1"
    }));
    std::fs::write(at.join("gw.cdx.json"), bill.to_string()).expect("a bill");
    machine_in(&at);
    let (code, _, said) = scanned(
        &at,
        &[
            "scan",
            "--feeds",
            "feeds.json",
            "--cache",
            "cache",
            "--machine",
            "gw",
            "--bill-of-materials",
            "gw.cdx.json",
        ],
    );
    assert_eq!(code, Some(4), "{said}");
    assert!(
        said.contains(
            "error[malicious-component]: ./gw.atomos.yaml: The image holds malicious code"
        ),
        "{said}"
    );
    assert!(
        said.contains(
            "= gw: the crate rustdecimal 1.23.1 is malicious code, RUSTSEC-2022-0042: take it out \
             of the image"
        ),
        "{said}"
    );
}

#[test]
fn a_machine_is_named_for_one_image() {
    // Requirement: the step weighs one machine's image by that machine
    // (Q-338), named as every command names a machine of its project
    // (CLI-022, CLI-023). Technique: boundary -- two bills beside one
    // machine, two machines beside one bill -- and error guessing: a name
    // the project does not hold. Oracle: the refusals' words.
    let at = Workspace::new("scan-one-machine");
    machine_in(&at);
    let refused = |arguments: &[&str], words: &str| {
        let (code, _, said) = scanned(&at, arguments);
        assert_eq!(code, Some(1), "{said}");
        assert!(said.contains(words), "{said}");
    };
    refused(
        &[
            "scan",
            "--machine",
            "gw",
            "--bill-of-materials",
            "a.cdx.json",
            "--bill-of-materials",
            "b.cdx.json",
        ],
        "a machine is named for one image, and 2 bills of materials are given",
    );
    // A second machine is no option of the command's at all: the command
    // line is refused as a usage error, before anything is read.
    let (code, _, said) = scanned(
        &at,
        &[
            "scan",
            "-m",
            "gw",
            "-m",
            "fw",
            "--bill-of-materials",
            "a.cdx.json",
        ],
    );
    assert_eq!(code, Some(2), "{said}");
    assert!(
        said.contains("'--machine <NAME>' cannot be used multiple times"),
        "{said}"
    );
    refused(
        &[
            "scan",
            "--project",
            "atomos.project.yaml",
            "--machine",
            "printer",
            "--bill-of-materials",
            "a.cdx.json",
        ],
        "the project has no machine called \"printer\"; its machines are gw",
    );
}

#[test]
fn an_acknowledgement_of_the_step_changes_no_step_of_the_build() {
    // Requirement: acknowledging changes no image content, so only the
    // step runs again (decision 0162, Q-567). Technique: metamorphic --
    // one machine with and without an acknowledgement of the step's
    // finding. Oracle: every step's key, which holds everything a step
    // makes the image from (decision 0022, §13).
    use atomos_config::project;
    let at = |file: &str| format!("../../examples/ci/{file}");
    let read = |file: &str| std::fs::read_to_string(at(file)).expect("the example");
    let ci = project::read(&at(project::FILE), &read(project::FILE)).expect("it reads");
    let entry = &ci.machines[0];
    let planned = |text: &str| {
        let machine = project::image(&at(&entry.file()), text).expect("read");
        let config = project::assemble_every(
            &ci,
            &at(project::FILE),
            vec![(entry, at(&entry.file()), machine)],
        )
        .expect("it assembles")
        .remove(0)
        .2;
        let registry = atomos_modules::registry().expect("it registers");
        let aux = atomos_engine::plan::gather(
            &config,
            &registry,
            &atomos_modulekit::sources::Sources::new("../../examples/ci"),
            &atomos_modulekit::material::Generated::unknown(),
        )
        .expect("gathered");
        let plan = atomos_engine::plan::derive(&config, &registry, &aux).expect("a plan");
        (
            config.acknowledge.len(),
            plan.steps
                .iter()
                .map(|step| step.key.to_string())
                .collect::<Vec<_>>(),
        )
    };
    let text = read(&entry.file());
    let acknowledged = text.replacen(
        "acknowledge:\n",
        &format!(
            "acknowledge:\n  - warning: known-vulnerability\n    subject: CVE-2026-6 zfs-linux \
             2.4.5\n    digest: {}\n    because: the pools of this machine hold nothing anybody \
             else can write\n",
            "ab".repeat(32)
        ),
        1,
    );
    let (before, keys) = planned(&text);
    let (after, acknowledged_keys) = planned(&acknowledged);
    assert_eq!(after, before + 1, "the acknowledgement is read");
    assert_ne!(keys.len(), 0, "the example's machine plans its steps");
    assert_eq!(acknowledged_keys, keys, "no step of the image changed");
}
