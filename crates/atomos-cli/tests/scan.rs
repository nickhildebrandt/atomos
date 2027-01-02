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

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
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
    atomos_https::Client::trusting_only(
        atomos_http_agent::policy::SCAN,
        published.pem(),
        atomos_cryptography::tls::revocation::Authority::Project,
        Checked::Not(Unchecked::TestAuthority),
    )
    .expect("a client")
    .reaching(&published.url("/"))
}

/// A cache at `at` holding every feed of the fixtures, as a scan with the
/// network leaves it -- where `atomos scan --cache <at>` keeps them -- or,
/// not `with_nvd`, all but NVD's; and a report at `report`, naming those
/// feeds, that `--feeds` takes them by.
fn kept_feeds_in(at: &Path, with_nvd: bool, report: &Path) {
    write_report(report, &kept_feeds(at, with_nvd));
}

/// A cache at `at` holding every feed of the fixtures, as
/// [`kept_feeds_in`] keeps them: what a report names of each.
fn kept_feeds(at: &Path, with_nvd: bool) -> Vec<Kept> {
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
        atomos_scan::confined::Reader::at(env!("CARGO_BIN_EXE_atomos")),
    )
    .expect("a keeper");
    let wanted: BTreeSet<String> = ["openssh", "openssl", "linux", "zlib", "dbus", "golang-1.24"]
        .map(str::to_owned)
        .into();
    let crates: BTreeSet<String> = ["cggmp21", "lzw", "smallvec"].map(str::to_owned).into();
    let feeds = keeper
        .feeds(
            "Debian:13",
            &wanted,
            &crates,
            &BTreeSet::new(),
            &Taking::Live,
        )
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
    named
}

/// A report naming `feeds`, as `atomos scan --json` writes one, at `path`.
fn write_report(path: &Path, feeds: &[Kept]) {
    let report = atomos_json::json!({"result": {"feeds": feeds, "images": []}, "findings": []});
    std::fs::write(path, report.to_string()).expect("the report");
}

/// The image's bill `bill`, written in `at` as `name` with the record of
/// its build beside it naming its digest among the documents the build
/// wrote, as `atomos build` leaves them: a bill the scan reads as atomos's,
/// and no other (roadmap M4.105).
fn of_a_build(at: &Path, name: &str, bill: &[u8]) {
    std::fs::write(at.join(name), bill).expect("a bill");
    let stem = name.strip_suffix(".cdx.json").expect("a bill's name");
    let record = atomos_json::json!({"documents": [{
        "document": "bill-of-materials",
        "sha256": atomos_security_documents::evidence::Digest::of(bill).to_string(),
    }]});
    std::fs::write(at.join(format!("{stem}.manifest.json")), record.to_string())
        .expect("its record");
}

/// The fixtures' image's bill, `gw.cdx.json`, in `at` with the record of
/// its build beside it ([`of_a_build`]).
fn the_fixture_of_a_build(at: &Path) {
    of_a_build(
        at,
        "gw.cdx.json",
        &std::fs::read(fixtures().join("gw.cdx.json")).expect("the bill"),
    );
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
const DATED_INSIDE: [&str; 5] = [
    "osv-debian-13",
    "osv-crates.io",
    "osv-go",
    "cisa-kev",
    "first-epss",
];

/// A report as it was answered, with what changes from run to run -- when
/// each feed was fetched, the moment its content is of, its publisher's
/// date, the publisher's port, and the digest and size of a document dated
/// inside -- written as words.
fn steady(report: &str) -> String {
    let value: atomos_json::Value = atomos_json::from_str(report).expect("JSON");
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
    the_fixture_of_a_build(&at);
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
        atomos_json::from_str::<atomos_json::Value>(text).expect("JSON")["result"].clone()
    };
    assert_eq!(result(&again), result(&answered), "exactly the same report");
}

#[test]
fn an_image_s_findings_are_said_as_tables_weighed_as_on_the_most_exposed_machine() {
    let at = Workspace::new("scan-tables");
    kept_feeds_in(&at.join("cache"), true, &at.join("feeds.json"));
    the_fixture_of_a_build(&at);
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
        report_line(&tables, "Found, by rating"),
        "1 critical, 1 high, 3 medium, 1 low, 1 negligible, 1 not rated"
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
    let tracker = std::fs::read(fixtures().join("tracker.json.gz")).expect("the export");
    // When the tracker's export was fetched, and its digest on a line of
    // its own: the fixtures' export, as its publisher sent it gzip-packed.
    let row = report_line(tables, "debian-security-tracker");
    let digest = atomos_hexadecimal::encode(atomos_cryptography::digest::content(&tracker));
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
    let mut bill: atomos_json::Value = atomos_json::from_str(&gw).expect("JSON");
    let components = bill["components"].as_array_mut().expect("components");
    components.retain(|component| component["name"] == "zlib1g");
    of_a_build(&at, "zlib.cdx.json", bill.to_string().as_bytes());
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
    let mut old: atomos_json::Value = atomos_json::from_str(&gw).expect("JSON");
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
    let findings =
        &atomos_json::from_str::<atomos_json::Value>(&answered).expect("JSON")["findings"];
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
        atomos_scan::confined::Reader::at(env!("CARGO_BIN_EXE_atomos")),
    )
    .expect("a keeper");
    let feeds = keeper
        .feeds(
            "Debian:13",
            &BTreeSet::from(["chromium".to_owned()]),
            &BTreeSet::new(),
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
        of_a_build(at, bill, kiosk_bill(version).as_bytes());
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
    let answered: atomos_json::Value = atomos_json::from_str(&answered).expect("JSON");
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
            &atomos_json::json!("Chromium"),
            &atomos_json::json!("156.0.8078.159"),
            &atomos_json::json!("159.0.8154.112"),
            &atomos_json::json!("157.0.8103.38"),
            &atomos_json::json!(3),
            &atomos_json::json!("warning"),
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
    let day = |value: &atomos_json::Value| value.as_str().expect("a day").to_owned();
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

/// The module information of k3s's download as a member's image lays it --
/// k3s v1.37.4+k3s1's launcher, `cmd/k3s`, as read of the release's binary
/// (2026-12-30) -- in the end-to-end test of a download's Go modules: its
/// main module of no version, and the modules the launcher links, none of
/// the server's, which its data archive carries.
const K3S_MODULES: &str = "path\tgithub.com/k3s-io/k3s/cmd/k3s\n\
    mod\tgithub.com/k3s-io/k3s\t(devel)\t\n\
    dep\tgithub.com/containerd/stargz-snapshotter/estargz\tv0.18.2\th1:yXkZFYIzz3eoLwlTUZKz2iQ4MrckBxJjkmD16ynUTrw=\n\
    dep\tgithub.com/opencontainers/go-digest\tv1.0.0\th1:apOUWs51W5PlhuyGyz9FCeeBIOUDA/6nW8Oi/yOhh5U=\n\
    dep\tgithub.com/rancher/wharfie\tv0.7.1\th1:/4MPrr71I7aXESB0C5DVf7an4H1TYOYv1yx6vA6eKko=\n\
    dep\tgoogle.golang.org/grpc\tv1.85.0\n\
    =>\tgoogle.golang.org/grpc\tv1.83.2\th1:EManeRomTObA0BU7I8vXgg/78uE5MJ9M8B39EX2WscU=\n\
    \n\
    build\tCGO_ENABLED=0\n";

/// The bill `atomos build` writes of an image of a cluster's member, its
/// record named as the build names what a step downloaded and laid
/// (`atomos_engine::build::downloaded`): k3s's release, laid where its
/// module lays it, a Go program of Go 1.26.12 whose build information
/// names `modules`, its main module named as k3s's module names it -- none,
/// its section left out and no main module named, where `modules` is none,
/// so that the reader has nothing to read.
fn a_member_s_bill(modules: Option<&str>) -> String {
    use atomos_modulekit::download::{Pin, Wanted};
    use atomos_modules::k3s;
    let mut program = atomos_testkit::elf::Builder::new();
    program.statically_linked();
    if let Some(modules) = modules {
        program.go_build_information("go1.26.12", modules);
    }
    let program = program.bytes();
    let wanted = Wanted {
        sha256: None,
        module: modules.map(|_| k3s::MODULE),
        ..k3s::BINARY
    };
    let mut step = atomos_modulekit::step::Step::new(
        k3s::ID,
        "Run k3s",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .laying(wanted, k3s::PATH, 0o755);
    assert!(step.pin(
        k3s::BINARY_NAME,
        &Pin {
            url: k3s::BINARY_URL.to_owned(),
            sha256: atomos_engine::manifest::digest_of(&mut program.as_slice()).expect("hashed"),
            size: program.len() as u64,
        }
    ));
    let mut tree = atomos_modulekit::rootfs::Rootfs::new();
    tree.write(k3s::PATH, &program, 0o755).expect("laid");
    let downloaded = atomos_engine::build::downloaded::downloaded(&tree, [&step])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    atomos_engine::sbom::cyclonedx(&atomos_engine::manifest::Manifest {
        atomos: "0.1.0",
        commit: None,
        toolchain: None,
        configuration: "member".to_owned(),
        built: "2026-12-30T12:00:00Z".to_owned(),
        version: "20261230t1200z".to_owned(),
        declaration: String::new(),
        image: atomos_engine::manifest::Image {
            bytes: 1,
            sha256: "ab".repeat(32),
            root_hash: "cd".repeat(32),
        },
        outputs: Vec::new(),
        release: "trixie".to_owned(),
        archive: None,
        containers: None,
        variables: Vec::new(),
        steps: Vec::new(),
        tree_bytes: None,
        epochs: Vec::new(),
        durations: Vec::new(),
        packages: Vec::new(),
        tooling: atomos_engine::manifest::Tooling::default(),
        laid: Vec::new(),
        taken: Vec::new(),
        accounts: atomos_engine::manifest::Accounts::default(),
        copied: Vec::new(),
        downloaded,
        documents: Vec::new(),
        warnings: Vec::new(),
        requirements: atomos_hardware::requirements::Requirements::default(),
        hardware_warnings: atomos_config::requirements::Acknowledged {
            reasons: std::collections::BTreeMap::new(),
        },
        services: Vec::new(),
        hardware_configuration: atomos_hardware::fitness::Configuration::default(),
        vault_entries: Vec::new(),
        conflicts: atomos_config::conflicts::Recorded::default(),
    })
}

#[test]
fn a_member_s_k3s_is_assessed_through_its_modules_and_what_it_carries_is_said_end_to_end() {
    // Requirement: a program a step downloads and lays is in the image's
    // bill with the Go modules its own build information names, its main
    // module at the release its module names, and the advisory step holds
    // them to OSV's records of Go; what the download carries unread is
    // said in the member's not-assessed line, the one gap left (REQ-SEC-281,
    // REQ-SEC-282; attack-r12-4, open until M24.74). Technique: scenario
    // through the engine's naming of the download as a member's image lays
    // it -- k3s's launcher -- its writer of the bill and `atomos scan`
    // itself: a module the launcher links and k3s itself raise
    // `vulnerable-package`, containerd, which the server in the data
    // archive links, raises nothing; and the breaker the brief names: the
    // reader with nothing to read -- the program's build information left
    // out -- and nothing is raised. Oracle: the fixtures' planted records
    // of Go (`osv-go/GO-2026-9008`, wharfie fixed in 0.7.2;
    // `GO-2026-9009`, k3s fixed in 1.37.5; `GO-2026-9001`, containerd),
    // read by hand.
    let at = Workspace::new("scan-go");
    kept_feeds_in(&at.join("cache"), true, &at.join("feeds.json"));
    of_a_build(
        &at,
        "member.cdx.json",
        a_member_s_bill(Some(K3S_MODULES)).as_bytes(),
    );
    let arguments = [
        "scan",
        "--feeds",
        "feeds.json",
        "--cache",
        "cache",
        "--bill-of-materials",
        "member.cdx.json",
    ];
    let (code, tables, said) = scanned(&at, &arguments);
    assert_eq!(code, Some(4), "{said}");
    for raised in [
        "CVE-2026-9008 of the Go module github.com/rancher/wharfie",
        "CVE-2026-9009 of the Go module github.com/k3s-io/k3s",
    ] {
        assert!(said.contains(raised), "{raised}: {said}");
    }
    assert!(said.contains("warning[vulnerable-package]"), "{said}");
    assert!(tables.contains("CVE-2026-9008"), "{tables}");
    assert!(
        !said.contains("CVE-2026-9001"),
        "the server's containerd: {said}"
    );
    assert!(
        said.split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .contains(atomos_modules::k3s::CARRIED),
        "{said}"
    );

    // The breaker: the same program with no build information to read.
    of_a_build(&at, "member.cdx.json", a_member_s_bill(None).as_bytes());
    let (code, tables, said) = scanned(&at, &arguments);
    assert_eq!(
        code,
        Some(3),
        "what k3s carries is assessed by nothing: {said}"
    );
    assert!(
        said.split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .contains(atomos_modules::k3s::CARRIED),
        "{said}"
    );
    assert!(!said.contains("CVE-2026-9008"), "{said}");
    assert!(!tables.contains("CVE-2026-9009"), "{tables}");
    assert!(!said.contains("vulnerable-package"), "{said}");
}

#[test]
fn a_crate_is_said_as_one_and_one_of_another_registry_holds_no_verdict() {
    // Requirement: the table says a crate's finding as a crate's, carried
    // by its programs, an advisory of no vulnerability as maintenance, and
    // a crate no feed covers leaves no verdict (M4.117, decision 0287). Technique: the fixtures' image, and a bill of one crate of
    // another registry. Oracle: the fixtures' records of crates.io.
    let at = Workspace::new("scan-crates");
    kept_feeds_in(&at.join("cache"), true, &at.join("feeds.json"));
    the_fixture_of_a_build(&at);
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
        "warning high low RUSTSEC-2024-0393 cggmp21 no \u{2014} 0.4.0"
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
    let mut bill: atomos_json::Value = atomos_json::from_str(&gw).expect("JSON");
    bill["components"]
        .as_array_mut()
        .expect("components")
        .retain(|component| component["name"] == "zlib1g");
    of_a_build(&at, "zlib.cdx.json", bill.to_string().as_bytes());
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
        atomos_scan::confined::Reader::at(env!("CARGO_BIN_EXE_atomos")),
    )
    .expect("a keeper")
    .take(&atomos_scan::feeds::Feed::Kev, &Taking::Live)
    .expect("the catalogue")
    .kept;
    let sha256 = elsewhere.sha256.clone();
    // The document, and what the scan there took of it as it kept it.
    let there = atomos_cache::Store::open(at.join("elsewhere/scan")).expect("the store there");
    let here = atomos_cache::Store::open(at.join("cache/scan")).expect("the store");
    for key in [sha256.clone(), atomos_scan::fetch::stored(&sha256)] {
        let entry = there.get(&key).expect("read").expect("kept there");
        here.put(&key, &entry).expect("copied");
    }
    let report: atomos_json::Value =
        atomos_json::from_str(&std::fs::read_to_string(at.join("feeds.json")).expect("the report"))
            .expect("JSON");
    let mut feeds: Vec<Kept> =
        atomos_json::from_value(report["result"]["feeds"].clone()).expect("its feeds");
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
        let mut bill: atomos_json::Value = atomos_json::from_str(&gw).expect("JSON");
        let components = bill["components"].as_array_mut().expect("components");
        components.retain(|component| {
            component["name"] == "zlib1g" || component["name"] == "atomos-openzfs"
        });
        let zfs = components
            .iter_mut()
            .find(|component| component["name"] == "atomos-openzfs")
            .and_then(atomos_json::Value::as_object_mut)
            .expect("atomos-openzfs");
        match release {
            Some(url) => {
                zfs["externalReferences"][0]["url"] = url.into();
            }
            None => {
                zfs.remove("externalReferences");
            }
        }
        of_a_build(&at, name, bill.to_string().as_bytes());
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
        "warning critical medium CVE-2026-6 zfs-linux no \u{2014} 2.4.6"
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
    the_fixture_of_a_build(&at);
    let bill = "gw.cdx.json";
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

/// `bytes` in a file of `at`, read as `work` says by `atomos` itself, the
/// scan's reader as it ships: whether it was read whole, or why not.
fn read_by_atomos<T: atomos_scan::confined::answer::Answered>(
    at: &Path,
    bytes: &[u8],
    work: atomos_scan::confined::request::Work,
) -> Result<(), String> {
    use std::os::fd::AsFd as _;
    let path = at.join("document");
    std::fs::write(&path, bytes).expect("the document");
    let file = std::fs::File::open(&path).expect("opened");
    let document = atomos_scan::confined::Document {
        file: file.as_fd(),
        at: 0,
        length: bytes.len() as u64,
    };
    match atomos_scan::confined::Reader::at(env!("CARGO_BIN_EXE_atomos")).read::<T>(document, work)
    {
        Ok(atomos_scan::confined::answer::Answer::Read { .. }) => Ok(()),
        Ok(atomos_scan::confined::answer::Answer::Refused { why, .. }) => Err(why),
        Err(error) => Err(atomos_error::said(&error)),
    }
}

/// Verifies: M4.341 (the reader's list holds for the binary that ships).
/// Technique: scenario (NVD's largest year and OSV's whole archive of
/// Debian, of the sizes of the real feeds, read by `atomos` itself --
/// jemalloc its allocator, decision 0020 -- confined by its own list).
/// Oracle: specification (each read whole: a call off the list would end
/// the reader, "its filter ended it").
#[test]
fn the_binary_itself_reads_the_largest_feeds_under_its_own_list() {
    let at = Workspace::new("scan-largest");
    let nvd = read_by_atomos::<Vec<atomos_scan::feeds::nvd::Scored>>(
        &at,
        &atomos_testkit::published::nvd_year(atomos_testkit::published::LARGEST_YEAR),
        atomos_scan::confined::request::Work::Nvd,
    );
    assert_eq!(nvd, Ok(()), "NVD's largest year");
    let osv = read_by_atomos::<atomos_scan::feeds::osv::archive::Ecosystem>(
        &at,
        &atomos_testkit::published::osv_whole(atomos_testkit::published::WHOLE_ARCHIVE),
        atomos_scan::confined::request::Work::Osv {
            ecosystem: "Debian:13".to_owned(),
            wanted: BTreeSet::from(["openssh".to_owned()]),
            now: std::time::SystemTime::now(),
        },
    );
    assert_eq!(osv, Ok(()), "OSV's whole archive of Debian");
}

/// An archive of OSV's form whose records inflate, together, to more than
/// the bound of all of them (`osv::ALL`, two gibibytes): one record more
/// than the bound holds of records of the most a record may be.
fn osv_past_all() -> Vec<u8> {
    use std::io::Read as _;

    use atomos_archive::zip::{Header, Method, Writer};
    let mut writer = Writer::new(std::io::Cursor::new(Vec::new())).expect("a writer");
    let largest = atomos_scan::feeds::osv::LARGEST;
    for at in 0..=atomos_scan::feeds::osv::ALL / largest {
        writer
            .put(
                &Header {
                    method: Method::Deflated,
                    ..Header::file(&format!("CVE-2026-{at}.json"))
                },
                &mut std::io::repeat(b' ').take(largest),
                largest,
            )
            .expect("written");
    }
    writer.finish().expect("finished").into_inner()
}

/// Verifies: M4.341 (a parse's failure contained). Technique: fault
/// injection (OSV's archive of Debian, kept as a fetch keeps it, past the
/// bound of all its records, which the reader refuses in the middle of it),
/// end to end through the binary's own reader. Oracle: specification --
/// `atomos scan` ends by its own failure path: exit 1, the feed and why
/// said, and no report, neither whole nor in part.
#[test]
fn a_feed_the_reader_refuses_ends_the_scan_by_its_failure_and_writes_no_report() {
    let at = Workspace::new("scan-unread");
    the_fixture_of_a_build(&at);
    let mut named = kept_feeds(&at.join("cache"), true);
    let archive = osv_past_all();
    let digest = atomos_security_documents::evidence::Digest::of(&archive).to_string();
    atomos_cache::Store::open(at.join("cache").join("scan"))
        .and_then(|store| store.put(&digest, &archive))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let osv = named
        .iter_mut()
        .find(|kept| kept.feed == "osv-debian-13")
        .expect("OSV's archive of Debian named");
    osv.sha256 = digest;
    osv.size = archive.len() as u64;
    write_report(&at.join("feeds.json"), &named);
    let (code, report, said) = scanned(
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
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("osv-debian-13 does not read"), "{said}");
    assert!(
        said.contains(&atomos_scan::feeds::osv::ALL.to_string()),
        "{said}"
    );
    assert_eq!(report, "", "a report of a scan that failed");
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
    let mut bill: atomos_json::Value = atomos_json::from_str(&gw).expect("JSON");
    let components = bill["components"].as_array_mut().expect("components");
    components
        .retain(|component| component["name"] == "zlib1g" || component["name"] == "atomos-openzfs");
    of_a_build(&at, "gw.cdx.json", bill.to_string().as_bytes());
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
    of_a_build(&at, "gw.cdx.json", bill.to_string().as_bytes());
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
    the_fixture_of_a_build(&at);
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
    let mut bill: atomos_json::Value = atomos_json::from_str(&gw).expect("JSON");
    let components = bill["components"].as_array_mut().expect("components");
    components.retain(|component| component["name"] == "zlib1g");
    components.push(atomos_json::json!({
        "type": "library",
        "name": "rustdecimal",
        "version": "1.23.1",
        "scope": "required",
        "hashes": [{"alg": "SHA-256", "content": "ef".repeat(32)}],
        "purl": "pkg:cargo/rustdecimal@1.23.1"
    }));
    of_a_build(&at, "gw.cdx.json", bill.to_string().as_bytes());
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
        let asked = common::answers(
            &config,
            &registry,
            &atomos_modulekit::material::Generated::unknown(),
        )
        .expect("asked");
        let aux = asked
            .gather(
                &registry,
                &atomos_modulekit::sources::Sources::new("../../examples/ci"),
                None,
            )
            .expect("gathered");
        let plan = asked.derive(&registry, &aux).expect("a plan");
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

/// A supplier's program `shop` copied into the image with its bill and its
/// statements, beside `machine`'s file -- the bill declaring a crate of
/// `crates.io` a public record affects, a Debian package and an npm package,
/// the statements of that crate's vulnerability by an alias of it and of a
/// crate it does not declare -- and
/// the image's bill `gw.cdx.json` of zlib and the copy, referring to both
/// documents by their SHA-256, as `atomos build` writes it with its record
/// beside it. What `machine`'s file says of the copy, as written.
fn supplied_beside(at: &Path, machine: &Path, chosen: &str) -> String {
    use atomos_security_documents::evidence::Digest;
    let vendor = at.join("vendor");
    std::fs::create_dir_all(&vendor).expect("a directory");
    let program = b"the supplier's program".as_slice();
    std::fs::write(vendor.join("shop"), program).expect("the program");
    let bill = atomos_json::json!({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": {"type": "application", "name": "shop",
            "hashes": [{"alg": "SHA-256", "content": Digest::of(program).to_string()}]}},
        "components": [
            {"type": "library", "name": "cggmp21", "version": "0.3.0",
             "purl": "pkg:cargo/cggmp21@0.3.0"},
            {"type": "library", "name": "libc6", "version": "2.41-12",
             "purl": "pkg:deb/debian/libc6@2.41-12"},
            {"type": "library", "name": "left-pad", "version": "1.3.0",
             "purl": "pkg:npm/left-pad@1.3.0"}
        ]
    })
    .to_string();
    let statements = atomos_json::json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://supplier.example/vex/shop", "author": "Supplier",
        "timestamp": "2026-12-01T09:00:00Z", "version": 1,
        "statements": [{
            "vulnerability": {"name": "GHSA-rm66-9gh4-4gp8"},
            "products": [{"@id": "pkg:cargo/cggmp21@0.3.0"}],
            "status": "not_affected",
            "justification": "vulnerable_code_not_in_execute_path"
        }, {
            "vulnerability": {"name": "CVE-2025-1"},
            "products": [{"@id": "pkg:cargo/elsewhere@9.0"}],
            "status": "under_investigation"
        }]
    })
    .to_string();
    std::fs::write(vendor.join("shop.cdx.json"), &bill).expect("the supplier's bill");
    std::fs::write(vendor.join("shop.vex.json"), &statements).expect("its statements");
    let copy = "files:\n  - from: ./vendor/shop\n    to: /usr/local/bin/shop\n    mode: \"0755\"\n    \
                security_documents:\n      - ./vendor/shop.cdx.json\n      - ./vendor/shop.vex.json\n";
    std::fs::write(machine, format!("{chosen}{copy}")).expect("the copy");
    let gw = std::fs::read_to_string(fixtures().join("gw.cdx.json")).expect("the bill");
    let mut image: atomos_json::Value = atomos_json::from_str(&gw).expect("JSON");
    let components = image["components"].as_array_mut().expect("components");
    components.retain(|component| component["name"] == "zlib1g");
    let reference = |kind: &str, url: &str, document: &str| {
        atomos_json::json!({"type": kind, "url": url, "hashes": [{"alg": "SHA-256",
            "content": Digest::of(document.as_bytes()).to_string()}]})
    };
    components.push(atomos_json::json!({
        "type": "file", "bom-ref": "copied-0-usr-local-bin-shop", "name": "/usr/local/bin/shop",
        "hashes": [{"alg": "SHA-256", "content": Digest::of(program).to_string()}],
        "externalReferences": [
            reference("bom", "./vendor/shop.cdx.json", &bill),
            reference("exploitability-statement", "./vendor/shop.vex.json", &statements)
        ],
        "properties": [{"name": "atomos:path", "value": "/usr/local/bin/shop"}]
    }));
    of_a_build(at, "gw.cdx.json", image.to_string().as_bytes());
    copy.to_owned()
}

/// `atomos scan` of the image's bill [`supplied_beside`] writes in `at`
/// against the fixtures' feeds, as JSON or as tables, with its machine
/// named or not: what it exits with, answers and says.
fn supplied_scanned(at: &Path, json: bool, machine: bool) -> (Option<i32>, String, String) {
    let mut arguments = vec![
        "scan",
        "--feeds",
        "feeds.json",
        "--cache",
        "cache",
        "--bill-of-materials",
        "gw.cdx.json",
    ];
    if json {
        arguments.push("--json");
    }
    if machine {
        arguments.extend(["--machine", "gw"]);
    }
    scanned(at, &arguments)
}

/// A workspace named `name` holding the fixtures' feeds, a machine's file
/// and [`supplied_beside`]'s image: the workspace, the machine's file, what
/// it says as `atomos init` wrote it, and what it says of the copy.
fn supplied_workspace(name: &str) -> (Workspace, PathBuf, String, String) {
    let at = Workspace::new(name);
    kept_feeds_in(&at.join("cache"), true, &at.join("feeds.json"));
    let (machine, chosen) = machine_in(&at);
    let copy = supplied_beside(&at, &machine, &chosen);
    (at, machine, chosen, copy)
}

/// The SHA-256 of the file at `path` in `at`, as a document names it.
fn digest_in(at: &Path, path: &str) -> String {
    atomos_security_documents::evidence::Digest::of(&std::fs::read(at.join(path)).expect("read"))
        .to_string()
}

/// The finding on the supplier's crate in [`supplied_beside`]'s image, as
/// the step reports it: its identifier, what atomos measured carries it --
/// nothing --, the copy's document that declares it, its rating as the
/// feeds say, and the statement beside it.
fn supplied_finding(at: &Path) -> atomos_json::Value {
    atomos_json::json!({
        "id": "RUSTSEC-2024-0393",
        "carried_by": [],
        "declared_by": [{
            "subject": "/usr/local/bin/shop",
            "document": digest_in(at, "vendor/shop.cdx.json")
        }],
        "rating": "low",
        "statements": [{
            "subject": "/usr/local/bin/shop",
            "document": "./vendor/shop.vex.json",
            "sha256": digest_in(at, "vendor/shop.vex.json"),
            "vulnerability": "GHSA-rm66-9gh4-4gp8",
            "status": "not_affected",
            "justification": "vulnerable_code_not_in_execute_path",
            "authors": ["Supplier"],
            "authorship": "author unverified",
            "integrity": "unbound"
        }]
    })
}

#[test]
fn a_supplier_s_documents_join_the_step_and_its_statements_lower_nothing() {
    // Requirement: the step reads the documents the image's bill refers to
    // where the machine's file names them; the crate the supplier declares
    // is matched as the copy's; its statement is said beside the finding it
    // speaks of, attributed, unbound -- it names no bytes -- and lowers
    // nothing; a Debian package is passed over with a note; what no feed
    // can be held to holds the image as the document's own finding, until
    // acknowledged (decision 0281, R4, R5 and R7; roadmap M4.105).
    // Technique: one image holding a partition of each; state transition
    // -- unacknowledged, acknowledged. Oracle: the fixtures' feeds and
    // documents; the decision's rules.
    let (at, machine, chosen, copy) = supplied_workspace("scan-supplied");
    let (code, answered, said) = supplied_scanned(&at, true, true);
    assert_eq!(code, Some(4), "{said}");
    let report: atomos_json::Value = atomos_json::from_str(&answered).expect("JSON");
    let image = &report["result"]["images"][0];
    let found: Vec<&atomos_json::Value> = image["vulnerabilities"]
        .as_array()
        .expect("its findings")
        .iter()
        .filter(|one| one["package"]["name"] == "cggmp21")
        .collect();
    assert_eq!(found.len(), 1, "{image}");
    let digest = |path: &str| digest_in(&at, path);
    let one = found[0];
    assert_eq!(
        atomos_json::json!({"id": one["id"], "carried_by": one["package"]["carried_by"],
            "declared_by": one["package"]["declared_by"], "rating": one["rating"],
            "statements": one["statements"]}),
        supplied_finding(&at),
        "the crate matched as declared by the copy's supplier, measured by nothing, the \
         statement beside it, the rating as the feeds say"
    );
    assert_eq!(
        image["supplied"],
        atomos_json::json!([{
            "subject": "/usr/local/bin/shop",
            "document": "./vendor/shop.cdx.json",
            "sha256": digest("vendor/shop.cdx.json"),
            "components": [{
                "component": "left-pad",
                "reason": "no_feed",
                "why": "a package of `npm`, for which a scan has no feed yet (roadmap M4.82)"
            }]
        }])
    );
    assert_eq!(
        image["unassessed"],
        atomos_json::json!([]),
        "the image's own: none"
    );
    assert!(
        said.contains(
            "gw.cdx.json: the supplier's document ./vendor/shop.cdx.json of /usr/local/bin/shop \
             names the Debian package libc6, passed over"
        ) && said.contains(
            "gw.cdx.json: the supplier's document ./vendor/shop.vex.json of /usr/local/bin/shop \
             states CVE-2025-1 for pkg:cargo/elsewhere@9.0, which is no node of the copy: kept out"
        ),
        "{said}"
    );
    assert!(
        said.contains(
            "gw.atomos.yaml: warning[supplier-document-unassessed] holds the image back until \
             it is acknowledged"
        ),
        "{said}"
    );
    let asked = |said: &str, id: &str| acknowledgement_asked(said, id, "tended by its supplier");
    // The crate's finding, too, where the machine's levels hold the image
    // by it: the statement beside it lowered nothing.
    let mut items = asked(&said, "supplier-document-unassessed");
    if said.contains("- warning: vulnerable-package") {
        items.push_str(&asked(&said, "vulnerable-package"));
    }
    assert!(
        items.contains("subject: /usr/local/bin/shop ./vendor/shop.cdx.json\n"),
        "{items}"
    );
    std::fs::write(&machine, format!("{chosen}{copy}acknowledge:\n{items}")).expect("acknowledged");
    let (code, _, said) = supplied_scanned(&at, true, true);
    assert_eq!(code, Some(0), "{said}");
    assert!(
        said.contains("warning[supplier-document-unassessed] acknowledged: tended by its supplier"),
        "{said}"
    );
}

#[test]
fn a_supplier_s_statement_is_tabled_beside_its_finding_with_whose_word_it_is() {
    // Requirement: the table says each statement beside the finding it
    // speaks of, with whose word it is, each package by who declared it
    // apart from what atomos measured, and each document that holds part
    // of the image (decision 0281, R1, R4 and R7). Technique: one image of
    // each. Oracle: the rule's text.
    let (at, ..) = supplied_workspace("scan-supplied-tables");
    let (_, tables, said) = supplied_scanned(&at, false, true);
    // Read as words, whatever the table wraps.
    let tables = tables
        .split(|character: char| character.is_whitespace() || character == '\u{2502}')
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        tables.contains("What suppliers state, beside the findings: lowering none")
            && tables.contains(
                "RUSTSEC-2024-0393 cggmp21 0.3.0 GHSA-rm66-9gh4-4gp8 says not_affected: \
                 vulnerable_code_not_in_execute_path -- ./vendor/shop.vex.json of \
                 /usr/local/bin/shop, by Supplier, author unverified, unbound"
            )
            && tables.contains("Held by a supplier's document: not assessed")
            && tables.contains("0.3.0 1 finding, declared by the supplier of /usr/local/bin/shop"),
        "{tables}\n{said}"
    );
}

#[test]
fn a_supplier_s_documents_are_read_only_where_its_machine_names_them_of_atomos_s_bill() {
    // Requirement: without its machine the step finds no document, and
    // says each unread; a bill no record of a build names is a third
    // party's, whose copies refer to nothing the step reads (decision
    // 0281, R2 and R3; roadmap M4.105). Technique: partitions -- no
    // machine, no record. Oracle: the rule's text.
    let (at, ..) = supplied_workspace("scan-supplied-unnamed");
    // No machine named: the documents are not found, and the image is held
    // by them as unread.
    let (_, answered, said) = supplied_scanned(&at, true, false);
    let report: atomos_json::Value = atomos_json::from_str(&answered).expect("JSON");
    assert_eq!(
        report["result"]["images"][0]["supplied"][0]["unread"],
        "no machine is named, whose configuration names its documents: name the image's \
         machine with --machine",
        "{said}"
    );

    // The same bill with no record beside it naming it: a third party's,
    // whose copies refer to nothing the step reads.
    std::fs::remove_file(at.join("gw.manifest.json")).expect("the record removed");
    let (_, answered, said) = supplied_scanned(&at, true, false);
    assert!(
        said.contains(
            "gw.cdx.json is read as a third party's bill: no record of a build beside it names \
             its digest"
        ),
        "{said}"
    );
    let report: atomos_json::Value = atomos_json::from_str(&answered).expect("JSON");
    assert_eq!(
        report["result"]["images"][0]["supplied"],
        atomos_json::Value::Null,
        "{said}"
    );
}

/// The report of the fixtures' image `gw`, scanned by the scan's library as
/// `atomos scan` scans it: its bill read as atomos's -- a record of its
/// build names its digest --, the feeds fetched from the fixtures'
/// publisher into `directory` and read by this binary, the scan's reader of
/// its feeds (decision 0139 as amended 2027-01-01).
fn gw_report(directory: &Path) -> atomos_scan::report::Report {
    use atomos_scan::scanning::{self, Scanned};
    let published = Published::feeds(&fixtures());
    let keeper = Keeper::open(
        directory,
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
        atomos_scan::confined::Reader::at(env!("CARGO_BIN_EXE_atomos")),
    )
    .expect("a keeper");
    let bill = std::fs::read(fixtures().join("gw.cdx.json")).expect("the bill");
    let built = BTreeSet::from([atomos_security_documents::evidence::Digest::of(&bill)]);
    let scanned = vec![Scanned::read("gw.cdx.json", &bill, &built).expect("a bill")];
    let feeds = keeper
        .feeds(
            &scanning::ecosystem(&scanned),
            &scanning::packages(&scanned),
            &scanning::crates(&scanned),
            &scanning::modules(&scanned),
            &Taking::Live,
        )
        .expect("the feeds");
    let found = scanning::matched(&scanned, &feeds);
    let (wanted, years) = scanning::wanted(&found);
    let (assessments, assessing) = keeper
        .assessments(&wanted, &years, &Taking::Live)
        .expect("the assessments");
    let releases = scanning::holds_a_browser(&scanned)
        .then(|| keeper.releases(&Taking::Live).expect("Google's releases"));
    scanning::reported(
        &scanned,
        found,
        (&assessments, &assessing),
        &feeds,
        releases.as_ref(),
    )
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
    let report = gw_report(directory.path());
    let image = &report.images[0];
    let sources = debian_sources(&std::fs::read(fixtures().join("gw.cdx.json")).expect("the bill"));
    let tracker: atomos_json::Value = atomos_json::from_slice(
        &std::fs::read(fixtures().join("tracker.json")).expect("the tracker"),
    )
    .expect("the tracker's fixture");
    let household = atomos_scan::level::Weighing {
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
